#!/usr/bin/env python3
"""Optional, opt-in fetcher for real-world public open-licensed corpora (Tier 3).

Design invariants:
  - NEVER runs automatically during `zig build`, `gen-corpus`, or `verify-corpus`.
  - Makes ZERO network calls unless explicitly invoked with `--fetch <name|all>`
    AND `--accept-licenses`.
  - Records cryptographic SHA-256 provenance and explicit license metadata in
    `corpus/external/external_manifest.json`.
  - Supports offline `--verify` against previously recorded or pinned SHA-256 digests,
    and prints clean manual acquisition instructions for multi-GB scale corpora
    (OPUS OpenSubtitles, Pizza&Chili, Linux kernel, Loghub-2.0).

Usage examples:
  # List all cataloged real-world corpora and their licenses (offline)
  python3 scripts/fetch_real_corpora.py --list

  # Show manual setup recipes for Tier 3 multi-GB scale corpora (offline)
  python3 scripts/fetch_real_corpora.py --instructions

  # Opt-in download of small public-domain / open-licensed real seeds
  python3 scripts/fetch_real_corpora.py --fetch gutenberg-sherlock --accept-licenses
  python3 scripts/fetch_real_corpora.py --fetch ietf-rfcs --accept-licenses
  python3 scripts/fetch_real_corpora.py --fetch unicode-ucd --accept-licenses

  # Verify SHA-256 checksums of all downloaded/registered external files (offline)
  python3 scripts/fetch_real_corpora.py --verify

  # Strict supply-chain mode: refuse unpinned direct artifacts (offline/CI gate)
  python3 scripts/fetch_real_corpora.py --pin-status --require-pinned
  python3 scripts/fetch_real_corpora.py --fetch unicode-ucd --accept-licenses --require-pinned

Static SHA-256 Pinning Workflow:
  Each direct-fetch `ArtifactSpec` supports an optional static `expected_sha256`
  hex digest. When `expected_sha256` is populated, `--fetch` and `--verify` enforce
  that exact digest rather than Trust-On-First-Use (TOFU). Passing `--require-pinned`
  hard-fails any `--fetch`, `--verify`, or `--pin-status` invocation if any targeted
  direct artifact lacks a static `expected_sha256` pin. Never fabricate unverified
  hashes; obtain digests from an audited download or upstream release checksum file.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional


REPO_ROOT = Path(__file__).resolve().parent.parent
EXTERNAL_DIR = REPO_ROOT / "corpus" / "external"
MANIFEST_PATH = EXTERNAL_DIR / "external_manifest.json"
USER_AGENT = "libwebgrep-corpus-fetcher/0.1.0 (+https://github.com/libwebgrep)"


@dataclasses.dataclass(frozen=True)
class ArtifactSpec:
    rel_path: str
    url: str
    description: str
    expected_sha256: Optional[str] = None
    expected_min_bytes: int = 1024


@dataclasses.dataclass(frozen=True)
class CorpusEntry:
    name: str
    title: str
    tier: str
    mode: str  # "direct" (HTTP opt-in) or "manual" (large scale recipe)
    spdx: str
    license_note: str
    attribution: str
    homepage: str
    approx_size: str
    artifacts: List[ArtifactSpec]
    manual_instructions: Optional[str] = None


CATALOG: Dict[str, CorpusEntry] = {
    "gutenberg-sherlock": CorpusEntry(
        name="gutenberg-sherlock",
        title="Project Gutenberg — Sherlock Holmes Classic Literature",
        tier="tier3-real-prose",
        mode="direct",
        spdx="Public-Domain",
        license_note=(
            "Public Domain in the United States (Project Gutenberg License applies to "
            "header/footer trademark text if redistributed under the PG name)."
        ),
        attribution="Arthur Conan Doyle, Project Gutenberg (#1661, #108, #2852).",
        homepage="https://www.gutenberg.org/",
        approx_size="~1.5 MiB",
        artifacts=[
            ArtifactSpec(
                rel_path="gutenberg/pg1661_adventures_of_sherlock_holmes.txt",
                url="https://www.gutenberg.org/cache/epub/1661/pg1661.txt",
                description="The Adventures of Sherlock Holmes (UTF-8 plain text)",
                expected_min_bytes=500_000,
            ),
            ArtifactSpec(
                rel_path="gutenberg/pg108_return_of_sherlock_holmes.txt",
                url="https://www.gutenberg.org/cache/epub/108/pg108.txt",
                description="The Return of Sherlock Holmes (UTF-8 plain text)",
                expected_min_bytes=500_000,
            ),
            ArtifactSpec(
                rel_path="gutenberg/pg2852_hound_of_the_baskervilles.txt",
                url="https://www.gutenberg.org/cache/epub/2852/pg2852.txt",
                description="The Hound of the Baskervilles (UTF-8 plain text)",
                expected_min_bytes=300_000,
            ),
        ],
    ),
    "ietf-rfcs": CorpusEntry(
        name="ietf-rfcs",
        title="IETF Canonical RFC Specifications (HTTP, JSON, URI, TLS)",
        tier="tier3-real-specs",
        mode="direct",
        spdx="BSD-3-Clause",
        license_note=(
            "Published under IETF Trust Legal Provisions (TLP 5.0); code components "
            "under Revised BSD License, text freely redistributable verbatim."
        ),
        attribution="IETF / RFC Editor (RFC 9110, RFC 8259, RFC 3986, RFC 8446).",
        homepage="https://www.rfc-editor.org/",
        approx_size="~1.1 MiB",
        artifacts=[
            ArtifactSpec(
                rel_path="ietf/rfc9110_http_semantics.txt",
                url="https://www.rfc-editor.org/rfc/rfc9110.txt",
                description="RFC 9110: HTTP Semantics",
                expected_min_bytes=400_000,
            ),
            ArtifactSpec(
                rel_path="ietf/rfc8259_json.txt",
                url="https://www.rfc-editor.org/rfc/rfc8259.txt",
                description="RFC 8259: The JavaScript Object Notation (JSON) Data Interchange Format",
                expected_min_bytes=25_000,
            ),
            ArtifactSpec(
                rel_path="ietf/rfc3986_uri.txt",
                url="https://www.rfc-editor.org/rfc/rfc3986.txt",
                description="RFC 3986: Uniform Resource Identifier (URI): Generic Syntax",
                expected_min_bytes=100_000,
            ),
            ArtifactSpec(
                rel_path="ietf/rfc8446_tls13.txt",
                url="https://www.rfc-editor.org/rfc/rfc8446.txt",
                description="RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3",
                expected_min_bytes=300_000,
            ),
        ],
    ),
    "unicode-ucd": CorpusEntry(
        name="unicode-ucd",
        title="Unicode Character Database (UnicodeData.txt, Unicode 16.0.0)",
        tier="tier3-real-ucd",
        mode="direct",
        spdx="Unicode-3.0",
        license_note="Unicode License v3 (https://www.unicode.org/license.txt).",
        attribution="The Unicode Consortium (Unicode 16.0.0 UCD).",
        homepage="https://www.unicode.org/Public/16.0.0/ucd/",
        approx_size="~2.0 MiB",
        artifacts=[
            ArtifactSpec(
                rel_path="ucd/UnicodeData-16.0.0.txt",
                url="https://www.unicode.org/Public/16.0.0/ucd/UnicodeData.txt",
                description="Unicode 16.0.0 UnicodeData.txt (mirrors BurntSushi rebar UCD haystack)",
                expected_min_bytes=1_500_000,
            ),
        ],
    ),
    "opensubtitles": CorpusEntry(
        name="opensubtitles",
        title="OPUS OpenSubtitles Monolingual Scale Corpus (EN / RU / ZH)",
        tier="tier3-scale-manual",
        mode="manual",
        spdx="CC-BY-4.0",
        license_note=(
            "OPUS OpenSubtitles corpus terms (research/benchmarking; respect OpenSubtitles.org "
            "attribution requirements — never commit into git)."
        ),
        attribution="Lison & Tiedemann (LREC 2016), OPUS OpenSubtitles.",
        homepage="https://opus.nlpl.eu/OpenSubtitles.php",
        approx_size="2–13 GiB uncompressed",
        artifacts=[],
        manual_instructions=(
            "1. Download the monolingual text extract (e.g. en.txt.gz, ru.txt.gz, zh_cn.txt.gz) from:\n"
            "   https://opus.nlpl.eu/OpenSubtitles-v2018.php\n"
            "2. Decompress into: corpus/external/opensubtitles/en.txt\n"
            "3. Register SHA-256 locally without network access:\n"
            "   python3 scripts/fetch_real_corpora.py --register corpus/external/opensubtitles/en.txt "
            "--corpus opensubtitles\n"
            "4. Run warm/cold CLI benchmarks against it via:\n"
            "   zig build bench-cli -- --mode both --rounds 5"
        ),
    ),
    "pizza-chili": CorpusEntry(
        name="pizza-chili",
        title="Pizza&Chili Standard Text Indexing Corpus (sources, english, xml, dna, proteins)",
        tier="tier3-scale-manual",
        mode="manual",
        spdx="Academic-Open",
        license_note="Public research corpus curated by U. Chile & U. Pisa; check per-file source notices.",
        attribution="Ferragina & Navarro, Pizza&Chili Corpus.",
        homepage="https://pizzachili.dcc.uchile.cl/texts.html",
        approx_size="200 MiB – 2 GiB",
        artifacts=[],
        manual_instructions=(
            "1. Download 200 MiB slices (sources.200MB.gz, english.200MB.gz, dblp.xml.200MB.gz,\n"
            "   dna.200MB.gz, proteins.200MB.gz) from https://pizzachili.dcc.uchile.cl/texts.html\n"
            "2. Decompress into: corpus/external/pizza_chili/\n"
            "3. Register local SHA-256 digests:\n"
            "   python3 scripts/fetch_real_corpora.py --register corpus/external/pizza_chili/english.200MB "
            "--corpus pizza-chili"
        ),
    ),
    "linux-kernel": CorpusEntry(
        name="linux-kernel",
        title="Linux Kernel Source Tree (BurntSushi ripgrep Traversal & .gitignore Regime)",
        tier="tier3-scale-manual",
        mode="manual",
        spdx="GPL-2.0-only",
        license_note="GNU General Public License v2.0 only (external benchmark target, never bundled).",
        attribution="Linux Kernel Developers (kernel.org).",
        homepage="https://www.kernel.org/",
        approx_size="~1.4 GiB unpacked (~85k files)",
        artifacts=[],
        manual_instructions=(
            "1. Obtain a pinned LTS tarball from https://cdn.kernel.org/pub/linux/kernel/v6.x/ and verify\n"
            "   its upstream sha256sums.asc signature.\n"
            "2. Extract into: corpus/external/linux/\n"
            "3. (Optional, matching BurntSushi ripgrep methodology) Run `make defconfig && make -j$(nproc)`\n"
            "   to populate gitignored `.o`/`.cmd` build artifacts for dirty-tree traversal benchmarks.\n"
            "4. Run directory-walk benchmarks against corpus/external/linux/."
        ),
    ),
    "loghub": CorpusEntry(
        name="loghub",
        title="Loghub / Loghub-2.0 System Log Benchmark Collection",
        tier="tier3-scale-manual",
        mode="manual",
        spdx="MIT",
        license_note="Loghub collection released for research under MIT / Zenodo dataset licenses.",
        attribution="Zhu et al., Loghub (ICSE / ISSRE / Zenodo).",
        homepage="https://github.com/logpai/loghub",
        approx_size="100 MiB – 16 GiB",
        artifacts=[],
        manual_instructions=(
            "1. Download sanitized log datasets (HDFS, Linux, OpenSSH, Apache, Spark, BGL) from\n"
            "   https://github.com/logpai/loghub or its linked Zenodo record.\n"
            "2. Place extracted `.log` files under: corpus/external/loghub/\n"
            "3. Register files for offline SHA-256 verification:\n"
            "   python3 scripts/fetch_real_corpora.py --register corpus/external/loghub/<file>.log "
            "--corpus loghub"
        ),
    ),
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def safe_target_path(rel_path: str) -> Path:
    dest = (EXTERNAL_DIR / rel_path).resolve()
    root = EXTERNAL_DIR.resolve()
    try:
        dest.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"Refusing path outside corpus/external/: {rel_path}") from exc
    return dest


def validate_https_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"Only explicit HTTPS URLs are permitted, got: {url!r}")


def load_manifest() -> Dict[str, object]:
    if not MANIFEST_PATH.exists():
        return {"schema_version": 1, "entries": {}}
    with MANIFEST_PATH.open("r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
        raise ValueError(f"Malformed external manifest: {MANIFEST_PATH}")
    return data


def save_manifest(manifest: Dict[str, object]) -> None:
    EXTERNAL_DIR.mkdir(parents=True, exist_ok=True)
    tmp_fd, tmp_name = tempfile.mkstemp(prefix=".manifest.", suffix=".tmp", dir=str(EXTERNAL_DIR))
    try:
        with os.fdopen(tmp_fd, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2, sort_keys=True)
            f.write("\n")
        os.replace(tmp_name, MANIFEST_PATH)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def download_artifact(spec: ArtifactSpec, timeout: int, force: bool) -> Dict[str, object]:
    validate_https_url(spec.url)
    dest = safe_target_path(spec.rel_path)
    dest.parent.mkdir(parents=True, exist_ok=True)

    if dest.exists() and not force:
        size = dest.stat().st_size
        digest = sha256_file(dest)
        if spec.expected_sha256 and digest != spec.expected_sha256:
            raise RuntimeError(
                f"Existing file SHA-256 mismatch for {spec.rel_path}: "
                f"got {digest}, expected {spec.expected_sha256}. Re-run with --force."
            )
        print(f"  [cached] {spec.rel_path} ({size:,} B, sha256={digest[:16]}...)")
        return {"size_bytes": size, "sha256": digest, "cached": True}

    req = urllib.request.Request(spec.url, headers={"User-Agent": USER_AGENT})
    tmp_fd, tmp_name = tempfile.mkstemp(prefix=".fetch.", suffix=".tmp", dir=str(dest.parent))
    hasher = hashlib.sha256()
    total = 0
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp, os.fdopen(tmp_fd, "wb") as out:
            while True:
                buf = resp.read(65536)
                if not buf:
                    break
                out.write(buf)
                hasher.update(buf)
                total += len(buf)
        digest = hasher.hexdigest()
        if total < spec.expected_min_bytes:
            raise RuntimeError(
                f"Downloaded payload too small for {spec.rel_path}: "
                f"{total} B < {spec.expected_min_bytes} B"
            )
        if spec.expected_sha256 and digest != spec.expected_sha256:
            raise RuntimeError(
                f"SHA-256 mismatch for {spec.rel_path}: got {digest}, expected {spec.expected_sha256}"
            )
        os.replace(tmp_name, dest)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

    print(f"  [fetched] {spec.rel_path} ({total:,} B, sha256={digest[:16]}...)")
    return {"size_bytes": total, "sha256": digest, "cached": False}


def cmd_list() -> int:
    print("Cataloged Real-World External Corpora (Optional Tier 3 — Opt-In Only)\n")
    print(f"{'NAME':<20} {'MODE':<8} {'LICENSE':<16} {'APPROX SIZE':<22} TITLE")
    print("-" * 104)
    for entry in CATALOG.values():
        print(
            f"{entry.name:<20} {entry.mode:<8} {entry.spdx:<16} "
            f"{entry.approx_size:<22} {entry.title}"
        )
    print("\nNote: Zero network requests are made unless --fetch <name|all> --accept-licenses is passed.")
    return 0


def cmd_instructions(selected: Optional[str]) -> int:
    entries = [CATALOG[selected]] if selected else [e for e in CATALOG.values() if e.mode == "manual"]
    for entry in entries:
        print(f"=== {entry.name}: {entry.title} ===")
        print(f"License:     {entry.spdx} — {entry.license_note}")
        print(f"Attribution: {entry.attribution}")
        print(f"Homepage:    {entry.homepage}")
        print(f"Size:        {entry.approx_size}")
        if entry.manual_instructions:
            print("Setup steps:")
            print(entry.manual_instructions)
        else:
            print(
                f"Direct opt-in fetch: python3 scripts/fetch_real_corpora.py "
                f"--fetch {entry.name} --accept-licenses"
            )
        print()
    return 0


def cmd_fetch(
    names: List[str],
    accept_licenses: bool,
    timeout: int,
    force: bool,
    require_pinned: bool = False,
) -> int:
    if not accept_licenses:
        print(
            "ERROR: Downloading external corpora requires explicit --accept-licenses confirmation.\n"
            "Inspect licenses first with: python3 scripts/fetch_real_corpora.py --list",
            file=sys.stderr,
        )
        return 2

    if "all" in names:
        targets = [e for e in CATALOG.values() if e.mode == "direct"]
    else:
        targets = []
        for n in names:
            if n not in CATALOG:
                print(f"ERROR: Unknown corpus '{n}'. Run --list to see valid names.", file=sys.stderr)
                return 2
            entry = CATALOG[n]
            if entry.mode != "direct":
                print(
                    f"NOTE: '{n}' is a multi-GB manual corpus. Printing instructions instead:\n"
                    f"{entry.manual_instructions}\n"
                )
                continue
            targets.append(entry)

    if require_pinned:
        unpinned = [
            f"{entry.name}:{spec.rel_path}"
            for entry in targets
            for spec in entry.artifacts
            if not spec.expected_sha256
        ]
        if unpinned:
            print(
                "ERROR: --require-pinned refused fetch because the following direct artifact(s) "
                "lack a static expected_sha256 pin in scripts/fetch_real_corpora.py:",
                file=sys.stderr,
            )
            for item in unpinned:
                print(f"  - {item}", file=sys.stderr)
            print(
                "Populate verified expected_sha256 digests in CATALOG before using --require-pinned.",
                file=sys.stderr,
            )
            return 2

    manifest = load_manifest()
    entries_map = manifest["entries"]
    assert isinstance(entries_map, dict)

    for entry in targets:
        print(f"[{entry.name}] {entry.title} ({entry.spdx})")
        for spec in entry.artifacts:
            try:
                res = download_artifact(spec, timeout=timeout, force=force)
            except (urllib.error.URLError, OSError, RuntimeError, ValueError) as exc:
                print(f"  [ERROR] {spec.rel_path}: {exc}", file=sys.stderr)
                return 1
            entries_map[spec.rel_path] = {
                "corpus": entry.name,
                "tier": entry.tier,
                "url": spec.url,
                "description": spec.description,
                "spdx": entry.spdx,
                "attribution": entry.attribution,
                "size_bytes": res["size_bytes"],
                "sha256": res["sha256"],
                "recorded_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }

    save_manifest(manifest)
    print(f"\nUpdated external manifest: {MANIFEST_PATH.relative_to(REPO_ROOT)}")
    return 0


def cmd_register(file_path: str, corpus_name: str) -> int:
    if corpus_name not in CATALOG:
        print(f"ERROR: Unknown corpus '{corpus_name}'. Run --list.", file=sys.stderr)
        return 2
    p = Path(file_path).resolve()
    root = EXTERNAL_DIR.resolve()
    try:
        rel = p.relative_to(root)
    except ValueError:
        print(f"ERROR: File must reside under {EXTERNAL_DIR}", file=sys.stderr)
        return 2
    if not p.is_file():
        print(f"ERROR: File not found: {p}", file=sys.stderr)
        return 2

    entry = CATALOG[corpus_name]
    digest = sha256_file(p)
    size = p.stat().st_size
    manifest = load_manifest()
    entries_map = manifest["entries"]
    assert isinstance(entries_map, dict)
    entries_map[rel.as_posix()] = {
        "corpus": entry.name,
        "tier": entry.tier,
        "url": entry.homepage,
        "description": f"Manually registered {entry.title}",
        "spdx": entry.spdx,
        "attribution": entry.attribution,
        "size_bytes": size,
        "sha256": digest,
        "recorded_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    save_manifest(manifest)
    print(f"Registered {rel.as_posix()} ({size:,} B, sha256={digest})")
    return 0


def _direct_spec_by_rel_path() -> Dict[str, ArtifactSpec]:
    out: Dict[str, ArtifactSpec] = {}
    for entry in CATALOG.values():
        if entry.mode == "direct":
            for spec in entry.artifacts:
                out[spec.rel_path] = spec
    return out


def cmd_verify(require_pinned: bool = False) -> int:
    if not MANIFEST_PATH.exists():
        print(
            "No external corpora fetched or registered yet "
            f"({MANIFEST_PATH.relative_to(REPO_ROOT)} not present). Nothing to verify (PASS)."
        )
        return 0
    manifest = load_manifest()
    entries_map = manifest["entries"]
    assert isinstance(entries_map, dict)
    if not entries_map:
        print("External manifest has 0 entries (PASS).")
        return 0

    direct_specs = _direct_spec_by_rel_path()
    failures = 0
    checked = 0
    for rel_path, meta in sorted(entries_map.items()):
        checked += 1
        dest = safe_target_path(rel_path)
        if not dest.is_file():
            print(f"  [FAIL] missing: {rel_path}", file=sys.stderr)
            failures += 1
            continue
        actual_size = dest.stat().st_size
        actual_sha = sha256_file(dest)
        exp_sha = meta.get("sha256")
        exp_size = meta.get("size_bytes")
        spec = direct_specs.get(rel_path)
        if actual_sha != exp_sha or actual_size != exp_size:
            print(
                f"  [FAIL] mismatch: {rel_path} "
                f"(size {actual_size} vs {exp_size}, sha256 {actual_sha} vs {exp_sha})",
                file=sys.stderr,
            )
            failures += 1
        elif spec is not None and spec.expected_sha256 and actual_sha != spec.expected_sha256:
            print(
                f"  [FAIL] static pin mismatch: {rel_path} "
                f"(got {actual_sha}, pinned {spec.expected_sha256})",
                file=sys.stderr,
            )
            failures += 1
        elif require_pinned and spec is not None and not spec.expected_sha256:
            print(
                f"  [FAIL] unpinned direct artifact (--require-pinned): {rel_path}",
                file=sys.stderr,
            )
            failures += 1
        else:
            print(f"  [PASS] {rel_path} ({actual_size:,} B, sha256={actual_sha[:16]}...)")

    print(f"\nVerified {checked} external artifact(s): {checked - failures} passed, {failures} failed.")
    return 1 if failures else 0


def cmd_pin_status(require_pinned: bool = False) -> int:
    print("SHA-256 Pin Coverage for Direct-Fetch Tier 3 Artifacts (Offline Inspection)\n")
    pinned = 0
    total = 0
    for entry in CATALOG.values():
        if entry.mode != "direct":
            continue
        for spec in entry.artifacts:
            total += 1
            if spec.expected_sha256:
                pinned += 1
                state = f"PINNED ({spec.expected_sha256[:16]}...)"
            else:
                state = "UNPINNED (recorded on first verified --fetch)"
            print(f"  {entry.name:<20} {spec.rel_path:<52} {state}")
    print(f"\nSummary: {pinned}/{total} direct artifacts have static expected_sha256 pins.")
    if require_pinned and pinned < total:
        print(
            f"ERROR: --require-pinned failed ({total - pinned} direct artifact(s) lack static SHA-256 pins).",
            file=sys.stderr,
        )
        return 1
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Optional opt-in fetcher & SHA-256 verifier for Tier 3 real-world corpora."
    )
    parser.add_argument("--list", action="store_true", help="List cataloged corpora and licenses (offline)")
    parser.add_argument("--pin-status", action="store_true", help="Report static SHA-256 pin coverage for direct artifacts (offline)")
    parser.add_argument(
        "--require-pinned",
        action="store_true",
        help="Require static expected_sha256 pins on direct artifacts (enforced by --fetch, --verify, --pin-status)",
    )
    parser.add_argument(
        "--instructions",
        nargs="?",
        const="",
        default=None,
        metavar="CORPUS",
        help="Print manual acquisition recipes for large Tier 3 corpora (offline)",
    )
    parser.add_argument(
        "--fetch",
        nargs="+",
        metavar="NAME",
        help="Opt-in download direct corpus name(s) or 'all' (requires --accept-licenses)",
    )
    parser.add_argument(
        "--accept-licenses",
        action="store_true",
        help="Confirm acceptance of upstream open-source / public-domain corpus licenses",
    )
    parser.add_argument("--force", action="store_true", help="Re-download even if file already exists")
    parser.add_argument("--timeout", type=int, default=30, help="HTTP request timeout in seconds (default: 30)")
    parser.add_argument(
        "--register",
        metavar="FILE",
        help="Register a manually downloaded file under corpus/external/ into external_manifest.json",
    )
    parser.add_argument("--corpus", metavar="NAME", help="Catalog corpus name used with --register")
    parser.add_argument("--verify", action="store_true", help="Verify SHA-256 digests of local external corpora (offline)")

    args = parser.parse_args(argv)

    if args.list:
        return cmd_list()
    if args.pin_status:
        return cmd_pin_status(require_pinned=args.require_pinned)
    if args.instructions is not None:
        sel = args.instructions if args.instructions else None
        if sel and sel not in CATALOG:
            print(f"ERROR: Unknown corpus '{sel}'. Run --list.", file=sys.stderr)
            return 2
        return cmd_instructions(sel)
    if args.verify:
        return cmd_verify(require_pinned=args.require_pinned)
    if args.register:
        if not args.corpus:
            print("ERROR: --register requires --corpus <name>.", file=sys.stderr)
            return 2
        return cmd_register(args.register, args.corpus)
    if args.fetch:
        return cmd_fetch(
            args.fetch,
            args.accept_licenses,
            args.timeout,
            args.force,
            require_pinned=args.require_pinned,
        )

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
