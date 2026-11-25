#!/usr/bin/env python3
"""
Standalone CLI Conformance & OS-Walk Edge-Case Test Suite (wg-cli vs rg).

Uses strictly Python 3.11+ stdlib and ephemeral `tempfile.TemporaryDirectory()`
workspaces (zero leftover files in repo or /tmp).

Coverage:
  1. Stdin pipe (implicit & explicit `-`) and multi-target paths (`fileA fileB`, `-I`, `-H`, `-c`).
  2. Early broken pipe (`EPIPE`: large stream closed after 1st line, like `| head -n 1`).
  3. Exit code `2` + non-empty `stderr` + empty `stdout` parity (invalid regex, invalid flag, missing file).
  4. Real OS filesystem hazards:
     - `chmod 0o000` unreadable file & subdirectory (`EACCES`, skipped only if `geteuid() == 0`)
     - `-L` symlink loop (`ln -s . self_loop`) without hanging
     - dangling symlink (default and `-L`)
     - named FIFO (`os.mkfifo`) skipped cleanly during directory walk without hanging
     - raw non-UTF-8 POSIX filename (`b"bad_\\xff\\xfe.txt"`)
  5. Procedural 14 MiB file (`>= 12 MiB` `window_map` threshold):
     - `\\r\\n` straddling the exact `8 MiB` window boundary (`--mmap -n` vs `--no-mmap -n` vs `rg -n`)
     - mid-window NUL byte at `9 MiB` under default binary-quit and `-a -n`
  6. `wg-cli`-only codec/encoding full-output checks (`utf-32le`, `utf-32be`, `.zlib`) verified
     against canonical UTF-8 / uncompressed fixtures with `rg`.
"""

from __future__ import annotations

import argparse
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_WG_BIN = REPO_ROOT.parent / "libwebgrep" / "zig-out" / "bin" / "wg-cli"
DEFAULT_RG_BIN = Path("/usr/bin/rg") if Path("/usr/bin/rg").is_file() else Path(shutil.which("rg") or "/usr/bin/rg")


def clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
        "TZ": "UTC",
    }


def run_cmd(
    cmd: list[str | bytes],
    cwd: Path | bytes,
    env: dict[str, str],
    stdin_data: bytes | None = None,
    timeout: float = 15.0,
) -> tuple[int, bytes, bytes]:
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        input=stdin_data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


class EdgeTestRunner:
    def __init__(self, wg_bin: Path, rg_bin: Path, verbose: bool = False) -> None:
        self.wg_bin = wg_bin
        self.rg_bin = rg_bin
        self.verbose = verbose
        self.env = clean_env()
        self.passed = 0
        self.failed = 0
        self.skipped = 0

    def _pass(self, name: str, detail: str = "") -> None:
        self.passed += 1
        suffix = f" ({detail})" if detail else ""
        print(f"  [PASS] {name}{suffix}")

    def _fail(self, name: str, reason: str) -> None:
        self.failed += 1
        print(f"  [FAIL] {name}: {reason}", file=sys.stderr)

    def _skip(self, name: str, reason: str) -> None:
        self.skipped += 1
        print(f"  [SKIP] {name}: {reason}")

    def _assert_parity(
        self,
        name: str,
        args: list[str | bytes],
        cwd: Path | bytes,
        stdin_data: bytes | None = None,
        sort_lines: bool = False,
        require_rc: int | None = None,
        require_nonempty_stderr: bool | None = None,
        timeout: float = 15.0,
    ) -> None:
        wg_cmd: list[str | bytes] = [str(self.wg_bin), "--no-config", *args]
        rg_cmd: list[str | bytes] = [str(self.rg_bin), "--no-config", *args]
        try:
            wg_rc, wg_out, wg_err = run_cmd(wg_cmd, cwd=cwd, env=self.env, stdin_data=stdin_data, timeout=timeout)
            rg_rc, rg_out, rg_err = run_cmd(rg_cmd, cwd=cwd, env=self.env, stdin_data=stdin_data, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            self._fail(name, f"TIMEOUT after {timeout}s: {exc.cmd}")
            return

        wg_cmp = b"\n".join(sorted(wg_out.split(b"\n"))) if sort_lines else wg_out
        rg_cmp = b"\n".join(sorted(rg_out.split(b"\n"))) if sort_lines else rg_out

        wg_has_err = len(wg_err.strip()) > 0
        rg_has_err = len(rg_err.strip()) > 0

        errs: list[str] = []
        if wg_rc != rg_rc:
            errs.append(f"rc wg={wg_rc} vs rg={rg_rc}")
        if require_rc is not None and wg_rc != require_rc:
            errs.append(f"expected rc={require_rc}, got wg={wg_rc} rg={rg_rc}")
        if wg_cmp != rg_cmp:
            errs.append(f"stdout mismatch: wg={wg_out[:180]!r} vs rg={rg_out[:180]!r}")
        if wg_has_err != rg_has_err:
            errs.append(
                f"stderr presence wg={wg_has_err} ({wg_err[:120]!r}) vs rg={rg_has_err} ({rg_err[:120]!r})"
            )
        if require_nonempty_stderr is True and not wg_has_err:
            errs.append("expected non-empty stderr on wg-cli")
        if require_nonempty_stderr is False and wg_has_err:
            errs.append(f"expected empty stderr, got wg_err={wg_err[:120]!r}")

        if errs:
            self._fail(name, "; ".join(errs))
        else:
            self._pass(name, f"rc={wg_rc}, bytes={len(wg_out)}")

    # ------------------------------------------------------------------
    # 1. Stdin pipe, explicit `-`, and multi-target paths (+ -I / -H)
    # ------------------------------------------------------------------
    def test_stdin_and_multipath(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wg_edge_stdin_") as td:
            root = Path(td)
            payload = b"alpha line one\nbeta NEEDLE_HIT two\ngamma line three\ndelta NEEDLE_HIT four\n"

            self._assert_parity(
                "stdin_implicit_pipe",
                ["-n", "-F", "NEEDLE_HIT"],
                cwd=root,
                stdin_data=payload,
                require_rc=0,
                require_nonempty_stderr=False,
            )
            self._assert_parity(
                "stdin_explicit_dash_nb",
                ["-n", "-b", "-F", "NEEDLE_HIT", "-"],
                cwd=root,
                stdin_data=payload,
                require_rc=0,
                require_nonempty_stderr=False,
            )
            self._assert_parity(
                "stdin_zero_match_rc1",
                ["-n", "-F", "NO_SUCH_NEEDLE_XYZ", "-"],
                cwd=root,
                stdin_data=payload,
                require_rc=1,
                require_nonempty_stderr=False,
            )

            fa = root / "fileA.txt"
            fb = root / "fileB.txt"
            fa.write_bytes(b"a1 plain\na2 MULTI_TARGET_HIT first\na3 tail\n")
            fb.write_bytes(b"b1 MULTI_TARGET_HIT second\nb2 plain\nb3 MULTI_TARGET_HIT third\n")

            self._assert_parity(
                "multipath_default_prefix",
                ["-n", "-F", "-j", "1", "MULTI_TARGET_HIT", "fileA.txt", "fileB.txt"],
                cwd=root,
                require_rc=0,
                require_nonempty_stderr=False,
            )
            self._assert_parity(
                "multipath_no_filename_I",
                ["-n", "-I", "-F", "-j", "1", "MULTI_TARGET_HIT", "fileA.txt", "fileB.txt"],
                cwd=root,
                require_rc=0,
                require_nonempty_stderr=False,
            )
            self._assert_parity(
                "singlepath_with_filename_H",
                ["-n", "-H", "-F", "-j", "1", "MULTI_TARGET_HIT", "fileA.txt"],
                cwd=root,
                require_rc=0,
                require_nonempty_stderr=False,
            )
            self._assert_parity(
                "multipath_count_c",
                ["-c", "-F", "-j", "1", "MULTI_TARGET_HIT", "fileA.txt", "fileB.txt"],
                cwd=root,
                require_rc=0,
                require_nonempty_stderr=False,
            )

    # ------------------------------------------------------------------
    # 2. Early broken pipe (EPIPE: `wg-cli ... | head -n 1`)
    # ------------------------------------------------------------------
    def test_epipe_early_close(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wg_edge_epipe_") as td:
            root = Path(td)
            big = root / "epipe_stream.txt"
            # ~3.6 MiB of matching lines so stdout pipe buffer (64 KiB) fills and triggers EPIPE
            with big.open("wb") as fp:
                block = b"".join(f"EPIPE_MATCH_LINE_{i:06d}_payload_padding_0123456789\n".encode("ascii") for i in range(1000))
                for _ in range(70):
                    fp.write(block)

            proc = subprocess.Popen(
                [str(self.wg_bin), "--no-config", "-n", "-F", "-j", "1", "EPIPE_MATCH_LINE_", str(big)],
                cwd=str(root),
                env=self.env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            assert proc.stdout is not None and proc.stderr is not None
            try:
                first_line = proc.stdout.readline()
                proc.stdout.close()
                err_bytes = proc.stderr.read()
                proc.stderr.close()
                rc = proc.wait(timeout=15.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                self._fail("epipe_early_close", "wg-cli hung after stdout pipe closed")
                return

            expected_first = b"1:EPIPE_MATCH_LINE_000000_payload_padding_0123456789\n"
            errs: list[str] = []
            if first_line != expected_first:
                errs.append(f"first_line={first_line!r} != {expected_first!r}")
            if err_bytes.strip():
                errs.append(f"unexpected stderr on EPIPE: {err_bytes[:200]!r}")
            if rc not in (0, -signal.SIGPIPE, 128 + signal.SIGPIPE):
                errs.append(f"unexpected exit code on EPIPE: rc={rc}")
            if errs:
                self._fail("epipe_early_close", "; ".join(errs))
            else:
                self._pass("epipe_early_close", f"rc={rc}, stderr=empty")

    # ------------------------------------------------------------------
    # 3. Exit code 2 + non-empty stderr + empty stdout parity
    # ------------------------------------------------------------------
    def test_exit_code_2_errors(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wg_edge_rc2_") as td:
            root = Path(td)
            f = root / "sample.txt"
            f.write_text("hello world\n", encoding="utf-8")

            self._assert_parity(
                "rc2_invalid_regex",
                ["-n", "[unclosed", "sample.txt"],
                cwd=root,
                require_rc=2,
                require_nonempty_stderr=True,
            )
            self._assert_parity(
                "rc2_invalid_flag",
                ["--nonexistent-flag-xyz-9917", "hello", "sample.txt"],
                cwd=root,
                require_rc=2,
                require_nonempty_stderr=True,
            )
            self._assert_parity(
                "rc2_missing_file",
                ["-n", "-F", "hello", "does_not_exist_9917.txt"],
                cwd=root,
                require_rc=2,
                require_nonempty_stderr=True,
            )

    # ------------------------------------------------------------------
    # 4. Real OS walker hazards (EACCES, -L loop, dangling symlink, FIFO, non-UTF-8 path)
    # ------------------------------------------------------------------
    def test_os_walker_hazards(self) -> None:
        # 4a. chmod 0o000 unreadable file & subdirectory (EACCES)
        if os.geteuid() == 0:
            self._skip("walker_eacces_chmod_000", "running as uid=0 (root bypasses chmod 000)")
        else:
            with tempfile.TemporaryDirectory(prefix="wg_edge_eacces_") as td:
                root = Path(td)
                good = root / "readable.txt"
                bad_file = root / "unreadable.txt"
                bad_dir = root / "unreadable_dir"
                bad_dir.mkdir()
                bad_nested = bad_dir / "hidden_inside.txt"

                good.write_text("HAZARD_NEEDLE in readable\n", encoding="utf-8")
                bad_file.write_text("HAZARD_NEEDLE in unreadable\n", encoding="utf-8")
                bad_nested.write_text("HAZARD_NEEDLE in unreadable dir\n", encoding="utf-8")

                os.chmod(bad_file, 0o000)
                os.chmod(bad_dir, 0o000)
                try:
                    self._assert_parity(
                        "walker_eacces_chmod_000",
                        ["-n", "-F", "--sort", "path", "-j", "1", "HAZARD_NEEDLE", "."],
                        cwd=root,
                        require_rc=2,
                        require_nonempty_stderr=True,
                    )
                finally:
                    os.chmod(bad_dir, 0o755)
                    os.chmod(bad_file, 0o644)

        # 4b. -L symlink loop (`ln -s . self_loop`)
        with tempfile.TemporaryDirectory(prefix="wg_edge_symloop_") as td:
            root = Path(td)
            (root / "ok.txt").write_text("SYMLOOP_NEEDLE line\n", encoding="utf-8")
            os.symlink(".", root / "self_loop")
            self._assert_parity(
                "walker_follow_symlink_loop",
                ["-L", "-n", "-F", "--sort", "path", "-j", "1", "SYMLOOP_NEEDLE", "."],
                cwd=root,
                require_nonempty_stderr=True,
                timeout=10.0,
            )

        # 4c. Dangling symlink (default no-follow AND -L follow)
        with tempfile.TemporaryDirectory(prefix="wg_edge_dangling_") as td:
            root = Path(td)
            (root / "good.txt").write_text("DANGLE_NEEDLE ok\n", encoding="utf-8")
            os.symlink("missing_target_9917.txt", root / "dangling.txt")

            self._assert_parity(
                "walker_dangling_symlink_default",
                ["-n", "-F", "--sort", "path", "-j", "1", "DANGLE_NEEDLE", "."],
                cwd=root,
                require_rc=0,
                require_nonempty_stderr=False,
            )
            self._assert_parity(
                "walker_dangling_symlink_follow_L",
                ["-L", "-n", "-F", "--sort", "path", "-j", "1", "DANGLE_NEEDLE", "."],
                cwd=root,
                require_nonempty_stderr=True,
            )

        # 4d. Named FIFO (`os.mkfifo`) must be skipped cleanly during walk without hanging
        with tempfile.TemporaryDirectory(prefix="wg_edge_fifo_") as td:
            root = Path(td)
            (root / "regular.txt").write_text("FIFO_WALK_NEEDLE ok\n", encoding="utf-8")
            os.mkfifo(root / "never_open.fifo")

            self._assert_parity(
                "walker_named_fifo_no_hang",
                ["-n", "-F", "--sort", "path", "-j", "1", "FIFO_WALK_NEEDLE", "."],
                cwd=root,
                require_rc=0,
                require_nonempty_stderr=False,
                timeout=10.0,
            )

        # 4e. Raw non-UTF-8 POSIX filename (`b"bad_\xff\xfe.txt"`)
        with tempfile.TemporaryDirectory(prefix="wg_edge_nonutf8_") as td:
            root_b = os.fsencode(td)
            bad_path = os.path.join(root_b, b"bad_\xff\xfe.txt")
            good_path = os.path.join(root_b, b"good_ascii.txt")
            try:
                with open(bad_path, "wb") as fp:
                    fp.write(b"NONUTF8_PATH_NEEDLE in raw bytes filename\n")
                with open(good_path, "wb") as fp:
                    fp.write(b"NONUTF8_PATH_NEEDLE in ascii filename\n")
            except OSError as exc:
                self._skip("walker_non_utf8_filename", f"filesystem rejected non-UTF-8 filename: {exc}")
            else:
                self._assert_parity(
                    "walker_non_utf8_filename",
                    ["-n", "-F", "--sort", "path", "-j", "1", "NONUTF8_PATH_NEEDLE", "."],
                    cwd=root_b,
                    require_rc=0,
                    require_nonempty_stderr=False,
                )

    # ------------------------------------------------------------------
    # 5. Procedural 14 MiB file (>= 12 MiB window_map threshold)
    # ------------------------------------------------------------------
    def test_window_map_14mib(self) -> None:
        window_boundary = 8 * 1024 * 1024  # 8 MiB
        target_size = 14 * 1024 * 1024  # 14 MiB (>= 12 MiB window_map activation)

        with tempfile.TemporaryDirectory(prefix="wg_edge_winmap_") as td:
            root = Path(td)

            # 5a. CRLF straddling exact 8 MiB window boundary: '\r' at 8MiB-1, '\n' at 8MiB
            f_crlf = root / "winmap_14m_crlf.txt"
            filler_line = b"a" * 126 + b"\r\n"  # 128 bytes/line
            assert len(filler_line) == 128
            # Build up to window_boundary - 128
            pre_blocks = (window_boundary // 128) - 2
            marker_early = b"WM_HIT_EARLY_" + b"x" * 113 + b"\r\n"  # 128 bytes
            assert len(marker_early) == 128
            # Straddle line: 127 bytes ending with '\r' at index (window_boundary - 1), then '\n' at window_boundary!
            straddle_prefix = b"WM_HIT_8MIB_STRADDLE_" + b"y" * (128 - len(b"WM_HIT_8MIB_STRADDLE_") - 1) + b"\r"
            assert len(straddle_prefix) == 128
            # Check exact position of '\r' in straddle_prefix:
            # 1 line (marker_early=128) + pre_blocks*128 + 128 = window_boundary -> last byte (offset window_boundary - 1) is '\r'!
            after_nl = b"\n" + b"WM_HIT_POST_8MIB_" + b"z" * 109 + b"\r\n"
            tail_blocks = (target_size - window_boundary) // 128 - 2
            marker_late = b"WM_HIT_LATE_" + b"w" * 114 + b"\r\n"

            with f_crlf.open("wb") as fp:
                fp.write(marker_early)
                chunk = filler_line * 1024  # 128 KiB
                rem = pre_blocks
                while rem > 0:
                    take = min(rem, 1024)
                    fp.write(filler_line * take if take < 1024 else chunk)
                    rem -= take
                assert fp.tell() == window_boundary - 128
                fp.write(straddle_prefix)
                assert fp.tell() == window_boundary
                fp.write(after_nl)
                rem2 = tail_blocks
                while rem2 > 0:
                    take = min(rem2, 1024)
                    fp.write(filler_line * take if take < 1024 else chunk)
                    rem2 -= take
                fp.write(marker_late)

            assert f_crlf.stat().st_size >= 12 * 1024 * 1024

            # Compare wg-cli --mmap -n vs wg-cli --no-mmap -n AND vs rg -n
            for flag_name, io_flag in (("mmap", "--mmap"), ("no_mmap", "--no-mmap")):
                self._assert_parity(
                    f"winmap_14m_crlf_{flag_name}",
                    ["-n", io_flag, "-F", "-j", "1", "WM_HIT_", str(f_crlf)],
                    cwd=root,
                    require_rc=0,
                    require_nonempty_stderr=False,
                )

            # Explicit internal equivalence check: wg-cli --mmap -n == wg-cli --no-mmap -n
            rc_m, out_m, err_m = run_cmd(
                [str(self.wg_bin), "--no-config", "-n", "--mmap", "-F", "-j", "1", "WM_HIT_", str(f_crlf)],
                cwd=root,
                env=self.env,
            )
            rc_n, out_n, err_n = run_cmd(
                [str(self.wg_bin), "--no-config", "-n", "--no-mmap", "-F", "-j", "1", "WM_HIT_", str(f_crlf)],
                cwd=root,
                env=self.env,
            )
            if rc_m == rc_n == 0 and out_m == out_n and err_m == err_n == b"":
                self._pass("winmap_14m_mmap_vs_nommap_equiv", f"lines={out_m.count(b'\n')}")
            else:
                self._fail(
                    "winmap_14m_mmap_vs_nommap_equiv",
                    f"rc=({rc_m},{rc_n}) out_eq={out_m == out_n} err=({err_m!r},{err_n!r})",
                )

            # 5b. 14 MiB file with mid-window NUL byte at ~9 MiB (window 2, past 8 MiB)
            nul_dir = root / "nul_sub"
            nul_dir.mkdir()
            f_nul = nul_dir / "winmap_14m_midnul.bin"
            lf_filler = b"p" * 127 + b"\n"
            with f_nul.open("wb") as fp:
                fp.write(b"WM_NUL_BEFORE_line_1\n")
                chunk = lf_filler * 1024
                for _ in range(72):  # 72 * 128 KiB = 9 MiB
                    fp.write(chunk)
                fp.write(b"WM_NUL_INLINE_sentinel_\x00\x01\x02_after\n")
                fp.write(b"WM_NUL_AFTER_line_post_9mib\n")
                for _ in range(40):  # +5 MiB -> ~14 MiB total
                    fp.write(chunk)

            # Under -a (--text): all pre-NUL, inline-NUL, and post-NUL matches emitted with exact line numbers
            self._assert_parity(
                "winmap_14m_midnul_text_mmap",
                ["-a", "-n", "--mmap", "-F", "-j", "1", "WM_NUL_", str(f_nul)],
                cwd=root,
                require_rc=0,
                require_nonempty_stderr=False,
            )
            # Directory walk with default binary-quit: inline NUL at 9 MiB triggers quit identically in wg-cli & rg
            self._assert_parity(
                "winmap_14m_midnul_quit_mmap",
                ["-n", "--mmap", "-F", "-j", "1", "WM_NUL_INLINE", str(nul_dir)],
                cwd=root,
                require_rc=1,
                require_nonempty_stderr=False,
            )

    # ------------------------------------------------------------------
    # 6. wg-cli UTF-32LE/BE & .zlib full-output parity vs canonical UTF-8 / plain rg
    # ------------------------------------------------------------------
    def test_wg_extra_encodings_and_zlib(self) -> None:
        enc_dir = REPO_ROOT / "corpus" / "fixtures" / "encodings"
        cmp_dir = REPO_ROOT / "corpus" / "fixtures" / "compressed"
        if not (enc_dir / "utf8_bom.txt").is_file() or not (cmp_dir / "sample.txt.zlib").is_file():
            self._skip("wg_extra_utf32_zlib", "Tier 0 fixtures not present")
            return

        # UTF-32LE & UTF-32BE transcoded UTF-8 output + line numbers vs rg on utf8_bom.txt
        rg_rc, rg_out, rg_err = run_cmd(
            [str(self.rg_bin), "--no-config", "-n", "-F", "-j", "1", "--no-mmap", "检索引擎", str(enc_dir / "utf8_bom.txt")],
            cwd=REPO_ROOT,
            env=self.env,
        )
        assert rg_rc == 0 and not rg_err
        for enc_name, fname in (("utf-32le", "utf32le_bom.txt"), ("utf-32be", "utf32be_bom.txt")):
            wg_rc, wg_out, wg_err = run_cmd(
                [str(self.wg_bin), "--no-config", "-n", "-E", enc_name, "-F", "-j", "1", "--no-mmap", "检索引擎", str(enc_dir / fname)],
                cwd=REPO_ROOT,
                env=self.env,
            )
            if wg_rc == 0 and wg_out == rg_out and not wg_err.strip():
                self._pass(f"wg_encoding_{enc_name}_full_n", f"bytes={len(wg_out)}")
            else:
                self._fail(
                    f"wg_encoding_{enc_name}_full_n",
                    f"rc={wg_rc} out_eq={wg_out == rg_out} err={wg_err[:120]!r}",
                )

        # .zlib full-output decompression vs rg on uncompressed sample.txt
        rg_rc_z, rg_out_z, rg_err_z = run_cmd(
            [str(self.rg_bin), "--no-config", "-n", "-F", "-j", "1", "COMPRESS_NEEDLE_ALPHA", str(cmp_dir / "sample.txt")],
            cwd=REPO_ROOT,
            env=self.env,
        )
        wg_rc_z, wg_out_z, wg_err_z = run_cmd(
            [str(self.wg_bin), "--no-config", "-z", "-n", "-F", "-j", "1", "COMPRESS_NEEDLE_ALPHA", str(cmp_dir / "sample.txt.zlib")],
            cwd=REPO_ROOT,
            env=self.env,
        )
        if wg_rc_z == rg_rc_z == 0 and wg_out_z == rg_out_z and not wg_err_z.strip() and not rg_err_z.strip():
            self._pass("wg_compressed_zlib_full_n", f"bytes={len(wg_out_z)}")
        else:
            self._fail(
                "wg_compressed_zlib_full_n",
                f"rc={wg_rc_z} out_eq={wg_out_z == rg_out_z} err={wg_err_z[:120]!r}",
            )


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(description="CLI conformance & OS-walk edge-case test suite (wg-cli vs rg).")
    p.add_argument("--wg-bin", type=Path, default=DEFAULT_WG_BIN, help="Path to wg-cli binary")
    p.add_argument("--rg-bin", type=Path, default=DEFAULT_RG_BIN, help="Path to rg binary")
    p.add_argument("--verbose", action="store_true", help="Verbose diagnostic output")
    ns = p.parse_args(argv)

    wg_bin = ns.wg_bin if ns.wg_bin.is_absolute() else (REPO_ROOT / ns.wg_bin).resolve()
    rg_bin = ns.rg_bin if ns.rg_bin.is_absolute() else (REPO_ROOT / ns.rg_bin).resolve()
    if not wg_bin.is_file():
        print(f"ERROR: wg-cli binary not found at {wg_bin}", file=sys.stderr)
        return 2
    if not rg_bin.is_file():
        print(f"ERROR: rg binary not found at {rg_bin}", file=sys.stderr)
        return 2

    print(f"=== CLI Edge & OS-Walk Conformance Suite ===")
    print(f"  wg-cli: {wg_bin}")
    print(f"  rg:     {rg_bin}")

    runner = EdgeTestRunner(wg_bin=wg_bin, rg_bin=rg_bin, verbose=ns.verbose)
    runner.test_stdin_and_multipath()
    runner.test_epipe_early_close()
    runner.test_exit_code_2_errors()
    runner.test_os_walker_hazards()
    runner.test_window_map_14mib()
    runner.test_wg_extra_encodings_and_zlib()

    total = runner.passed + runner.failed + runner.skipped
    print(
        f"\n=== CLI Edge Suite Summary: {runner.passed}/{total} PASSED, "
        f"{runner.failed} FAILED, {runner.skipped} SKIPPED ==="
    )
    return 1 if runner.failed > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
