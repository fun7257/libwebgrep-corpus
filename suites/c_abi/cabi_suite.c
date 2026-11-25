/**
 * @file cabi_suite.c
 * @brief Comprehensive C11 ABI Verification & FFI Throughput Harness for libwebgrep v0.10.1.
 *
 * Strictly conforms to -std=c11 -Wall -Wextra -Werror (with _POSIX_C_SOURCE 200809L).
 * Links against libwebgrep.a, includes "webgrep.h", and exercises the C ABI against
 * real fixture files under corpus/fixtures/ (or argv[1]/fixtures/).
 */

#define _POSIX_C_SOURCE 200809L

#include "webgrep.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ============================================================================
 * Minimal Assertion & Failure Reporting Macros
 * ========================================================================= */

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL [%s:%d]: assertion failed: %s\n",              \
                    __FILE__, __LINE__, #cond);                                  \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

#define CHECK_EQ_INT(actual, expected)                                           \
    do {                                                                         \
        long long _a = (long long)(actual);                                      \
        long long _e = (long long)(expected);                                    \
        if (_a != _e) {                                                          \
            fprintf(stderr, "FAIL [%s:%d]: %s == %lld, expected %lld (%s)\n",    \
                    __FILE__, __LINE__, #actual, _a, _e, #expected);             \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

#define CHECK_EQ_U64(actual, expected)                                           \
    do {                                                                         \
        uint64_t _a = (uint64_t)(actual);                                        \
        uint64_t _e = (uint64_t)(expected);                                      \
        if (_a != _e) {                                                          \
            fprintf(stderr, "FAIL [%s:%d]: %s == %llu, expected %llu (%s)\n",    \
                    __FILE__, __LINE__, #actual,                                 \
                    (unsigned long long)_a, (unsigned long long)_e, #expected);  \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

/* Volatile sink preventing dead-code elimination in FFI throughput checks */
static volatile uint64_t g_ffi_sink = 0;

/* ============================================================================
 * File & Timing Helpers
 * ========================================================================= */

typedef struct {
    uint8_t *data;
    size_t   len;
} owned_buf_t;

static owned_buf_t load_fixture(const char *corpus_root, const char *rel_path) {
    char full_path[1024];
    int n = snprintf(full_path, sizeof(full_path), "%s/fixtures/%s", corpus_root, rel_path);
    if (n <= 0 || (size_t)n >= sizeof(full_path)) {
        fprintf(stderr, "FAIL: fixture path too long: %s/fixtures/%s\n", corpus_root, rel_path);
        exit(1);
    }

    FILE *fp = fopen(full_path, "rb");
    if (!fp) {
        fprintf(stderr, "FAIL: cannot open fixture '%s': %s\n", full_path, strerror(errno));
        exit(1);
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fprintf(stderr, "FAIL: fseek failed on '%s'\n", full_path);
        fclose(fp);
        exit(1);
    }
    long sz = ftell(fp);
    if (sz < 0) {
        fprintf(stderr, "FAIL: ftell failed on '%s'\n", full_path);
        fclose(fp);
        exit(1);
    }
    rewind(fp);

    size_t ulen = (size_t)sz;
    uint8_t *buf = (uint8_t *)malloc(ulen > 0 ? ulen : 1);
    if (!buf) {
        fprintf(stderr, "FAIL: OOM allocating %zu bytes for '%s'\n", ulen, full_path);
        fclose(fp);
        exit(1);
    }
    if (ulen > 0) {
        size_t got = fread(buf, 1, ulen, fp);
        if (got != ulen) {
            fprintf(stderr, "FAIL: short read on '%s' (%zu/%zu)\n", full_path, got, ulen);
            free(buf);
            fclose(fp);
            exit(1);
        }
    }
    fclose(fp);

    owned_buf_t out = { buf, ulen };
    return out;
}

static void free_buf(owned_buf_t *b) {
    if (b && b->data) {
        free(b->data);
        b->data = NULL;
        b->len = 0;
    }
}

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int bytes_contains(const uint8_t *hay, size_t hay_len, const char *needle, size_t needle_len) {
    if (needle_len == 0) return 1;
    if (!hay || hay_len < needle_len) return 0;
    for (size_t i = 0; i + needle_len <= hay_len; ++i) {
        if (memcmp(hay + i, needle, needle_len) == 0) return 1;
    }
    return 0;
}

/* Extracts the first contiguous ASCII word of length [min_len, max_len] from data. */
static size_t extract_ascii_token(const uint8_t *data, size_t len, size_t min_len, size_t max_len, char *out) {
    size_t i = 0;
    while (i < len) {
        while (i < len && !((data[i] >= 'A' && data[i] <= 'Z') || (data[i] >= 'a' && data[i] <= 'z'))) {
            i++;
        }
        size_t start = i;
        while (i < len && ((data[i] >= 'A' && data[i] <= 'Z') || (data[i] >= 'a' && data[i] <= 'z'))) {
            i++;
        }
        size_t tok_len = i - start;
        if (tok_len >= min_len) {
            if (tok_len > max_len) tok_len = max_len;
            memcpy(out, data + start, tok_len);
            out[tok_len] = '\0';
            return tok_len;
        }
    }
    return 0;
}

/* ============================================================================
 * Callbacks & Contexts
 * ========================================================================= */

typedef struct {
    uint64_t matched_lines;
    uint64_t context_lines;
    uint64_t total_spans;
    uint64_t first_offset;
    uint64_t last_offset;
    uint64_t prev_offset;
    int      check_descending;
    int      descending_ok;
    int      saw_replacement;
    const char *expected_repl_substr;
    int32_t  last_pattern_id;
} line_stats_t;

static int on_line_stats(const webgrep_line_event_t *ev, void *userdata) {
    line_stats_t *st = (line_stats_t *)userdata;
    if (!st || !ev) return 0;
    if (ev->is_context) {
        st->context_lines++;
        return 0;
    }
    if (st->matched_lines == 0) {
        st->first_offset = ev->byte_offset;
    } else if (st->check_descending && ev->byte_offset >= st->prev_offset) {
        st->descending_ok = 0;
    }
    st->prev_offset = ev->byte_offset;
    st->last_offset = ev->byte_offset;
    st->matched_lines++;
    st->total_spans += ev->matches_len;
    if (ev->matches_len > 0 && ev->matches_ptr) {
        st->last_pattern_id = ev->matches_ptr[0].pattern_id;
    }
    if (st->expected_repl_substr && ev->replaced_ptr && ev->replaced_len > 0) {
        if (bytes_contains(ev->replaced_ptr, ev->replaced_len,
                           st->expected_repl_substr, strlen(st->expected_repl_substr))) {
            st->saw_replacement = 1;
        }
    }
    return 0;
}

typedef struct {
    const uint8_t *data;
    size_t         len;
    size_t         pos;
    size_t         chunk_size;
} chunk_reader_t;

static int chunk_read_cb(uint8_t *buf, size_t cap, size_t *out_n, void *userdata) {
    chunk_reader_t *r = (chunk_reader_t *)userdata;
    if (!r || !out_n) return -1;
    if (r->pos >= r->len) {
        *out_n = 0;
        return 0;
    }
    size_t avail = r->len - r->pos;
    size_t lim = (r->chunk_size > 0 && r->chunk_size < cap) ? r->chunk_size : cap;
    size_t n = avail < lim ? avail : lim;
    memcpy(buf, r->data + r->pos, n);
    r->pos += n;
    *out_n = n;
    return 0;
}

static int fail_read_cb(uint8_t *buf, size_t cap, size_t *out_n, void *userdata) {
    (void)buf;
    (void)cap;
    (void)out_n;
    (void)userdata;
    return -1;
}

static int overflow_read_cb(uint8_t *buf, size_t cap, size_t *out_n, void *userdata) {
    (void)buf;
    (void)userdata;
    *out_n = cap + 32;
    return 0;
}

static int slice_read_at_cb(uint64_t offset, uint8_t *buf, size_t cap, size_t *out_n, void *userdata) {
    const chunk_reader_t *r = (const chunk_reader_t *)userdata;
    if (!r || !out_n) return -1;
    if (offset >= (uint64_t)r->len || cap == 0) {
        *out_n = 0;
        return 0;
    }
    size_t off = (size_t)offset;
    size_t avail = r->len - off;
    size_t n = avail < cap ? avail : cap;
    memcpy(buf, r->data + off, n);
    *out_n = n;
    return 0;
}

typedef struct {
    uint64_t total_seen;
    uint64_t page_seen;
    uint64_t page_limit;
    uint64_t skip_after;
    uint64_t skip_target;
} flow_ctx_t;

static void on_flow_line(const webgrep_line_event_t *ev, void *userdata, webgrep_flow_t *out_flow) {
    (void)ev;
    flow_ctx_t *ctx = (flow_ctx_t *)userdata;
    ctx->total_seen++;
    ctx->page_seen++;
    if (ctx->page_limit > 0 && ctx->page_seen >= ctx->page_limit) {
        out_flow->action = WEBGREP_FLOW_PAUSE;
    } else if (ctx->skip_after > 0 && ctx->total_seen == ctx->skip_after) {
        out_flow->action = WEBGREP_FLOW_SKIP_TO;
        out_flow->skip_to_offset = ctx->skip_target;
    }
}

typedef struct {
    size_t entries_seen;
    size_t files_allowed;
} archive_filter_ctx_t;

static bool allow_all_files_filter(void *user_data, const webgrep_archive_entry_meta_t *meta) {
    archive_filter_ctx_t *ctx = (archive_filter_ctx_t *)user_data;
    if (!ctx || !meta) return true;
    ctx->entries_seen++;
    if (meta->kind == WEBGREP_ENTRY_FILE) {
        ctx->files_allowed++;
        return true;
    }
    return false;
}

/* ============================================================================
 * Test Sections
 * ========================================================================= */

static void test_version_and_defaults(void) {
    const char *ver = webgrep_version();
    CHECK(ver != NULL);
    CHECK(strcmp(ver, WEBGREP_VERSION_STRING) == 0);

    webgrep_find_options_t fo = webgrep_find_options_default();
    CHECK_EQ_INT(fo.case_mode, WEBGREP_CASE_SENSITIVE);
    CHECK_EQ_INT(fo.unicode_case, 1);

    webgrep_regex_options_t ro = webgrep_regex_options_default();
    CHECK_EQ_INT(ro.case_mode, WEBGREP_CASE_SENSITIVE);
    CHECK_EQ_INT(ro.unicode_case, 1);

    webgrep_config_t cfg = webgrep_config_default();
    CHECK_EQ_INT(cfg.line_number, 1);
    CHECK_EQ_INT(cfg.whole_word, WEBGREP_WHOLE_WORD_OFF);
    CHECK_EQ_INT(cfg.encoding, WEBGREP_ENCODING_AUTO);
    CHECK_EQ_INT(cfg.compression, WEBGREP_COMPRESSION_NONE);

    webgrep_tree_config_t tcfg = webgrep_tree_config_default();
    CHECK_EQ_INT(tcfg.format, WEBGREP_ARCHIVE_AUTO);
    CHECK_EQ_INT(tcfg.skip_git, 1);

    webgrep_probe_options_t po = webgrep_probe_options_default();
    CHECK_EQ_INT(po.delimiter, '\n');
    CHECK_EQ_INT(po.strip_crlf, 1);

    webgrep_bloom_config_t bo = webgrep_bloom_config_default();
    CHECK(bo.bit_count > 0);
    CHECK(bo.ngram_len > 0);

    printf("[01/13] Version (%s) & default structs: PASS\n", ver);
}

static void test_literal_multi_regex_set(const char *root) {
    owned_buf_t sample = load_fixture(root, "compressed/sample.txt");
    owned_buf_t fp_trap = load_fixture(root, "adversarial/prefilter_fp_trap.txt");
    owned_buf_t ml_blocks = load_fixture(root, "adversarial/multiline_blocks.txt");
    owned_buf_t redos = load_fixture(root, "adversarial/redos_traps.txt");

    webgrep_scratch_t *scratch = webgrep_scratch_new();
    CHECK(scratch != NULL);

    /* Literal sensitive + case-insensitive */
    char tok[32];
    size_t tok_len = extract_ascii_token(sample.data, sample.len, 4, 10, tok);
    CHECK(tok_len >= 4);

    webgrep_matcher_t *lit_m = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)tok, tok_len, NULL, &lit_m), WEBGREP_OK);
    CHECK(lit_m != NULL);

    webgrep_match_t m;
    CHECK_EQ_INT(webgrep_find(lit_m, sample.data, sample.len, 0, &m), 1);
    CHECK(m.end - m.start == tok_len);

    webgrep_config_t cfg = webgrep_config_default();
    cfg.scratch = scratch;
    webgrep_summary_t sum_sens = {0};
    line_stats_t lstats = {0};
    CHECK_EQ_INT(webgrep_search_slice(lit_m, sample.data, sample.len, &cfg, on_line_stats, &lstats, &sum_sens), WEBGREP_OK);
    CHECK(sum_sens.matched_lines > 0);
    CHECK_EQ_U64(lstats.matched_lines, sum_sens.matched_lines);

    webgrep_find_options_t icase_opts = webgrep_find_options_default();
    icase_opts.case_mode = WEBGREP_CASE_INSENSITIVE;
    webgrep_matcher_t *lit_ic = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)tok, tok_len, &icase_opts, &lit_ic), WEBGREP_OK);
    webgrep_summary_t sum_ic = {0};
    CHECK_EQ_INT(webgrep_search_slice(lit_ic, sample.data, sample.len, &cfg, NULL, NULL, &sum_ic), WEBGREP_OK);
    CHECK(sum_ic.matched_lines >= sum_sens.matched_lines);
    webgrep_matcher_free(lit_m);
    webgrep_matcher_free(lit_ic);

    /* Multi-pattern literal (Teddy/RarePair path) on prefilter_fp_trap.txt */
    const char *mpat_strs[6] = { "the", "error", "ERROR", "WARN", "DEB", "function" };
    webgrep_pattern_t mpats[6];
    for (size_t i = 0; i < 6; ++i) {
        mpats[i].ptr = (const uint8_t *)mpat_strs[i];
        mpats[i].len = strlen(mpat_strs[i]);
    }
    webgrep_matcher_t *multi_m = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_multi(mpats, 6, NULL, &multi_m), WEBGREP_OK);
    webgrep_summary_t sum_multi = {0};
    memset(&lstats, 0, sizeof(lstats));
    CHECK_EQ_INT(webgrep_search_slice(multi_m, fp_trap.data, fp_trap.len, &cfg, on_line_stats, &lstats, &sum_multi), WEBGREP_OK);
    CHECK_EQ_U64(lstats.matched_lines, sum_multi.matched_lines);
    webgrep_matcher_free(multi_m);

    /* Regex compile diagnostic on invalid pattern */
    webgrep_compile_diag_t diag;
    memset(&diag, 0, sizeof(diag));
    webgrep_matcher_t *bad_re = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"foo([a-z]+", 10, NULL, &diag, &bad_re), WEBGREP_ERR_SYNTAX);
    CHECK(bad_re == NULL);
    CHECK(diag.code != 0);

    /* RegexSet + webgrep_regex_set_matches on multiline_blocks.txt */
    webgrep_pattern_t rset_pats[3] = {
        { (const uint8_t *)"[A-Za-z_][A-Za-z0-9_]{3,}", sizeof("[A-Za-z_][A-Za-z0-9_]{3,}") - 1 },
        { (const uint8_t *)"[0-9]+", sizeof("[0-9]+") - 1 },
        { (const uint8_t *)"ZXQJ_NEVER_MATCHES_999", sizeof("ZXQJ_NEVER_MATCHES_999") - 1 }
    };
    webgrep_matcher_t *rset_m = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_regex_set(rset_pats, 3, NULL, &diag, &rset_m), WEBGREP_OK);
    uint32_t ids[4] = {0};
    size_t id_count = 0;
    CHECK_EQ_INT(webgrep_regex_set_matches(rset_m, ml_blocks.data, ml_blocks.len, ids, 4, &id_count), WEBGREP_OK);
    CHECK(id_count >= 1);
    CHECK_EQ_U64(ids[0], 0);
    webgrep_summary_t sum_rset = {0};
    CHECK_EQ_INT(webgrep_search_slice(rset_m, ml_blocks.data, ml_blocks.len, &cfg, NULL, NULL, &sum_rset), WEBGREP_OK);
    CHECK(sum_rset.matched_lines > 0);
    webgrep_matcher_free(rset_m);

    /* ReDoS linear-time verification on redos_traps.txt */
    webgrep_matcher_t *redos_re = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"(a+)+b", 6, NULL, &diag, &redos_re), WEBGREP_OK);
    uint64_t t0 = monotonic_ns();
    webgrep_summary_t sum_redos = {0};
    CHECK_EQ_INT(webgrep_search_slice(redos_re, redos.data, redos.len, &cfg, NULL, NULL, &sum_redos), WEBGREP_OK);
    uint64_t elapsed_ms = (monotonic_ns() - t0) / 1000000ULL;
    CHECK(elapsed_ms < 2000ULL); /* Strict linear-time automata guarantee */
    webgrep_matcher_free(redos_re);

    webgrep_scratch_free(scratch);
    free_buf(&sample);
    free_buf(&fp_trap);
    free_buf(&ml_blocks);
    free_buf(&redos);
    printf("[02/13] Literal, Multi, Regex, RegexSet, & ReDoS linear-time (%llu ms): PASS\n",
           (unsigned long long)elapsed_ms);
}

static void test_whole_word_unicode_vs_ascii(const char *root) {
    owned_buf_t utf8 = load_fixture(root, "encodings/utf8_multilingual.txt");

    /* Deterministic Unicode vs ASCII word-boundary contrast:
     * In "caf\xC3\xA9" ("café"), 'é' is a Unicode word character but NOT an ASCII word character.
     * Searching literal "caf":
     *  - WEBGREP_WHOLE_WORD_UNICODE: matches ONLY standalone "caf" (1 match).
     *  - WEBGREP_WHOLE_WORD_ASCII:   matches BOTH "caf" inside "café" AND standalone "caf" (2 matches).
     */
    const uint8_t probe[] = "caf\xC3\xA9 menu\ncaf standalone\nna\xC3\xAFve\n";
    webgrep_matcher_t *m_caf = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"caf", 3, NULL, &m_caf), WEBGREP_OK);

    webgrep_config_t cfg_uni = webgrep_config_default();
    cfg_uni.whole_word = WEBGREP_WHOLE_WORD_UNICODE;
    webgrep_summary_t sum_uni = {0};
    CHECK_EQ_INT(webgrep_search_slice(m_caf, probe, sizeof(probe) - 1, &cfg_uni, NULL, NULL, &sum_uni), WEBGREP_OK);

    webgrep_config_t cfg_asc = webgrep_config_default();
    cfg_asc.whole_word = WEBGREP_WHOLE_WORD_ASCII;
    webgrep_summary_t sum_asc = {0};
    CHECK_EQ_INT(webgrep_search_slice(m_caf, probe, sizeof(probe) - 1, &cfg_asc, NULL, NULL, &sum_asc), WEBGREP_OK);

    CHECK_EQ_U64(sum_uni.matched_lines, 1);
    CHECK_EQ_U64(sum_asc.matched_lines, 2);

    /* Also exercise both modes directly on corpus/fixtures/encodings/utf8_multilingual.txt */
    webgrep_summary_t fix_uni = {0};
    webgrep_summary_t fix_asc = {0};
    CHECK_EQ_INT(webgrep_search_slice(m_caf, utf8.data, utf8.len, &cfg_uni, NULL, NULL, &fix_uni), WEBGREP_OK);
    CHECK_EQ_INT(webgrep_search_slice(m_caf, utf8.data, utf8.len, &cfg_asc, NULL, NULL, &fix_asc), WEBGREP_OK);
    CHECK(fix_asc.matched_lines >= fix_uni.matched_lines);

    webgrep_matcher_free(m_caf);
    free_buf(&utf8);
    printf("[03/13] Whole-word WEBGREP_WHOLE_WORD_UNICODE (1) vs ASCII (2) + fixture: PASS\n");
}

static void test_encodings_utf8_gbk_utf16le(const char *root) {
    owned_buf_t f_utf8 = load_fixture(root, "encodings/utf8_multilingual.txt");
    owned_buf_t f_gbk = load_fixture(root, "encodings/gbk_sample.txt");
    owned_buf_t f_u16le = load_fixture(root, "encodings/utf16le_bom.txt");

    webgrep_matcher_t *re_word = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"[A-Za-z0-9]{3,}", 15, NULL, NULL, &re_word), WEBGREP_OK);

    /* UTF-8 fixture */
    webgrep_config_t cfg = webgrep_config_default();
    cfg.encoding = WEBGREP_ENCODING_UTF8;
    webgrep_summary_t s_utf8 = {0};
    CHECK_EQ_INT(webgrep_search_slice(re_word, f_utf8.data, f_utf8.len, &cfg, NULL, NULL, &s_utf8), WEBGREP_OK);
    CHECK(s_utf8.matched_lines > 0);

    /* GBK fixture: slice vs 17-byte chunked reader parity */
    cfg.encoding = WEBGREP_ENCODING_GBK;
    webgrep_summary_t s_gbk = {0};
    CHECK_EQ_INT(webgrep_search_slice(re_word, f_gbk.data, f_gbk.len, &cfg, NULL, NULL, &s_gbk), WEBGREP_OK);
    CHECK(s_gbk.matched_lines > 0);

    chunk_reader_t gbk_r = { f_gbk.data, f_gbk.len, 0, 17 };
    webgrep_summary_t s_gbk_stream = {0};
    CHECK_EQ_INT(webgrep_search_reader(re_word, chunk_read_cb, &gbk_r, &cfg, NULL, NULL, &s_gbk_stream), WEBGREP_OK);
    CHECK_EQ_U64(s_gbk_stream.matched_lines, s_gbk.matched_lines);

    /* UTF-16LE BOM fixture: explicit UTF-16LE + AUTO BOM + 17-byte reader parity */
    cfg.encoding = WEBGREP_ENCODING_UTF16LE;
    webgrep_summary_t s_u16 = {0};
    CHECK_EQ_INT(webgrep_search_slice(re_word, f_u16le.data, f_u16le.len, &cfg, NULL, NULL, &s_u16), WEBGREP_OK);
    CHECK(s_u16.matched_lines > 0);

    cfg.encoding = WEBGREP_ENCODING_AUTO;
    chunk_reader_t u16_r = { f_u16le.data, f_u16le.len, 0, 17 };
    webgrep_summary_t s_u16_auto = {0};
    CHECK_EQ_INT(webgrep_search_reader(re_word, chunk_read_cb, &u16_r, &cfg, NULL, NULL, &s_u16_auto), WEBGREP_OK);
    CHECK_EQ_U64(s_u16_auto.matched_lines, s_u16.matched_lines);

    /* Exact bilingual CJK+ASCII transcoding parity: UTF-8 vs GBK vs UTF-16LE+BOM for "测试" (U+6D4B U+8BD5) */
    const uint8_t needle_zh[] = { 0xE6, 0xB5, 0x8B, 0xE8, 0xAF, 0x95 }; /* UTF-8 "测试" */
    const uint8_t doc_utf8[] = {
        'o', 'k', ' ', 0xE6, 0xB5, 0x8B, 0xE8, 0xAF, 0x95, '\n'
    };
    const uint8_t doc_gbk[] = {
        'o', 'k', ' ', 0xB2, 0xE2, 0xCA, 0xD4, '\n' /* GBK "测试" */
    };
    const uint8_t doc_u16le[] = {
        0xFF, 0xFE, /* UTF-16LE BOM */
        'o', 0x00, 'k', 0x00, ' ', 0x00,
        0x4B, 0x6D, 0xD5, 0x8B, /* U+6D4B U+8BD5 */
        '\n', 0x00
    };
    webgrep_matcher_t *m_zh = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_literal(needle_zh, sizeof(needle_zh), NULL, &m_zh), WEBGREP_OK);

    webgrep_summary_t z1 = {0}, z2 = {0}, z3 = {0};
    cfg.encoding = WEBGREP_ENCODING_UTF8;
    CHECK_EQ_INT(webgrep_search_slice(m_zh, doc_utf8, sizeof(doc_utf8), &cfg, NULL, NULL, &z1), WEBGREP_OK);
    cfg.encoding = WEBGREP_ENCODING_GBK;
    CHECK_EQ_INT(webgrep_search_slice(m_zh, doc_gbk, sizeof(doc_gbk), &cfg, NULL, NULL, &z2), WEBGREP_OK);
    cfg.encoding = WEBGREP_ENCODING_UTF16LE;
    CHECK_EQ_INT(webgrep_search_slice(m_zh, doc_u16le, sizeof(doc_u16le), &cfg, NULL, NULL, &z3), WEBGREP_OK);
    CHECK_EQ_U64(z1.matched_lines, 1);
    CHECK_EQ_U64(z2.matched_lines, 1);
    CHECK_EQ_U64(z3.matched_lines, 1);

    webgrep_matcher_free(m_zh);
    webgrep_matcher_free(re_word);
    free_buf(&f_utf8);
    free_buf(&f_gbk);
    free_buf(&f_u16le);
    printf("[04/13] Encodings UTF-8 / GBK / UTF-16LE (+ 17B streaming & CJK parity): PASS\n");
}

static void test_streaming_17b_chunks(const char *root) {
    owned_buf_t plain = load_fixture(root, "compressed/sample.txt");
    owned_buf_t gz = load_fixture(root, "compressed/sample.txt.gz");
    owned_buf_t crlf = load_fixture(root, "boundaries/crlf_mixed.txt");

    webgrep_matcher_t *re_m = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"[A-Za-z]{4,}", 12, NULL, NULL, &re_m), WEBGREP_OK);

    /* Uncompressed slice vs 17-byte adversarial chunked reader */
    webgrep_summary_t s_slice = {0}, s_reader = {0}, s_gz_reader = {0};
    CHECK_EQ_INT(webgrep_search_slice(re_m, plain.data, plain.len, NULL, NULL, NULL, &s_slice), WEBGREP_OK);
    CHECK(s_slice.matched_lines > 0);

    chunk_reader_t r_plain = { plain.data, plain.len, 0, 17 };
    CHECK_EQ_INT(webgrep_search_reader(re_m, chunk_read_cb, &r_plain, NULL, NULL, NULL, &s_reader), WEBGREP_OK);
    CHECK_EQ_U64(s_reader.matched_lines, s_slice.matched_lines);
    CHECK_EQ_U64(s_reader.matches, s_slice.matches);

    /* Gzipped stream in 17-byte chunks must match uncompressed sample.txt identically! */
    webgrep_config_t gz_cfg = webgrep_config_default();
    gz_cfg.compression = WEBGREP_COMPRESSION_GZIP;
    chunk_reader_t r_gz = { gz.data, gz.len, 0, 17 };
    CHECK_EQ_INT(webgrep_search_reader(re_m, chunk_read_cb, &r_gz, &gz_cfg, NULL, NULL, &s_gz_reader), WEBGREP_OK);
    CHECK_EQ_U64(s_gz_reader.matched_lines, s_slice.matched_lines);
    CHECK_EQ_U64(s_gz_reader.matches, s_slice.matches);

    /* CRLF mixed fixture: slice vs 17-byte reader */
    webgrep_summary_t c_slice = {0}, c_reader = {0};
    CHECK_EQ_INT(webgrep_search_slice(re_m, crlf.data, crlf.len, NULL, NULL, NULL, &c_slice), WEBGREP_OK);
    chunk_reader_t r_crlf = { crlf.data, crlf.len, 0, 17 };
    CHECK_EQ_INT(webgrep_search_reader(re_m, chunk_read_cb, &r_crlf, NULL, NULL, NULL, &c_reader), WEBGREP_OK);
    CHECK_EQ_U64(c_reader.matched_lines, c_slice.matched_lines);

    /* Adversarial error & overflow reader callbacks */
    webgrep_summary_t err_sum = {0};
    CHECK_EQ_INT(webgrep_search_reader(re_m, fail_read_cb, NULL, NULL, NULL, NULL, &err_sum), WEBGREP_ERR_IO);
    CHECK_EQ_INT(webgrep_search_reader(re_m, overflow_read_cb, NULL, NULL, NULL, NULL, &err_sum), WEBGREP_ERR_IO);

    webgrep_matcher_free(re_m);
    free_buf(&plain);
    free_buf(&gz);
    free_buf(&crlf);
    printf("[05/13] Streaming 17-byte adversarial chunks (plain, .gz, CRLF, fault injection): PASS\n");
}

static void test_archives_slice_and_reader(const char *root) {
    owned_buf_t targz = load_fixture(root, "compressed/archive.tar.gz");
    owned_buf_t zip = load_fixture(root, "compressed/archive.zip");

    webgrep_matcher_t *re_m = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"[A-Za-z]{4,}", 12, NULL, NULL, &re_m), WEBGREP_OK);

    /* .tar.gz: archive_slice vs archive_reader (17-byte chunks) */
    archive_filter_ctx_t af_ctx = {0};
    webgrep_tree_config_t tcfg = webgrep_tree_config_default();
    tcfg.entry_filter = allow_all_files_filter;
    tcfg.entry_filter_ctx = &af_ctx;

    webgrep_tree_summary_t ts_slice = {0}, ts_reader = {0};
    line_stats_t ls_slice = {0}, ls_reader = {0};
    CHECK_EQ_INT(webgrep_search_archive_slice(re_m, targz.data, targz.len, &tcfg, on_line_stats, &ls_slice, &ts_slice), WEBGREP_OK);
    CHECK(ts_slice.files_searched > 0);
    CHECK(ts_slice.matched_lines > 0);
    CHECK(af_ctx.files_allowed > 0);

    chunk_reader_t r_tgz = { targz.data, targz.len, 0, 17 };
    webgrep_tree_config_t tcfg_plain = webgrep_tree_config_default();
    CHECK_EQ_INT(webgrep_search_archive_reader(re_m, chunk_read_cb, &r_tgz, &tcfg_plain, on_line_stats, &ls_reader, &ts_reader), WEBGREP_OK);
    CHECK_EQ_U64(ts_reader.files_searched, ts_slice.files_searched);
    CHECK_EQ_U64(ts_reader.matched_lines, ts_slice.matched_lines);
    CHECK_EQ_U64(ls_reader.matched_lines, ls_slice.matched_lines);

    /* .zip: archive_slice vs archive_reader (17-byte chunks) */
    webgrep_tree_summary_t zs_slice = {0}, zs_reader = {0};
    CHECK_EQ_INT(webgrep_search_archive_slice(re_m, zip.data, zip.len, &tcfg_plain, NULL, NULL, &zs_slice), WEBGREP_OK);
    CHECK(zs_slice.files_searched > 0);
    CHECK(zs_slice.matched_lines > 0);

    chunk_reader_t r_zip = { zip.data, zip.len, 0, 17 };
    CHECK_EQ_INT(webgrep_search_archive_reader(re_m, chunk_read_cb, &r_zip, &tcfg_plain, NULL, NULL, &zs_reader), WEBGREP_OK);
    CHECK_EQ_U64(zs_reader.files_searched, zs_slice.files_searched);
    CHECK_EQ_U64(zs_reader.matched_lines, zs_slice.matched_lines);

    webgrep_matcher_free(re_m);
    free_buf(&targz);
    free_buf(&zip);
    printf("[06/13] Archive slice & 17B streaming reader (.tar.gz=%llu files, .zip=%llu files): PASS\n",
           (unsigned long long)ts_slice.files_searched,
           (unsigned long long)zs_slice.files_searched);
}

static void test_security_zip_bomb_and_zip_slip(const char *root) {
    owned_buf_t bomb = load_fixture(root, "security/zip_bomb.gz");
    owned_buf_t slip_tar = load_fixture(root, "security/zip_slip.tar");
    owned_buf_t slip_zip = load_fixture(root, "security/zip_slip.zip");
    owned_buf_t corrupt_gz = load_fixture(root, "security/corrupt_truncated.gz");

    webgrep_matcher_t *m = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"NEEDLE", 6, NULL, &m), WEBGREP_OK);

    /* 1. Zip-Bomb: enforce max_compression_ratio & max_decode_bytes via slice AND reader */
    webgrep_config_t bomb_cfg = webgrep_config_default();
    bomb_cfg.compression = WEBGREP_COMPRESSION_GZIP;
    bomb_cfg.max_compression_ratio = 50;
    bomb_cfg.max_decode_bytes = 256 * 1024;

    webgrep_summary_t bsum1 = {0};
    int rc_bomb_slice = webgrep_search_slice(m, bomb.data, bomb.len, &bomb_cfg, NULL, NULL, &bsum1);
    CHECK_EQ_INT(rc_bomb_slice, WEBGREP_ERR_BUDGET_EXCEEDED);
    CHECK_EQ_INT(bsum1.limit_hit, WEBGREP_LIMIT_DECOMPRESSED_BYTES);

    chunk_reader_t r_bomb = { bomb.data, bomb.len, 0, 17 };
    webgrep_summary_t bsum2 = {0};
    int rc_bomb_reader = webgrep_search_reader(m, chunk_read_cb, &r_bomb, &bomb_cfg, NULL, NULL, &bsum2);
    CHECK_EQ_INT(rc_bomb_reader, WEBGREP_ERR_BUDGET_EXCEEDED);
    CHECK_EQ_INT(bsum2.limit_hit, WEBGREP_LIMIT_DECOMPRESSED_BYTES);

    /* 2. Zip-Slip TAR: must be rejected with WEBGREP_ERR_PATH_TRAVERSAL (WEBGREP_ERR_CORRUPT_ARCHIVE) */
    webgrep_tree_summary_t tsum = {0};
    int rc_slip_tar = webgrep_search_archive_slice(m, slip_tar.data, slip_tar.len, NULL, NULL, NULL, &tsum);
    CHECK_EQ_INT(rc_slip_tar, WEBGREP_ERR_PATH_TRAVERSAL);

    chunk_reader_t r_slip_tar = { slip_tar.data, slip_tar.len, 0, 17 };
    memset(&tsum, 0, sizeof(tsum));
    int rc_slip_tar_r = webgrep_search_archive_reader(m, chunk_read_cb, &r_slip_tar, NULL, NULL, NULL, &tsum);
    CHECK_EQ_INT(rc_slip_tar_r, WEBGREP_ERR_PATH_TRAVERSAL);

    /* 3. Zip-Slip ZIP: must be rejected with WEBGREP_ERR_PATH_TRAVERSAL */
    memset(&tsum, 0, sizeof(tsum));
    int rc_slip_zip = webgrep_search_archive_slice(m, slip_zip.data, slip_zip.len, NULL, NULL, NULL, &tsum);
    CHECK_EQ_INT(rc_slip_zip, WEBGREP_ERR_PATH_TRAVERSAL);

    /* 4. Corrupt truncated gzip: graceful error, no crash */
    webgrep_config_t cg_cfg = webgrep_config_default();
    cg_cfg.compression = WEBGREP_COMPRESSION_GZIP;
    chunk_reader_t r_corrupt = { corrupt_gz.data, corrupt_gz.len, 0, 17 };
    webgrep_summary_t csum = {0};
    int rc_corrupt = webgrep_search_reader(m, chunk_read_cb, &r_corrupt, &cg_cfg, NULL, NULL, &csum);
    CHECK(rc_corrupt < 0);

    webgrep_matcher_free(m);
    free_buf(&bomb);
    free_buf(&slip_tar);
    free_buf(&slip_zip);
    free_buf(&corrupt_gz);
    printf("[07/13] Security enforcement (Zip-Bomb -> BUDGET_EXCEEDED, Zip-Slip TAR/ZIP -> PATH_TRAVERSAL, corrupt .gz -> %d): PASS\n",
           rc_corrupt);
}

static void test_flow_pause_resume_and_skip(const char *root) {
    owned_buf_t sample = load_fixture(root, "compressed/sample.txt");

    webgrep_matcher_t *re_m = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"[A-Za-z]{4,}", 12, NULL, NULL, &re_m), WEBGREP_OK);

    webgrep_summary_t ref_sum = {0};
    CHECK_EQ_INT(webgrep_search_slice(re_m, sample.data, sample.len, NULL, NULL, NULL, &ref_sum), WEBGREP_OK);
    CHECK(ref_sum.matched_lines >= 4);

    /* Paginate with WEBGREP_FLOW_PAUSE every 3 matches using webgrep_resume_state_t */
    webgrep_resume_state_t *rs = webgrep_resume_state_new();
    CHECK(rs != NULL);
    CHECK_EQ_INT(webgrep_resume_state_is_paused(rs), 0);

    flow_ctx_t fctx = { .total_seen = 0, .page_seen = 0, .page_limit = 3, .skip_after = 0, .skip_target = 0 };
    uint64_t pages = 0;
    uint64_t prev_off = 0;
    for (;;) {
        fctx.page_seen = 0;
        webgrep_summary_t psum = {0};
        CHECK_EQ_INT(webgrep_search_slice_flow(re_m, sample.data, sample.len, NULL, rs, on_flow_line, &fctx, &psum), WEBGREP_OK);
        pages++;
        if (webgrep_resume_state_is_paused(rs)) {
            uint64_t off = webgrep_resume_state_offset(rs);
            CHECK(off > prev_off);
            prev_off = off;
        } else {
            break;
        }
        CHECK(pages < 10000);
    }
    CHECK(pages >= 2);
    CHECK_EQ_U64(fctx.total_seen, ref_sum.matched_lines);

    /* Verify webgrep_resume_state_reset & WEBGREP_FLOW_SKIP_TO */
    webgrep_resume_state_reset(rs);
    CHECK_EQ_INT(webgrep_resume_state_is_paused(rs), 0);
    CHECK_EQ_U64(webgrep_resume_state_offset(rs), 0);

    flow_ctx_t sctx = { .total_seen = 0, .page_seen = 0, .page_limit = 0, .skip_after = 1, .skip_target = (uint64_t)(sample.len / 2) };
    webgrep_summary_t ssum = {0};
    CHECK_EQ_INT(webgrep_search_slice_flow(re_m, sample.data, sample.len, NULL, rs, on_flow_line, &sctx, &ssum), WEBGREP_OK);
    CHECK(sctx.total_seen >= 1 && sctx.total_seen < ref_sum.matched_lines);

    /* Also test webgrep_search_reader_flow with 17-byte chunks */
    webgrep_resume_state_reset(rs);
    chunk_reader_t rf = { sample.data, sample.len, 0, 17 };
    flow_ctx_t rctx = { .total_seen = 0, .page_seen = 0, .page_limit = 0, .skip_after = 0, .skip_target = 0 };
    webgrep_summary_t rsum = {0};
    CHECK_EQ_INT(webgrep_search_reader_flow(re_m, chunk_read_cb, &rf, NULL, rs, on_flow_line, &rctx, &rsum), WEBGREP_OK);
    CHECK_EQ_U64(rctx.total_seen, ref_sum.matched_lines);

    webgrep_resume_state_free(rs);
    webgrep_resume_state_free(NULL);
    webgrep_matcher_free(re_m);
    free_buf(&sample);
    printf("[08/13] Flow.pause / Flow.skip_to / ResumeState (%llu pages, %llu matches): PASS\n",
           (unsigned long long)pages, (unsigned long long)fctx.total_seen);
}

static void test_byte_range_reverse_and_probe(const char *root) {
    owned_buf_t sample = load_fixture(root, "compressed/sample.txt");
    CHECK(sample.len > 64);

    webgrep_matcher_t *re_m = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"[A-Za-z]{4,}", 12, NULL, NULL, &re_m), WEBGREP_OK);

    /* 1. ByteRange: slice vs RandomAccess webgrep_search_range parity */
    uint64_t r_start = (uint64_t)(sample.len / 4);
    uint64_t r_end = (uint64_t)((sample.len * 3) / 4);
    webgrep_config_t rcfg = webgrep_config_default();
    rcfg.has_byte_range = 1;
    rcfg.has_byte_range_end = 1;
    rcfg.byte_range_start = r_start;
    rcfg.byte_range_end = r_end;
    rcfg.range_align_lines = 1;

    webgrep_summary_t s_range_slice = {0}, s_range_at = {0};
    CHECK_EQ_INT(webgrep_search_slice(re_m, sample.data, sample.len, &rcfg, NULL, NULL, &s_range_slice), WEBGREP_OK);

    chunk_reader_t ra = { sample.data, sample.len, 0, 0 };
    webgrep_config_t ra_cfg = webgrep_config_default();
    ra_cfg.range_align_lines = 1;
    CHECK_EQ_INT(webgrep_search_range(re_m, slice_read_at_cb, &ra, (uint64_t)sample.len, 1,
                                      r_start, r_end, 1, &ra_cfg, NULL, NULL, &s_range_at), WEBGREP_OK);
    CHECK_EQ_U64(s_range_at.matched_lines, s_range_slice.matched_lines);

    /* 2. Reverse search (slice & read_at) descending offset & parity with forward */
    webgrep_summary_t s_fwd = {0}, s_rev = {0}, s_rev_at = {0};
    CHECK_EQ_INT(webgrep_search_slice(re_m, sample.data, sample.len, NULL, NULL, NULL, &s_fwd), WEBGREP_OK);

    line_stats_t rev_stats = {0};
    rev_stats.check_descending = 1;
    rev_stats.descending_ok = 1;
    CHECK_EQ_INT(webgrep_search_reverse_slice(re_m, sample.data, sample.len, NULL, on_line_stats, &rev_stats, &s_rev), WEBGREP_OK);
    CHECK(rev_stats.descending_ok == 1);
    CHECK_EQ_U64(s_rev.matched_lines, s_fwd.matched_lines);
    CHECK_EQ_U64(rev_stats.matched_lines, s_fwd.matched_lines);

    CHECK_EQ_INT(webgrep_search_reverse_at(re_m, slice_read_at_cb, &ra, (uint64_t)sample.len, 1,
                                           NULL, NULL, NULL, &s_rev_at), WEBGREP_OK);
    CHECK_EQ_U64(s_rev_at.matched_lines, s_fwd.matched_lines);

    /* 3. probe_line_slice & probe_line_at partition invariant: start <= off < raw_end */
    uint64_t probes[3] = { 0, (uint64_t)(sample.len / 2), (uint64_t)(sample.len - 1) };
    uint8_t pbuf[4096];
    for (size_t i = 0; i < 3; ++i) {
        webgrep_line_probe_t p1 = {0}, p2 = {0};
        CHECK_EQ_INT(webgrep_probe_line_slice(sample.data, sample.len, probes[i], NULL, &p1), 1);
        CHECK(p1.start_offset <= probes[i] && probes[i] < p1.raw_end_offset);

        CHECK_EQ_INT(webgrep_probe_line_at(slice_read_at_cb, &ra, (uint64_t)sample.len, 1,
                                           probes[i], pbuf, sizeof(pbuf), NULL, &p2), 1);
        CHECK_EQ_U64(p2.start_offset, p1.start_offset);
        CHECK_EQ_U64(p2.end_offset, p1.end_offset);
        CHECK_EQ_U64(p2.bytes_len, p1.bytes_len);
        if (p1.bytes_len > 0) {
            CHECK(memcmp(p1.bytes_ptr, p2.bytes_ptr, p1.bytes_len) == 0);
        }
    }

    webgrep_matcher_free(re_m);
    free_buf(&sample);
    printf("[09/13] ByteRange, search_reverse (slice+at), & probe_line (slice+at): PASS\n");
}

static void test_ngram_bloom_pull_and_cancel(const char *root) {
    owned_buf_t sample = load_fixture(root, "compressed/sample.txt");

    /* 1. NgramBloom build, merge, serialize/deserialize, zero-false-negative invariant */
    webgrep_bloom_config_t bcfg = webgrep_bloom_config_default();
    webgrep_bloom_t *b1 = NULL, *b2 = NULL, *b3 = NULL;
    CHECK_EQ_INT(webgrep_bloom_new(&bcfg, &b1), WEBGREP_OK);
    CHECK_EQ_INT(webgrep_bloom_new(&bcfg, &b2), WEBGREP_OK);

    size_t half = sample.len / 2;
    CHECK_EQ_INT(webgrep_bloom_add(b1, sample.data, half), WEBGREP_OK);
    CHECK_EQ_INT(webgrep_bloom_add(b2, sample.data + half, sample.len - half), WEBGREP_OK);
    CHECK_EQ_INT(webgrep_bloom_merge(b1, b2), WEBGREP_OK);

    size_t ser_len = 0;
    CHECK_EQ_INT(webgrep_bloom_serialize(b1, NULL, 0, &ser_len), WEBGREP_OK);
    CHECK(ser_len > 0);
    uint8_t *ser = (uint8_t *)malloc(ser_len);
    CHECK(ser != NULL);
    CHECK_EQ_INT(webgrep_bloom_serialize(b1, ser, ser_len, &ser_len), WEBGREP_OK);
    CHECK_EQ_INT(webgrep_bloom_deserialize(ser, ser_len, &b3), WEBGREP_OK);
    free(ser);

    char tok[32];
    size_t tok_len = extract_ascii_token(sample.data, sample.len, 5, 12, tok);
    CHECK(tok_len >= 5);

    webgrep_matcher_t *m_hit = NULL, *m_miss = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)tok, tok_len, NULL, &m_hit), WEBGREP_OK);
    CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"ZXQJ987654_ABSENT", 17, NULL, &m_miss), WEBGREP_OK);
    CHECK_EQ_INT(webgrep_bloom_may_contain(b3, m_hit), 1);
    CHECK_EQ_INT(webgrep_bloom_may_contain(b3, m_miss), 0);

    webgrep_bloom_free(b1);
    webgrep_bloom_free(b2);
    webgrep_bloom_free(b3);

    /* 2. Pull iterator (slice & 17-byte reader) */
    webgrep_pull_t *pull = NULL;
    CHECK_EQ_INT(webgrep_pull_open_slice(m_hit, sample.data, sample.len, NULL, &pull), WEBGREP_OK);
    webgrep_line_event_t ev;
    webgrep_summary_t psum = {0};
    uint64_t pull_count = 0;
    while (webgrep_pull_next(pull, &ev, &psum) == 1) {
        pull_count++;
    }
    CHECK(pull_count > 0 && pull_count == psum.matched_lines);
    webgrep_pull_free(pull);

    chunk_reader_t pr = { sample.data, sample.len, 0, 17 };
    CHECK_EQ_INT(webgrep_pull_open_reader(m_hit, chunk_read_cb, &pr, NULL, &pull), WEBGREP_OK);
    uint64_t rpull_count = 0;
    memset(&psum, 0, sizeof(psum));
    while (webgrep_pull_next(pull, &ev, &psum) == 1) {
        rpull_count++;
    }
    CHECK_EQ_U64(rpull_count, pull_count);
    webgrep_pull_free(pull);

    /* 3. CancelToken trigger & reset */
    webgrep_cancel_t *cancel = webgrep_cancel_new();
    CHECK(cancel != NULL);
    webgrep_cancel_trigger(cancel);
    webgrep_config_t ccfg = webgrep_config_default();
    ccfg.cancel = cancel;
    webgrep_summary_t csum = {0};
    CHECK_EQ_INT(webgrep_search_slice(m_hit, sample.data, sample.len, &ccfg, NULL, NULL, &csum), WEBGREP_OK);
    CHECK_EQ_U64(csum.matched_lines, 0);

    webgrep_cancel_reset(cancel);
    memset(&csum, 0, sizeof(csum));
    CHECK_EQ_INT(webgrep_search_slice(m_hit, sample.data, sample.len, &ccfg, NULL, NULL, &csum), WEBGREP_OK);
    CHECK_EQ_U64(csum.matched_lines, pull_count);

    webgrep_cancel_free(cancel);
    webgrep_matcher_free(m_hit);
    webgrep_matcher_free(m_miss);
    free_buf(&sample);
    printf("[10/13] NgramBloom (merge/serde/0-FN), Pull iterators, & CancelToken: PASS\n");
}

static void test_captures_and_named_replacement(void) {
    const char *pat = "(?P<svc>[a-z]+):(?<code_num>[0-9]{3})";
    webgrep_matcher_t *re = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)pat, strlen(pat), NULL, NULL, &re), WEBGREP_OK);

    CHECK_EQ_INT(webgrep_matcher_group_index(re, "svc", 3), 1);
    CHECK_EQ_INT(webgrep_matcher_group_index(re, "code_num", 8), 2);
    CHECK_EQ_INT(webgrep_matcher_group_index(re, "missing", 7), 0);

    const char *doc = "req1 auth:503 retry\nreq2 cache:200 ok\n";
    webgrep_scratch_t *scratch = webgrep_scratch_new();
    CHECK(scratch != NULL);

    webgrep_captures_t caps;
    memset(&caps, 0, sizeof(caps));
    CHECK_EQ_INT(webgrep_find_captures(re, (const uint8_t *)doc, strlen(doc), 0, 1, scratch, &caps), 1);
    CHECK_EQ_U64(caps.group_count, 2);
    CHECK(caps.groups[0].matched == 1 && caps.groups[0].end - caps.groups[0].start == 4);
    CHECK(memcmp(doc + caps.groups[0].start, "auth", 4) == 0);
    CHECK(caps.groups[1].matched == 1 && caps.groups[1].end - caps.groups[1].start == 3);
    CHECK(memcmp(doc + caps.groups[1].start, "503", 3) == 0);

    const char *tmpl = "[${code_num}@${svc}]";
    webgrep_config_t cfg = webgrep_config_default();
    cfg.scratch = scratch;
    cfg.replacement_ptr = (const uint8_t *)tmpl;
    cfg.replacement_len = strlen(tmpl);

    line_stats_t st = {0};
    st.expected_repl_substr = "[503@auth]";
    webgrep_summary_t sum = {0};
    CHECK_EQ_INT(webgrep_search_slice(re, (const uint8_t *)doc, strlen(doc), &cfg, on_line_stats, &st, &sum), WEBGREP_OK);
    CHECK_EQ_U64(sum.matched_lines, 2);
    CHECK_EQ_INT(st.saw_replacement, 1);

    webgrep_scratch_free(scratch);
    webgrep_matcher_free(re);
    printf("[11/13] Regex captures, group_index, & ${name} replacement: PASS\n");
}

typedef struct {
    const webgrep_matcher_t *matcher;
    const uint8_t           *data;
    size_t                   len;
    uint64_t                 expected_lines;
    int                      ok;
} mt_arg_t;

static void *mt_worker(void *arg) {
    mt_arg_t *w = (mt_arg_t *)arg;
    webgrep_scratch_t *sc = webgrep_scratch_new();
    if (!sc) {
        w->ok = 0;
        return NULL;
    }
    webgrep_config_t cfg = webgrep_config_default();
    cfg.scratch = sc;
    for (int i = 0; i < 20; ++i) {
        webgrep_summary_t sum = {0};
        if (webgrep_search_slice(w->matcher, w->data, w->len, &cfg, NULL, NULL, &sum) != WEBGREP_OK ||
            sum.matched_lines != w->expected_lines) {
            webgrep_scratch_free(sc);
            w->ok = 0;
            return NULL;
        }
    }
    webgrep_scratch_free(sc);
    w->ok = 1;
    return NULL;
}

static void test_multithreaded_shared_matcher(const char *root) {
    owned_buf_t sample = load_fixture(root, "compressed/sample.txt");

    webgrep_matcher_t *re = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"[A-Za-z]{5,}", 12, NULL, NULL, &re), WEBGREP_OK);

    webgrep_summary_t ref = {0};
    CHECK_EQ_INT(webgrep_search_slice(re, sample.data, sample.len, NULL, NULL, NULL, &ref), WEBGREP_OK);

    pthread_t threads[4];
    mt_arg_t args[4];
    for (int i = 0; i < 4; ++i) {
        args[i].matcher = re;
        args[i].data = sample.data;
        args[i].len = sample.len;
        args[i].expected_lines = ref.matched_lines;
        args[i].ok = 0;
        CHECK_EQ_INT(pthread_create(&threads[i], NULL, mt_worker, &args[i]), 0);
    }
    for (int i = 0; i < 4; ++i) {
        CHECK_EQ_INT(pthread_join(threads[i], NULL), 0);
        CHECK_EQ_INT(args[i].ok, 1);
    }

    webgrep_matcher_free(re);
    free_buf(&sample);
    printf("[12/13] Multithreaded shared matcher (4 threads x 20 iters): PASS\n");
}

static void test_ffi_throughput_check(const char *root) {
    owned_buf_t sample = load_fixture(root, "compressed/sample.txt");
    CHECK(sample.len > 0);

    /* Tile fixture into a ~1 MiB contiguous buffer so throughput reflects steady-state FFI scan */
    const size_t target_len = 1024u * 1024u;
    size_t reps = (target_len + sample.len - 1) / sample.len;
    size_t total_len = reps * sample.len;
    uint8_t *hay = (uint8_t *)malloc(total_len);
    CHECK(hay != NULL);
    for (size_t r = 0; r < reps; ++r) {
        memcpy(hay + r * sample.len, sample.data, sample.len);
    }

    webgrep_matcher_t *lit = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"ZXQJ_BENCH_MISS_99", 18, NULL, &lit), WEBGREP_OK);
    webgrep_scratch_t *scratch = webgrep_scratch_new();
    CHECK(scratch != NULL);

    webgrep_config_t cfg = webgrep_config_default();
    cfg.scratch = scratch;
    cfg.line_number = 0;

    /* Warmup */
    webgrep_summary_t sum = {0};
    CHECK_EQ_INT(webgrep_search_slice(lit, hay, total_len, &cfg, NULL, NULL, &sum), WEBGREP_OK);
    g_ffi_sink ^= sum.bytes_searched + sum.matched_lines;

    const int iters = 32;
    uint64_t t0 = monotonic_ns();
    for (int i = 0; i < iters; ++i) {
        memset(&sum, 0, sizeof(sum));
        CHECK_EQ_INT(webgrep_search_slice(lit, hay, total_len, &cfg, NULL, NULL, &sum), WEBGREP_OK);
        g_ffi_sink += sum.bytes_searched + sum.matched_lines + sum.matches;
    }
    uint64_t dt_ns = monotonic_ns() - t0;
    double dt_s = (dt_ns > 0) ? ((double)dt_ns / 1e9) : 1e-9;
    double total_mib = ((double)total_len * (double)iters) / (1024.0 * 1024.0);
    double mib_s = total_mib / dt_s;
    double us_per_call = ((double)dt_ns / (double)iters) / 1000.0;

    CHECK(g_ffi_sink > 0);
    webgrep_scratch_free(scratch);
    webgrep_matcher_free(lit);
    free(hay);
    free_buf(&sample);

    printf("[13/13] FFI throughput check (%d x %.2f MiB): %.1f MiB/s (%.1f us/call, sink=%llu): PASS\n",
           iters, (double)total_len / (1024.0 * 1024.0), mib_s, us_per_call,
           (unsigned long long)g_ffi_sink);
}

int main(int argc, char **argv) {
    const char *corpus_root = (argc > 1 && argv[1] && argv[1][0] != '\0') ? argv[1] : "corpus";

    printf("=== libwebgrep-corpus C11 ABI Verification & FFI Suite ===\n");
    printf("Corpus root: %s\n", corpus_root);

    test_version_and_defaults();
    test_literal_multi_regex_set(corpus_root);
    test_whole_word_unicode_vs_ascii(corpus_root);
    test_encodings_utf8_gbk_utf16le(corpus_root);
    test_streaming_17b_chunks(corpus_root);
    test_archives_slice_and_reader(corpus_root);
    test_security_zip_bomb_and_zip_slip(corpus_root);
    test_flow_pause_resume_and_skip(corpus_root);
    test_byte_range_reverse_and_probe(corpus_root);
    test_ngram_bloom_pull_and_cancel(corpus_root);
    test_captures_and_named_replacement();
    test_multithreaded_shared_matcher(corpus_root);
    test_ffi_throughput_check(corpus_root);

    printf("=== ALL 13 C11 ABI & FFI CHECKS PASSED ===\n");
    return 0;
}
