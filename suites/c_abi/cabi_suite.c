/**
 * @file cabi_suite.c
 * @brief Comprehensive C11 ABI Verification & FFI Throughput Harness for libwebgrep v0.10.2.
 *
 * Strictly conforms to -std=c11 -Wall -Wextra -Werror (with _POSIX_C_SOURCE 200809L).
 * Links against libwebgrep.a, includes "webgrep.h", and exercises all 59 exported C ABI
 * functions against real fixture files under corpus/fixtures/ (or argv[1]/fixtures/)
 * plus deterministic in-memory test vectors.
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
 * File, Compression-Builder, & Timing Helpers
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

static void put_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static uint32_t adler32_calc(const uint8_t *data, size_t len) {
    uint32_t a = 1u, b = 0u;
    for (size_t i = 0; i < len; ++i) {
        a = (a + data[i]) % 65521u;
        b = (b + a) % 65521u;
    }
    return (b << 16) | a;
}

/* Builds a valid RFC 1951 raw stored-block Deflate stream (payload len <= 65535). */
static owned_buf_t build_raw_deflate_stored(const uint8_t *payload, size_t len) {
    CHECK(len <= 65535u);
    size_t total = 5u + len;
    uint8_t *buf = (uint8_t *)malloc(total);
    CHECK(buf != NULL);
    uint16_t ulen = (uint16_t)len;
    uint16_t nlen = (uint16_t)(~ulen);
    buf[0] = 0x01u; /* BFINAL=1, BTYPE=00 (stored) */
    buf[1] = (uint8_t)(ulen & 0xFFu);
    buf[2] = (uint8_t)((ulen >> 8) & 0xFFu);
    buf[3] = (uint8_t)(nlen & 0xFFu);
    buf[4] = (uint8_t)((nlen >> 8) & 0xFFu);
    if (len > 0) memcpy(buf + 5, payload, len);
    owned_buf_t out = { buf, total };
    return out;
}

/* Builds a valid RFC 1950 Zlib stored-block stream (payload len <= 65535). */
static owned_buf_t build_zlib_stored(const uint8_t *payload, size_t len) {
    CHECK(len <= 65535u);
    size_t total = 2u + 5u + len + 4u;
    uint8_t *buf = (uint8_t *)malloc(total);
    CHECK(buf != NULL);
    uint16_t ulen = (uint16_t)len;
    uint16_t nlen = (uint16_t)(~ulen);
    buf[0] = 0x78u; /* CMF: deflate, 32K window */
    buf[1] = 0x01u; /* FLG: FCHECK valid (0x7801 % 31 == 0) */
    buf[2] = 0x01u; /* BFINAL=1, BTYPE=00 */
    buf[3] = (uint8_t)(ulen & 0xFFu);
    buf[4] = (uint8_t)((ulen >> 8) & 0xFFu);
    buf[5] = (uint8_t)(nlen & 0xFFu);
    buf[6] = (uint8_t)((nlen >> 8) & 0xFFu);
    if (len > 0) memcpy(buf + 7, payload, len);
    uint32_t adl = adler32_calc(payload, len);
    buf[7 + len + 0] = (uint8_t)((adl >> 24) & 0xFFu);
    buf[7 + len + 1] = (uint8_t)((adl >> 16) & 0xFFu);
    buf[7 + len + 2] = (uint8_t)((adl >> 8) & 0xFFu);
    buf[7 + len + 3] = (uint8_t)(adl & 0xFFu);
    owned_buf_t out = { buf, total };
    return out;
}

/*
 * Builds a valid 2-frame Seekable Zstd stream (RFC 8878 raw-block frames + official
 * skippable seek-table frame 0x184D2A5E / 0x8F92EAB1) for payload lengths <= 255 each.
 */
static owned_buf_t build_seekable_zstd_2frame(const uint8_t *p1, size_t n1,
                                              const uint8_t *p2, size_t n2) {
    CHECK(n1 > 0 && n1 <= 255u);
    CHECK(n2 > 0 && n2 <= 255u);
    /* Each raw Zstd frame: 4B magic + 1B FHD (0x20: Single_Segment) + 1B FCS + 3B block hdr + n bytes */
    size_t f1_len = 9u + n1;
    size_t f2_len = 9u + n2;
    /* Seek table skippable frame: 4B magic + 4B size (2*8 + 9 = 25) + 2*8B entries + 9B footer = 33B */
    size_t st_len = 8u + 16u + 9u;
    size_t total = f1_len + f2_len + st_len;

    uint8_t *buf = (uint8_t *)malloc(total);
    CHECK(buf != NULL);
    size_t pos = 0;

    /* Frame 1 */
    put_u32_le(buf + pos, 0xFD2FB528u); pos += 4;
    buf[pos++] = 0x20u; /* Single_Segment_Flag=1, FCS_Field_Size=0 (1-byte FCS) */
    buf[pos++] = (uint8_t)n1;
    uint32_t bh1 = ((uint32_t)n1 << 3) | 1u; /* Last_Block=1, Block_Type=0 (Raw) */
    buf[pos++] = (uint8_t)(bh1 & 0xFFu);
    buf[pos++] = (uint8_t)((bh1 >> 8) & 0xFFu);
    buf[pos++] = (uint8_t)((bh1 >> 16) & 0xFFu);
    memcpy(buf + pos, p1, n1); pos += n1;

    /* Frame 2 */
    put_u32_le(buf + pos, 0xFD2FB528u); pos += 4;
    buf[pos++] = 0x20u;
    buf[pos++] = (uint8_t)n2;
    uint32_t bh2 = ((uint32_t)n2 << 3) | 1u;
    buf[pos++] = (uint8_t)(bh2 & 0xFFu);
    buf[pos++] = (uint8_t)((bh2 >> 8) & 0xFFu);
    buf[pos++] = (uint8_t)((bh2 >> 16) & 0xFFu);
    memcpy(buf + pos, p2, n2); pos += n2;

    /* Seek Table Skippable Frame */
    put_u32_le(buf + pos, 0x184D2A5Eu); pos += 4;
    put_u32_le(buf + pos, 25u);         pos += 4; /* 2 * 8B + 9B footer */
    put_u32_le(buf + pos, (uint32_t)f1_len); pos += 4;
    put_u32_le(buf + pos, (uint32_t)n1);     pos += 4;
    put_u32_le(buf + pos, (uint32_t)f2_len); pos += 4;
    put_u32_le(buf + pos, (uint32_t)n2);     pos += 4;
    put_u32_le(buf + pos, 2u);               pos += 4; /* num_frames */
    buf[pos++] = 0x00u;                                /* descriptor: no checksum */
    put_u32_le(buf + pos, 0x8F92EAB1u);      pos += 4; /* footer magic */

    CHECK(pos == total);
    owned_buf_t out = { buf, total };
    return out;
}

static int bytes_contains(const uint8_t *hay, size_t hay_len, const char *needle, size_t needle_len) {
    if (needle_len == 0) return 1;
    if (!hay || hay_len < needle_len) return 0;
    for (size_t i = 0; i + needle_len <= hay_len; ++i) {
        if (memcmp(hay + i, needle, needle_len) == 0) return 1;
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
    uint64_t first_line_number;
    uint64_t last_line_number;
    uint64_t first_column;
    uint64_t first_u16_column;
    size_t   first_span_start;
    size_t   first_span_end;
    size_t   first_span_u16_start;
    size_t   first_span_u16_end;
    size_t   first_bytes_len;
    uint8_t  first_line_number_known;
    size_t   max_path_len;
    int      check_descending;
    int      descending_ok;
    int      saw_replacement;
    const char *expected_repl_substr;
    int32_t  last_pattern_id;
    uint64_t stop_after_matches;
} line_stats_t;

static int on_line_stats(const webgrep_line_event_t *ev, void *userdata) {
    line_stats_t *st = (line_stats_t *)userdata;
    if (!st || !ev) return 0;
    if (ev->path_len > st->max_path_len) {
        st->max_path_len = ev->path_len;
    }
    if (ev->is_context) {
        st->context_lines++;
        return 0;
    }
    if (st->matched_lines == 0) {
        st->first_offset = ev->byte_offset;
        st->first_line_number = ev->line_number;
        st->first_column = ev->column;
        st->first_u16_column = ev->u16_column;
        st->first_bytes_len = ev->bytes_len;
        st->first_line_number_known = ev->line_number_known;
        if (ev->matches_len > 0 && ev->matches_ptr) {
            st->first_span_start = ev->matches_ptr[0].start;
            st->first_span_end = ev->matches_ptr[0].end;
            st->first_span_u16_start = ev->matches_ptr[0].u16_start;
            st->first_span_u16_end = ev->matches_ptr[0].u16_end;
        }
    } else if (st->check_descending && ev->byte_offset >= st->prev_offset) {
        st->descending_ok = 0;
    }
    st->prev_offset = ev->byte_offset;
    st->last_offset = ev->byte_offset;
    st->last_line_number = ev->line_number;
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
    if (st->stop_after_matches > 0 && st->matched_lines >= st->stop_after_matches) {
        return 1;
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

static int fail_read_at_cb(uint64_t offset, uint8_t *buf, size_t cap, size_t *out_n, void *userdata) {
    (void)offset;
    (void)buf;
    (void)cap;
    (void)out_n;
    (void)userdata;
    return -1;
}

typedef struct {
    uint64_t total_seen;
    uint64_t page_seen;
    uint64_t page_limit;
    uint64_t skip_after;
    uint64_t skip_target;
    uint64_t stop_after;
} flow_ctx_t;

static void on_flow_line(const webgrep_line_event_t *ev, void *userdata, webgrep_flow_t *out_flow) {
    (void)ev;
    flow_ctx_t *ctx = (flow_ctx_t *)userdata;
    ctx->total_seen++;
    ctx->page_seen++;
    if (ctx->stop_after > 0 && ctx->total_seen >= ctx->stop_after) {
        out_flow->action = WEBGREP_FLOW_STOP;
    } else if (ctx->page_limit > 0 && ctx->page_seen >= ctx->page_limit) {
        out_flow->action = WEBGREP_FLOW_PAUSE;
    } else if (ctx->skip_after > 0 && ctx->total_seen == ctx->skip_after) {
        out_flow->action = WEBGREP_FLOW_SKIP_TO;
        out_flow->skip_to_offset = ctx->skip_target;
    }
}

typedef struct {
    size_t      entries_seen;
    size_t      files_allowed;
    const char *skip_substr;
} archive_filter_ctx_t;

static bool selective_archive_filter(void *user_data, const webgrep_archive_entry_meta_t *meta) {
    archive_filter_ctx_t *ctx = (archive_filter_ctx_t *)user_data;
    if (!ctx || !meta) return true;
    ctx->entries_seen++;
    if (meta->kind != WEBGREP_ENTRY_FILE) return false;
    if (ctx->skip_substr && meta->path_ptr &&
        bytes_contains(meta->path_ptr, meta->path_len, ctx->skip_substr, strlen(ctx->skip_substr))) {
        return false;
    }
    ctx->files_allowed++;
    return true;
}

typedef struct {
    const char *reject_substr;
    uint64_t    calls;
    uint64_t    rejected;
} line_filter_ctx_t;

static bool reject_substr_line_filter(void *user_data, const webgrep_line_filter_candidate_t *cand) {
    line_filter_ctx_t *ctx = (line_filter_ctx_t *)user_data;
    if (!ctx || !cand) return true;
    ctx->calls++;
    CHECK(cand->bytes_ptr != NULL);
    CHECK(cand->raw_bytes_ptr != NULL);
    if (ctx->reject_substr &&
        bytes_contains(cand->bytes_ptr, cand->bytes_len, ctx->reject_substr, strlen(ctx->reject_substr))) {
        ctx->rejected++;
        return false;
    }
    return true;
}

/* ============================================================================
 * Test Sections (17 Comprehensive Sections Covering 59/59 C ABI Functions)
 * ========================================================================= */

static void test_01_version_defaults_and_null_safety(void) {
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

    /* NULL-safety guarantees across all free/reset/accessor functions */
    webgrep_matcher_free(NULL);
    webgrep_scratch_free(NULL);
    webgrep_cancel_trigger(NULL);
    webgrep_cancel_reset(NULL);
    webgrep_cancel_free(NULL);
    webgrep_pull_free(NULL);
    webgrep_bloom_free(NULL);
    webgrep_zstd_seek_table_free(NULL);
    CHECK_EQ_U64(webgrep_zstd_seek_table_uncompressed_size(NULL), 0);
    webgrep_gzip_index_free(NULL);
    CHECK_EQ_U64(webgrep_gzip_index_uncompressed_size(NULL), 0);
    webgrep_resume_state_reset(NULL);
    webgrep_resume_state_free(NULL);
    CHECK_EQ_U64(webgrep_resume_state_offset(NULL), 0);
    CHECK_EQ_INT(webgrep_resume_state_is_paused(NULL), 0);

    printf("[01/17] Version (%s), default structs, & NULL-safe handles: PASS\n", ver);
}

static void test_02_literal_multi_regex_set_exact(const char *root) {
    owned_buf_t sample = load_fixture(root, "compressed/sample.txt");
    owned_buf_t fp_trap = load_fixture(root, "adversarial/prefilter_fp_trap.txt");
    owned_buf_t ml_blocks = load_fixture(root, "adversarial/multiline_blocks.txt");
    owned_buf_t redos = load_fixture(root, "adversarial/redos_traps.txt");

    CHECK_EQ_U64(sample.len, 14865);

    webgrep_scratch_t *scratch = webgrep_scratch_new();
    CHECK(scratch != NULL);

    webgrep_config_t cfg = webgrep_config_default();
    cfg.scratch = scratch;

    /* 1. Exact literal counts on compressed/sample.txt (from expected_counts.json) */
    {
        const char *needle = "Sherlock Holmes";
        webgrep_matcher_t *lit_m = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)needle, strlen(needle), NULL, &lit_m), WEBGREP_OK);
        CHECK(lit_m != NULL);

        webgrep_match_t m;
        CHECK_EQ_INT(webgrep_find(lit_m, sample.data, sample.len, 0, &m), 1);
        CHECK_EQ_U64(m.end - m.start, strlen(needle));
        CHECK(memcmp(sample.data + m.start, needle, strlen(needle)) == 0);

        webgrep_summary_t sum = {0};
        line_stats_t st = {0};
        CHECK_EQ_INT(webgrep_search_slice(lit_m, sample.data, sample.len, &cfg, on_line_stats, &st, &sum), WEBGREP_OK);
        CHECK_EQ_U64(sum.matches, 6);
        CHECK_EQ_U64(st.matched_lines, sum.matched_lines);

        /* Case-insensitive & smart-case check */
        webgrep_find_options_t ic_opts = webgrep_find_options_default();
        ic_opts.case_mode = WEBGREP_CASE_INSENSITIVE;
        webgrep_matcher_t *lit_ic = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"sherlock holmes", 15, &ic_opts, &lit_ic), WEBGREP_OK);
        webgrep_summary_t sum_ic = {0};
        CHECK_EQ_INT(webgrep_search_slice(lit_ic, sample.data, sample.len, &cfg, NULL, NULL, &sum_ic), WEBGREP_OK);
        CHECK_EQ_U64(sum_ic.matches, 6);

        webgrep_find_options_t sc_opts = webgrep_find_options_default();
        sc_opts.case_mode = WEBGREP_CASE_SMART;
        webgrep_matcher_t *lit_sc_lo = NULL, *lit_sc_hi = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"sherlock holmes", 15, &sc_opts, &lit_sc_lo), WEBGREP_OK);
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"SHERLOCK HOLMES", 15, &sc_opts, &lit_sc_hi), WEBGREP_OK);
        webgrep_summary_t sum_lo = {0}, sum_hi = {0};
        CHECK_EQ_INT(webgrep_search_slice(lit_sc_lo, sample.data, sample.len, &cfg, NULL, NULL, &sum_lo), WEBGREP_OK);
        CHECK_EQ_INT(webgrep_search_slice(lit_sc_hi, sample.data, sample.len, &cfg, NULL, NULL, &sum_hi), WEBGREP_OK);
        CHECK_EQ_U64(sum_lo.matches, 6);
        CHECK_EQ_U64(sum_hi.matches, 0);

        webgrep_matcher_free(lit_m);
        webgrep_matcher_free(lit_ic);
        webgrep_matcher_free(lit_sc_lo);
        webgrep_matcher_free(lit_sc_hi);
    }

    /* 2. Multi-pattern literal on prefilter_fp_trap.txt with exact ground-truth counts */
    {
        const char *mpat_strs[2] = { "SHERLOCK_HOLMES_TRUE", "ERROR_CRITICAL_PANIC" };
        webgrep_pattern_t mpats[2];
        for (size_t i = 0; i < 2; ++i) {
            mpats[i].ptr = (const uint8_t *)mpat_strs[i];
            mpats[i].len = strlen(mpat_strs[i]);
        }
        webgrep_matcher_t *multi_m = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_multi(mpats, 2, NULL, &multi_m), WEBGREP_OK);
        webgrep_summary_t sum_multi = {0};
        line_stats_t st = {0};
        CHECK_EQ_INT(webgrep_search_slice(multi_m, fp_trap.data, fp_trap.len, &cfg, on_line_stats, &st, &sum_multi), WEBGREP_OK);
        CHECK_EQ_U64(sum_multi.matches, 5);       /* 3 + 2 exact from expected_counts.json */
        CHECK_EQ_U64(st.matched_lines, sum_multi.matched_lines);
        CHECK(st.last_pattern_id == 0 || st.last_pattern_id == 1);
        webgrep_matcher_free(multi_m);
    }

    /* 3. RegexSet + webgrep_regex_set_matches exact counts on multiline_blocks.txt */
    {
        webgrep_compile_diag_t diag;
        memset(&diag, 0, sizeof(diag));
        webgrep_pattern_t rset_pats[4] = {
            { (const uint8_t *)"Traceback \\(most recent call last\\):", sizeof("Traceback \\(most recent call last\\):") - 1 },
            { (const uint8_t *)"SearchWindow", sizeof("SearchWindow") - 1 },
            { (const uint8_t *)"IllegalStateException", sizeof("IllegalStateException") - 1 },
            { (const uint8_t *)"ZXQJ_NEVER_MATCHES_999", sizeof("ZXQJ_NEVER_MATCHES_999") - 1 }
        };
        webgrep_matcher_t *rset_m = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_regex_set(rset_pats, 4, NULL, &diag, &rset_m), WEBGREP_OK);

        uint32_t ids[4] = {0};
        size_t id_count = 0;
        CHECK_EQ_INT(webgrep_regex_set_matches(rset_m, ml_blocks.data, ml_blocks.len, ids, 4, &id_count), WEBGREP_OK);
        CHECK_EQ_U64(id_count, 3);
        CHECK_EQ_U64(ids[0], 0);
        CHECK_EQ_U64(ids[1], 1);
        CHECK_EQ_U64(ids[2], 2);

        webgrep_summary_t sum_rset = {0};
        CHECK_EQ_INT(webgrep_search_slice(rset_m, ml_blocks.data, ml_blocks.len, &cfg, NULL, NULL, &sum_rset), WEBGREP_OK);
        CHECK_EQ_U64(sum_rset.matches, 5); /* 2 + 2 + 1 exact from expected_counts.json */
        webgrep_matcher_free(rset_m);
    }

    /* 4. ReDoS linear-time verification & sentinel exact match on redos_traps.txt */
    {
        webgrep_compile_diag_t diag;
        memset(&diag, 0, sizeof(diag));
        webgrep_matcher_t *redos_re = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"(a+)+b", 6, NULL, &diag, &redos_re), WEBGREP_OK);
        uint64_t t0 = monotonic_ns();
        webgrep_summary_t sum_redos = {0};
        CHECK_EQ_INT(webgrep_search_slice(redos_re, redos.data, redos.len, &cfg, NULL, NULL, &sum_redos), WEBGREP_OK);
        uint64_t elapsed_ms = (monotonic_ns() - t0) / 1000000ULL;
        CHECK(elapsed_ms < 2000ULL);
        webgrep_matcher_free(redos_re);

        webgrep_matcher_t *sent_m = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"REDOS_SENTINEL_MATCH", 20, NULL, &sent_m), WEBGREP_OK);
        webgrep_summary_t sum_sent = {0};
        CHECK_EQ_INT(webgrep_search_slice(sent_m, redos.data, redos.len, &cfg, NULL, NULL, &sum_sent), WEBGREP_OK);
        CHECK_EQ_U64(sum_sent.matches, 1);
        webgrep_matcher_free(sent_m);

        printf("[02/17] Literal, Multi, Regex, RegexSet, & ReDoS exact counts (%llu ms): PASS\n",
               (unsigned long long)elapsed_ms);
    }

    webgrep_scratch_free(scratch);
    free_buf(&sample);
    free_buf(&fp_trap);
    free_buf(&ml_blocks);
    free_buf(&redos);
}

static void test_03_whole_word_and_utf8_exact(const char *root) {
    owned_buf_t utf8 = load_fixture(root, "encodings/utf8_multilingual.txt");

    /* Deterministic Unicode vs ASCII word-boundary contrast:
     * In "caf\xC3\xA9" ("café"), 'é' is a Unicode word character but NOT an ASCII word character.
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

    /* On utf8_multilingual.txt: "café" occurs 4 times; "caf" ASCII whole-word >= Unicode whole-word */
    webgrep_summary_t fix_uni = {0}, fix_asc = {0};
    CHECK_EQ_INT(webgrep_search_slice(m_caf, utf8.data, utf8.len, &cfg_uni, NULL, NULL, &fix_uni), WEBGREP_OK);
    CHECK_EQ_INT(webgrep_search_slice(m_caf, utf8.data, utf8.len, &cfg_asc, NULL, NULL, &fix_asc), WEBGREP_OK);
    CHECK_EQ_U64(fix_uni.matches, 0);
    CHECK_EQ_U64(fix_asc.matches, 4);

    /* Exact ground-truth token counts on utf8_multilingual.txt (from expected_counts.json) */
    const struct { const char *needle; uint64_t expected; } tokens[] = {
        { "SHERLOCK_UTF8_NEEDLE", 2 },
        { "Kelvin",               3 },
        { "caf\xC3\xA9",          4 },
        { "stra\xC3\x9F" "e",     2 },
        { "\xE4\xB8\xAD\xE6\x96\x87\xE6\xA3\x80\xE7\xB4\xA2\xE6\xB5\x8B\xE8\xAF\x95", 3 }, /* 中文检索测试 */
        { "\xF0\x9F\x94\x8D",     2 }, /* 🔍 */
    };
    for (size_t i = 0; i < sizeof(tokens) / sizeof(tokens[0]); ++i) {
        webgrep_matcher_t *mt = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal(
            (const uint8_t *)tokens[i].needle, strlen(tokens[i].needle), NULL, &mt), WEBGREP_OK);
        webgrep_summary_t sm = {0};
        CHECK_EQ_INT(webgrep_search_slice(mt, utf8.data, utf8.len, NULL, NULL, NULL, &sm), WEBGREP_OK);
        CHECK_EQ_U64(sm.matches, tokens[i].expected);
        webgrep_matcher_free(mt);
    }

    webgrep_matcher_free(m_caf);
    free_buf(&utf8);
    printf("[03/17] Whole-word UNICODE vs ASCII & utf8_multilingual exact counts: PASS\n");
}

static void test_04_all_17_encodings_and_charsets(const char *root) {
    owned_buf_t f_gbk = load_fixture(root, "encodings/gbk_sample.txt");
    owned_buf_t f_u16le = load_fixture(root, "encodings/utf16le_bom.txt");
    owned_buf_t f_u16be = load_fixture(root, "encodings/utf16be_bom.txt");
    owned_buf_t f_lat1 = load_fixture(root, "encodings/latin1_sample.txt");
    owned_buf_t f_mal = load_fixture(root, "encodings/malformed_utf8.bin");

    /* 1. Exact transcoded triplet parity: GBK == UTF-16LE == UTF-16BE (from expected_counts.json) */
    const struct { const char *needle; uint64_t expected; } triplet_toks[] = {
        { "EngineStatus", 5 },
        { "req-100",      9 },
        { "\xE6\xA3\x80\xE7\xB4\xA2\xE5\xBC\x95\xE6\x93\x8E", 4 }, /* 检索引擎 */
        { "\xE9\xAB\x98\xE9\x80\x9F\xE6\xA4\x9C\xE7\xB4\xA2", 1 }, /* 高速検索 */
    };
    for (size_t i = 0; i < sizeof(triplet_toks) / sizeof(triplet_toks[0]); ++i) {
        webgrep_matcher_t *mt = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal(
            (const uint8_t *)triplet_toks[i].needle, strlen(triplet_toks[i].needle), NULL, &mt), WEBGREP_OK);

        webgrep_config_t cfg = webgrep_config_default();
        webgrep_summary_t s_gbk = {0}, s_gbk_r = {0}, s_u16le = {0}, s_u16be = {0}, s_hdr = {0};

        cfg.encoding = WEBGREP_ENCODING_GBK;
        CHECK_EQ_INT(webgrep_search_slice(mt, f_gbk.data, f_gbk.len, &cfg, NULL, NULL, &s_gbk), WEBGREP_OK);
        CHECK_EQ_U64(s_gbk.matches, triplet_toks[i].expected);

        chunk_reader_t gbk_r = { f_gbk.data, f_gbk.len, 0, 17 };
        CHECK_EQ_INT(webgrep_search_reader(mt, chunk_read_cb, &gbk_r, &cfg, NULL, NULL, &s_gbk_r), WEBGREP_OK);
        CHECK_EQ_U64(s_gbk_r.matches, triplet_toks[i].expected);

        /* HTTP Content-Type charset hint under AUTO */
        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_AUTO;
        cfg.charset_ptr = "text/plain; charset=gbk";
        cfg.charset_len = strlen(cfg.charset_ptr);
        CHECK_EQ_INT(webgrep_search_slice(mt, f_gbk.data, f_gbk.len, &cfg, NULL, NULL, &s_hdr), WEBGREP_OK);
        CHECK_EQ_U64(s_hdr.matches, triplet_toks[i].expected);

        /* UTF-16LE & UTF-16BE (explicit & BOM auto) */
        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_UTF16LE;
        CHECK_EQ_INT(webgrep_search_slice(mt, f_u16le.data, f_u16le.len, &cfg, NULL, NULL, &s_u16le), WEBGREP_OK);
        CHECK_EQ_U64(s_u16le.matches, triplet_toks[i].expected);

        cfg.encoding = WEBGREP_ENCODING_UTF16BE;
        CHECK_EQ_INT(webgrep_search_slice(mt, f_u16be.data, f_u16be.len, &cfg, NULL, NULL, &s_u16be), WEBGREP_OK);
        CHECK_EQ_U64(s_u16be.matches, triplet_toks[i].expected);

        cfg.encoding = WEBGREP_ENCODING_AUTO;
        chunk_reader_t u16be_r = { f_u16be.data, f_u16be.len, 0, 17 };
        webgrep_summary_t s_u16be_auto = {0};
        CHECK_EQ_INT(webgrep_search_reader(mt, chunk_read_cb, &u16be_r, &cfg, NULL, NULL, &s_u16be_auto), WEBGREP_OK);
        CHECK_EQ_U64(s_u16be_auto.matches, triplet_toks[i].expected);

        webgrep_matcher_free(mt);
    }

    /* 2. Latin-1 & malformed_utf8.bin exact ground-truth counts */
    {
        webgrep_config_t cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_LATIN1;
        const struct { const char *needle; uint64_t expected; } lat_toks[] = {
            { "LATIN1_MARKER",    3 },
            { "caf\xC3\xA9",      3 },
            { "r\xC3\xA9sum\xC3\xA9", 2 },
            { "\xC3\xBC" "ber",   2 },
        };
        for (size_t i = 0; i < sizeof(lat_toks) / sizeof(lat_toks[0]); ++i) {
            webgrep_matcher_t *mt = NULL;
            CHECK_EQ_INT(webgrep_matcher_compile_literal(
                (const uint8_t *)lat_toks[i].needle, strlen(lat_toks[i].needle), NULL, &mt), WEBGREP_OK);
            webgrep_summary_t sm = {0};
            CHECK_EQ_INT(webgrep_search_slice(mt, f_lat1.data, f_lat1.len, &cfg, NULL, NULL, &sm), WEBGREP_OK);
            CHECK_EQ_U64(sm.matches, lat_toks[i].expected);
            webgrep_matcher_free(mt);
        }

        webgrep_matcher_t *m_ok = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"VALID_NEEDLE_OK", 15, NULL, &m_ok), WEBGREP_OK);
        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_NONE;
        cfg.binary_mode = WEBGREP_BINARY_NONE;
        webgrep_summary_t s_mal = {0};
        CHECK_EQ_INT(webgrep_search_slice(m_ok, f_mal.data, f_mal.len, &cfg, NULL, NULL, &s_mal), WEBGREP_OK);
        CHECK_EQ_U64(s_mal.matches, 6);
        webgrep_matcher_free(m_ok);
    }

    /* 3. All remaining 10 webgrep_encoding_t modes + HTTP charset_ptr resolution:
     *    UTF8 (with BOM), WINDOWS1252, GB18030, SHIFT_JIS, EUC_JP, BIG5, EUC_KR,
     *    WINDOWS1251, UTF32LE, UTF32BE, DETECT
     */
    {
        /* UTF-8 with BOM (EF BB BF) */
        const uint8_t doc_u8bom[] = { 0xEF, 0xBB, 0xBF, 'B', 'O', 'M', '_', 'O', 'K', '\n' };
        webgrep_matcher_t *m_bom = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"^BOM_OK$", 8, NULL, NULL, &m_bom), WEBGREP_OK);
        webgrep_config_t cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_UTF8;
        webgrep_summary_t s = {0};
        CHECK_EQ_INT(webgrep_search_slice(m_bom, doc_u8bom, sizeof(doc_u8bom), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
        webgrep_matcher_free(m_bom);

        /* Windows-1252: 0x80 -> Euro sign U+20AC (\xE2\x82\xAC), NOT C1 control U+0080 (Latin-1)! */
        const uint8_t doc_w1252[] = { 'p', 'r', 'i', 'c', 'e', '=', 0x80, '9', '9', '\n' };
        const uint8_t pat_euro[] = { 0xE2, 0x82, 0xAC, '9', '9' }; /* €99 */
        webgrep_matcher_t *m_euro = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal(pat_euro, sizeof(pat_euro), NULL, &m_euro), WEBGREP_OK);
        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_WINDOWS1252;
        CHECK_EQ_INT(webgrep_search_slice(m_euro, doc_w1252, sizeof(doc_w1252), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
        /* Verify charset="cp1252" under AUTO matches identically, while LATIN1 does NOT */
        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_AUTO;
        cfg.charset_ptr = "text/html; charset=cp1252";
        cfg.charset_len = strlen(cfg.charset_ptr);
        CHECK_EQ_INT(webgrep_search_slice(m_euro, doc_w1252, sizeof(doc_w1252), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_LATIN1;
        CHECK_EQ_INT(webgrep_search_slice(m_euro, doc_w1252, sizeof(doc_w1252), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 0);
        webgrep_matcher_free(m_euro);

        /* GB18030 (2-byte "测试" + 4-byte supplementary U+10000: 0x90 0x30 0x81 0x30 -> UTF-8 F0 90 80 80) */
        const uint8_t doc_gb18030[] = {
            'g', 'b', ' ', 0xB2, 0xE2, 0xCA, 0xD4, ' ', 0x90, 0x30, 0x81, 0x30, '\n'
        };
        const uint8_t pat_gb18030[] = {
            0xE6, 0xB5, 0x8B, 0xE8, 0xAF, 0x95, ' ', 0xF0, 0x90, 0x80, 0x80
        };
        webgrep_matcher_t *m_gb18 = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal(pat_gb18030, sizeof(pat_gb18030), NULL, &m_gb18), WEBGREP_OK);
        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_GB18030;
        CHECK_EQ_INT(webgrep_search_slice(m_gb18, doc_gb18030, sizeof(doc_gb18030), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_AUTO;
        cfg.charset_ptr = "gb18030";
        cfg.charset_len = 7;
        CHECK_EQ_INT(webgrep_search_slice(m_gb18, doc_gb18030, sizeof(doc_gb18030), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
        webgrep_matcher_free(m_gb18);

        /* Shift_JIS ("テスト" = 83 65 83 58 83 67 -> UTF-8 E3 83 86 E3 82 B9 E3 83 88) */
        const uint8_t doc_sjis[] = { 'j', 'p', ':', 0x83, 0x65, 0x83, 0x58, 0x83, 0x67, '\n' };
        const uint8_t pat_jp[] = { 0xE3, 0x83, 0x86, 0xE3, 0x82, 0xB9, 0xE3, 0x83, 0x88 };
        webgrep_matcher_t *m_jp = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal(pat_jp, sizeof(pat_jp), NULL, &m_jp), WEBGREP_OK);
        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_SHIFT_JIS;
        CHECK_EQ_INT(webgrep_search_slice(m_jp, doc_sjis, sizeof(doc_sjis), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_AUTO;
        cfg.charset_ptr = "charset=shift_jis";
        cfg.charset_len = strlen(cfg.charset_ptr);
        CHECK_EQ_INT(webgrep_search_slice(m_jp, doc_sjis, sizeof(doc_sjis), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);

        /* EUC-JP ("テスト" = A5 C6 A5 B9 A5 C8) */
        const uint8_t doc_eucjp[] = { 'j', 'p', ':', 0xA5, 0xC6, 0xA5, 0xB9, 0xA5, 0xC8, '\n' };
        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_EUC_JP;
        CHECK_EQ_INT(webgrep_search_slice(m_jp, doc_eucjp, sizeof(doc_eucjp), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_AUTO;
        cfg.charset_ptr = "euc-jp";
        cfg.charset_len = 6;
        CHECK_EQ_INT(webgrep_search_slice(m_jp, doc_eucjp, sizeof(doc_eucjp), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
        webgrep_matcher_free(m_jp);

        /* Big5 ("測試" = B4 FA B8 D5 -> UTF-8 E6 B8 AC E8 A9 A6) */
        const uint8_t doc_big5[] = { 't', 'w', ':', 0xB4, 0xFA, 0xB8, 0xD5, '\n' };
        const uint8_t pat_big5[] = { 0xE6, 0xB8, 0xAC, 0xE8, 0xA9, 0xA6 };
        webgrep_matcher_t *m_big5 = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal(pat_big5, sizeof(pat_big5), NULL, &m_big5), WEBGREP_OK);
        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_BIG5;
        CHECK_EQ_INT(webgrep_search_slice(m_big5, doc_big5, sizeof(doc_big5), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_AUTO;
        cfg.charset_ptr = "big5";
        cfg.charset_len = 4;
        CHECK_EQ_INT(webgrep_search_slice(m_big5, doc_big5, sizeof(doc_big5), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
        webgrep_matcher_free(m_big5);

        /* EUC-KR ("테스트" = C5 D7 BD BA C6 AE -> UTF-8 ED 85 8C EC 8A A4 ED 8A B8) */
        const uint8_t doc_euckr[] = { 'k', 'r', ':', 0xC5, 0xD7, 0xBD, 0xBA, 0xC6, 0xAE, '\n' };
        const uint8_t pat_kr[] = { 0xED, 0x85, 0x8C, 0xEC, 0x8A, 0xA4, 0xED, 0x8A, 0xB8 };
        webgrep_matcher_t *m_kr = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal(pat_kr, sizeof(pat_kr), NULL, &m_kr), WEBGREP_OK);
        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_EUC_KR;
        CHECK_EQ_INT(webgrep_search_slice(m_kr, doc_euckr, sizeof(doc_euckr), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_AUTO;
        cfg.charset_ptr = "euc-kr";
        cfg.charset_len = 6;
        CHECK_EQ_INT(webgrep_search_slice(m_kr, doc_euckr, sizeof(doc_euckr), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
        webgrep_matcher_free(m_kr);

        /* Windows-1251 ("Привет" = CF F0 E8 E2 E5 F2 -> UTF-8 D0 9F D1 80 D0 B8 D0 B2 D0 B5 D1 82) */
        const uint8_t doc_w1251[] = { 'r', 'u', ':', 0xCF, 0xF0, 0xE8, 0xE2, 0xE5, 0xF2, '\n' };
        const uint8_t pat_ru[] = { 0xD0, 0x9F, 0xD1, 0x80, 0xD0, 0xB8, 0xD0, 0xB2, 0xD0, 0xB5, 0xD1, 0x82 };
        webgrep_matcher_t *m_ru = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal(pat_ru, sizeof(pat_ru), NULL, &m_ru), WEBGREP_OK);
        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_WINDOWS1251;
        CHECK_EQ_INT(webgrep_search_slice(m_ru, doc_w1251, sizeof(doc_w1251), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_AUTO;
        cfg.charset_ptr = "windows-1251";
        cfg.charset_len = 12;
        CHECK_EQ_INT(webgrep_search_slice(m_ru, doc_w1251, sizeof(doc_w1251), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
        webgrep_matcher_free(m_ru);

        /* UTF-32LE & UTF-32BE (with BOM and explicit mode): "OK\n" */
        const uint8_t doc_u32le[] = {
            0xFF, 0xFE, 0x00, 0x00,
            'O', 0x00, 0x00, 0x00,
            'K', 0x00, 0x00, 0x00,
            '\n', 0x00, 0x00, 0x00
        };
        const uint8_t doc_u32be[] = {
            0x00, 0x00, 0xFE, 0xFF,
            0x00, 0x00, 0x00, 'O',
            0x00, 0x00, 0x00, 'K',
            0x00, 0x00, 0x00, '\n'
        };
        webgrep_matcher_t *m_ok = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"OK", 2, NULL, &m_ok), WEBGREP_OK);
        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_UTF32LE;
        CHECK_EQ_INT(webgrep_search_slice(m_ok, doc_u32le, sizeof(doc_u32le), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
        cfg.encoding = WEBGREP_ENCODING_UTF32BE;
        CHECK_EQ_INT(webgrep_search_slice(m_ok, doc_u32be, sizeof(doc_u32be), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
        /* AUTO BOM sniffing for UTF-32LE/BE */
        cfg.encoding = WEBGREP_ENCODING_AUTO;
        CHECK_EQ_INT(webgrep_search_slice(m_ok, doc_u32le, sizeof(doc_u32le), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
        CHECK_EQ_INT(webgrep_search_slice(m_ok, doc_u32be, sizeof(doc_u32be), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);

        /* WEBGREP_ENCODING_DETECT heuristic on BOM-less GBK fixture */
        webgrep_matcher_t *m_han = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"\xE6\xA3\x80\xE7\xB4\xA2\xE5\xBC\x95\xE6\x93\x8E", 12, NULL, &m_han), WEBGREP_OK);
        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_DETECT;
        CHECK_EQ_INT(webgrep_search_slice(m_han, f_gbk.data, f_gbk.len, &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matches, 4);

        webgrep_matcher_free(m_han);
        webgrep_matcher_free(m_ok);
    }

    /* 4. Extended Tier 0 encoding fixtures (exact counts from expected_counts.json v1.1.0) */
    {
        /* transcoded_extended_files: exact same 9-line text as transcoded_triplet */
        const struct { const char *rel; int enc; } ext_triplet[] = {
            { "encodings/utf8_bom.txt",      WEBGREP_ENCODING_AUTO    },
            { "encodings/utf16le_nobom.txt", WEBGREP_ENCODING_UTF16LE },
            { "encodings/utf16be_nobom.txt", WEBGREP_ENCODING_UTF16BE },
            { "encodings/utf32le_bom.txt",   WEBGREP_ENCODING_AUTO    },
            { "encodings/utf32be_bom.txt",   WEBGREP_ENCODING_AUTO    },
        };
        webgrep_matcher_t *m_es = NULL, *m_cjk = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"EngineStatus", 12, NULL, &m_es), WEBGREP_OK);
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"\xE6\xA3\x80\xE7\xB4\xA2\xE5\xBC\x95\xE6\x93\x8E", 12, NULL, &m_cjk), WEBGREP_OK);
        for (size_t i = 0; i < sizeof(ext_triplet) / sizeof(ext_triplet[0]); ++i) {
            owned_buf_t b = load_fixture(root, ext_triplet[i].rel);
            webgrep_config_t cfg = webgrep_config_default();
            cfg.encoding = ext_triplet[i].enc;
            webgrep_summary_t s1 = {0}, s2 = {0};
            CHECK_EQ_INT(webgrep_search_slice(m_es, b.data, b.len, &cfg, NULL, NULL, &s1), WEBGREP_OK);
            CHECK_EQ_U64(s1.matches, 5);
            CHECK_EQ_INT(webgrep_search_slice(m_cjk, b.data, b.len, &cfg, NULL, NULL, &s2), WEBGREP_OK);
            CHECK_EQ_U64(s2.matches, 4);
            free_buf(&b);
        }
        webgrep_matcher_free(m_es);
        webgrep_matcher_free(m_cjk);

        /* Dedicated legacy/CJK/CP125x/GB18030 fixtures (slice + 17B streaming reader) */
        const struct {
            const char *rel;
            int         enc;
            const char *needle1;
            uint64_t    exp1;
            const char *needle2;
            uint64_t    exp2;
        } ext_encs[] = {
            { "encodings/gb18030_4byte.txt", WEBGREP_ENCODING_GB18030,     "GB18030_NEEDLE", 3, "\xF0\xA0\x80\x80", 2 },
            { "encodings/shift_jis.txt",     WEBGREP_ENCODING_SHIFT_JIS,   "SHIFTJIS_NEEDLE", 3, "\xE6\xAD\xA3\xE8\xA6\x8F\xE8\xA1\xA8\xE7\x8F\xBE", 2 },
            { "encodings/euc_jp.txt",        WEBGREP_ENCODING_EUC_JP,      "EUCJP_NEEDLE",    3, "\xE6\xAD\xA3\xE8\xA6\x8F\xE8\xA1\xA8\xE7\x8F\xBE", 2 },
            { "encodings/big5.txt",          WEBGREP_ENCODING_BIG5,        "BIG5_NEEDLE",     3, "\xE7\xB9\x81\xE9\xAB\x94\xE4\xB8\xAD\xE6\x96\x87", 2 },
            { "encodings/euc_kr.txt",        WEBGREP_ENCODING_EUC_KR,      "EUCKR_NEEDLE",    3, "\xEA\xB2\x80\xEC\x83\x89\xEC\x97\x94\xEC\xA7\x84", 3 },
            { "encodings/windows1252.txt",   WEBGREP_ENCODING_WINDOWS1252, "WIN1252_NEEDLE",  3, "\xE2\x82\xAC", 4 },
            { "encodings/windows1251.txt",   WEBGREP_ENCODING_WINDOWS1251, "WIN1251_NEEDLE",  3, "\xD0\xB0\xD0\xBB\xD0\xB3\xD0\xBE\xD1\x80\xD0\xB8\xD1\x82\xD0\xBC", 3 },
            { "encodings/utf8_chunk_boundary.txt", WEBGREP_ENCODING_UTF8,  "CHUNK_BOUNDARY_NEEDLE", 5, "\xF0\x9F\x94\x8D", 7 },
        };
        for (size_t i = 0; i < sizeof(ext_encs) / sizeof(ext_encs[0]); ++i) {
            owned_buf_t b = load_fixture(root, ext_encs[i].rel);
            webgrep_matcher_t *m1 = NULL, *m2 = NULL;
            CHECK_EQ_INT(webgrep_matcher_compile_literal(
                (const uint8_t *)ext_encs[i].needle1, strlen(ext_encs[i].needle1), NULL, &m1), WEBGREP_OK);
            CHECK_EQ_INT(webgrep_matcher_compile_literal(
                (const uint8_t *)ext_encs[i].needle2, strlen(ext_encs[i].needle2), NULL, &m2), WEBGREP_OK);

            webgrep_config_t cfg = webgrep_config_default();
            cfg.encoding = ext_encs[i].enc;
            webgrep_summary_t s1 = {0}, s2 = {0}, sr2 = {0};
            CHECK_EQ_INT(webgrep_search_slice(m1, b.data, b.len, &cfg, NULL, NULL, &s1), WEBGREP_OK);
            CHECK_EQ_U64(s1.matches, ext_encs[i].exp1);
            CHECK_EQ_INT(webgrep_search_slice(m2, b.data, b.len, &cfg, NULL, NULL, &s2), WEBGREP_OK);
            CHECK_EQ_U64(s2.matches, ext_encs[i].exp2);

            chunk_reader_t cr = { b.data, b.len, 0, 17 };
            CHECK_EQ_INT(webgrep_search_reader(m2, chunk_read_cb, &cr, &cfg, NULL, NULL, &sr2), WEBGREP_OK);
            CHECK_EQ_U64(sr2.matches, ext_encs[i].exp2);

            webgrep_matcher_free(m1);
            webgrep_matcher_free(m2);
            free_buf(&b);
        }
    }

    free_buf(&f_gbk);
    free_buf(&f_u16le);
    free_buf(&f_u16be);
    free_buf(&f_lat1);
    free_buf(&f_mal);
    printf("[04/17] All 17 encodings, extended fixtures, & HTTP charset_ptr hints: PASS\n");
}

static void test_05_all_10_compressions_and_streaming_17b(const char *root) {
    owned_buf_t plain = load_fixture(root, "compressed/sample.txt");
    owned_buf_t crlf = load_fixture(root, "boundaries/crlf_mixed.txt");

    webgrep_matcher_t *m_alpha = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"COMPRESS_NEEDLE_ALPHA", 21, NULL, &m_alpha), WEBGREP_OK);

    /* Plain baseline: exact 5 matches */
    webgrep_summary_t s_plain = {0}, s_reader = {0};
    CHECK_EQ_INT(webgrep_search_slice(m_alpha, plain.data, plain.len, NULL, NULL, NULL, &s_plain), WEBGREP_OK);
    CHECK_EQ_U64(s_plain.matches, 5);

    /* 17-byte chunked uncompressed reader */
    chunk_reader_t r_plain = { plain.data, plain.len, 0, 17 };
    CHECK_EQ_INT(webgrep_search_reader(m_alpha, chunk_read_cb, &r_plain, NULL, NULL, NULL, &s_reader), WEBGREP_OK);
    CHECK_EQ_U64(s_reader.matches, 5);
    CHECK_EQ_U64(s_reader.matched_lines, s_plain.matched_lines);

    /* 8 fixture codecs: GZIP, ZSTD, XZ, BZIP2, LZ4 (explicit + AUTO) & ZLIB, DEFLATE, BROTLI (explicit) */
    const struct { const char *rel; int mode; int test_auto; } fixtures[] = {
        { "compressed/sample.txt.gz",      WEBGREP_COMPRESSION_GZIP,    1 },
        { "compressed/sample.txt.zst",     WEBGREP_COMPRESSION_ZSTD,    1 },
        { "compressed/sample.txt.xz",      WEBGREP_COMPRESSION_XZ,      1 },
        { "compressed/sample.txt.bz2",     WEBGREP_COMPRESSION_BZIP2,   1 },
        { "compressed/sample.txt.lz4",     WEBGREP_COMPRESSION_LZ4,     1 },
        { "compressed/sample.txt.zlib",    WEBGREP_COMPRESSION_ZLIB,    0 },
        { "compressed/sample.txt.deflate", WEBGREP_COMPRESSION_DEFLATE, 0 },
        { "compressed/sample.txt.br",      WEBGREP_COMPRESSION_BROTLI,  0 },
    };
    for (size_t i = 0; i < sizeof(fixtures) / sizeof(fixtures[0]); ++i) {
        owned_buf_t comp = load_fixture(root, fixtures[i].rel);
        webgrep_config_t cfg = webgrep_config_default();
        cfg.compression = fixtures[i].mode;
        webgrep_summary_t s_exp = {0}, s_slice = {0};

        chunk_reader_t r1 = { comp.data, comp.len, 0, 17 };
        CHECK_EQ_INT(webgrep_search_reader(m_alpha, chunk_read_cb, &r1, &cfg, NULL, NULL, &s_exp), WEBGREP_OK);
        CHECK_EQ_U64(s_exp.matches, 5);
        CHECK_EQ_U64(s_exp.matched_lines, s_plain.matched_lines);

        if (fixtures[i].test_auto) cfg.compression = WEBGREP_COMPRESSION_AUTO;
        CHECK_EQ_INT(webgrep_search_slice(m_alpha, comp.data, comp.len, &cfg, NULL, NULL, &s_slice), WEBGREP_OK);
        CHECK_EQ_U64(s_slice.matches, 5);
        free_buf(&comp);
    }

    /* ZLIB (RFC 1950) & raw DEFLATE (RFC 1951) */
    {
        const char *msg = "line 1 ok\nline 2 COMPRESS_NEEDLE_ALPHA hit\nline 3 COMPRESS_NEEDLE_ALPHA hit\n";
        owned_buf_t zbuf = build_zlib_stored((const uint8_t *)msg, strlen(msg));
        owned_buf_t dbuf = build_raw_deflate_stored((const uint8_t *)msg, strlen(msg));

        webgrep_config_t cfg = webgrep_config_default();
        webgrep_summary_t sz = {0}, sd = {0}, sdr = {0};

        cfg.compression = WEBGREP_COMPRESSION_ZLIB;
        CHECK_EQ_INT(webgrep_search_slice(m_alpha, zbuf.data, zbuf.len, &cfg, NULL, NULL, &sz), WEBGREP_OK);
        CHECK_EQ_U64(sz.matches, 2);

        cfg.compression = WEBGREP_COMPRESSION_DEFLATE;
        CHECK_EQ_INT(webgrep_search_slice(m_alpha, dbuf.data, dbuf.len, &cfg, NULL, NULL, &sd), WEBGREP_OK);
        CHECK_EQ_U64(sd.matches, 2);

        chunk_reader_t r_def = { dbuf.data, dbuf.len, 0, 7 };
        CHECK_EQ_INT(webgrep_search_reader(m_alpha, chunk_read_cb, &r_def, &cfg, NULL, NULL, &sdr), WEBGREP_OK);
        CHECK_EQ_U64(sdr.matches, 2);

        free_buf(&zbuf);
        free_buf(&dbuf);
    }

    /* BROTLI (RFC 7932 q6 vector: 6 lines of "The quick brown fox... HTTP/1.1 200 OK...") */
    {
        static const uint8_t brotli_q6[] = {
            0x1f, 0x27, 0x02, 0x00, 0x04, 0x02, 0xbc, 0xe6, 0x13, 0x3a, 0x90, 0xc5, 0xeb, 0x83, 0x46, 0x83,
            0x44, 0xb4, 0x53, 0x0e, 0xd8, 0xc3, 0x04, 0x6b, 0x21, 0x84, 0x1a, 0x00, 0x9d, 0xe1, 0xb0, 0x31,
            0x76, 0x6e, 0x16, 0x38, 0x4e, 0x4e, 0xdb, 0x0a, 0xe6, 0x2d, 0xf9, 0xbe, 0x3c, 0x33, 0xf5, 0xf2,
            0xd2, 0x5f, 0xd3, 0x7a, 0xb0, 0xdc, 0xd5, 0xfe, 0x81, 0x71, 0x8c, 0xd9, 0xff, 0x51, 0x2e, 0x8d,
            0xc2, 0x63, 0x69, 0x4b, 0x59, 0xd6, 0x87, 0xc0, 0xa1, 0x1e, 0xe5, 0xda, 0xb2, 0x41, 0x40, 0xd8,
            0x37, 0x14, 0xf9,
        };
        webgrep_matcher_t *m_http = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"HTTP/1.1 200 OK", 15, NULL, &m_http), WEBGREP_OK);
        webgrep_config_t cfg = webgrep_config_default();
        cfg.compression = WEBGREP_COMPRESSION_BROTLI;
        webgrep_summary_t s_br = {0}, s_br_r = {0};
        CHECK_EQ_INT(webgrep_search_slice(m_http, brotli_q6, sizeof(brotli_q6), &cfg, NULL, NULL, &s_br), WEBGREP_OK);
        CHECK_EQ_U64(s_br.matched_lines, 6);
        CHECK_EQ_U64(s_br.matches, 6);

        chunk_reader_t r_br = { brotli_q6, sizeof(brotli_q6), 0, 11 };
        CHECK_EQ_INT(webgrep_search_reader(m_http, chunk_read_cb, &r_br, &cfg, NULL, NULL, &s_br_r), WEBGREP_OK);
        CHECK_EQ_U64(s_br_r.matched_lines, 6);
        webgrep_matcher_free(m_http);
    }

    /* CRLF mixed fixture exact counts (7 lines, 4 BOUNDARY_HIT) + slice vs 17B reader */
    {
        webgrep_matcher_t *m_bh = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"BOUNDARY_HIT", 12, NULL, &m_bh), WEBGREP_OK);
        webgrep_summary_t c_slice = {0}, c_reader = {0};
        CHECK_EQ_INT(webgrep_search_slice(m_bh, crlf.data, crlf.len, NULL, NULL, NULL, &c_slice), WEBGREP_OK);
        CHECK_EQ_U64(c_slice.matches, 4);
        chunk_reader_t r_crlf = { crlf.data, crlf.len, 0, 17 };
        CHECK_EQ_INT(webgrep_search_reader(m_bh, chunk_read_cb, &r_crlf, NULL, NULL, NULL, &c_reader), WEBGREP_OK);
        CHECK_EQ_U64(c_reader.matches, 4);
        webgrep_matcher_free(m_bh);
    }

    /* Adversarial error & overflow reader callbacks */
    webgrep_summary_t err_sum = {0};
    CHECK_EQ_INT(webgrep_search_reader(m_alpha, fail_read_cb, NULL, NULL, NULL, NULL, &err_sum), WEBGREP_ERR_IO);
    CHECK_EQ_INT(webgrep_search_reader(m_alpha, overflow_read_cb, NULL, NULL, NULL, NULL, &err_sum), WEBGREP_ERR_IO);

    webgrep_matcher_free(m_alpha);
    free_buf(&plain);
    free_buf(&crlf);
    printf("[05/17] All 10 compression codecs (incl. zlib/deflate/brotli) & 17B streaming: PASS\n");
}

static void test_06_archives_formats_nested_and_filter(const char *root) {
    webgrep_matcher_t *re_m = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"[A-Za-z]{4,}", 12, NULL, NULL, &re_m), WEBGREP_OK);

    /* 1. Reference archive.tar + parity across .tar.gz, .tar.zst, .tar.xz, .zip (slice + 17B reader) */
    owned_buf_t tar = load_fixture(root, "compressed/archive.tar");
    webgrep_tree_summary_t ref_ts = {0};
    line_stats_t ref_ls = {0};
    CHECK_EQ_INT(webgrep_search_archive_slice(re_m, tar.data, tar.len, NULL, on_line_stats, &ref_ls, &ref_ts), WEBGREP_OK);
    CHECK_EQ_U64(ref_ts.files_searched, 3); /* exact from expected_counts.json */
    CHECK(ref_ts.matched_lines > 0);
    CHECK_EQ_U64(ref_ls.max_path_len, 131); /* >100B GNU @LongLink/PAX path exact len */

    const struct { const char *rel; int fmt; } archives[] = {
        { "compressed/archive.tar",     WEBGREP_ARCHIVE_TAR     },
        { "compressed/archive_pax.tar", WEBGREP_ARCHIVE_TAR     },
        { "compressed/archive.tar.gz",  WEBGREP_ARCHIVE_TAR_GZ  },
        { "compressed/archive.tar.zst", WEBGREP_ARCHIVE_TAR_ZST },
        { "compressed/archive.tar.xz",  WEBGREP_ARCHIVE_TAR_XZ  },
        { "compressed/archive.tar.bz2", WEBGREP_ARCHIVE_TAR_BZ2 },
        { "compressed/archive.tar.lz4", WEBGREP_ARCHIVE_TAR_LZ4 },
        { "compressed/archive.zip",     WEBGREP_ARCHIVE_ZIP     },
    };
    for (size_t i = 0; i < sizeof(archives) / sizeof(archives[0]); ++i) {
        owned_buf_t abuf = load_fixture(root, archives[i].rel);
        webgrep_tree_config_t tc = webgrep_tree_config_default();
        tc.format = archives[i].fmt;

        webgrep_tree_summary_t ts_s = {0}, ts_r = {0};
        CHECK_EQ_INT(webgrep_search_archive_slice(re_m, abuf.data, abuf.len, &tc, NULL, NULL, &ts_s), WEBGREP_OK);
        CHECK_EQ_U64(ts_s.files_searched, 3);
        CHECK_EQ_U64(ts_s.matched_lines, ref_ts.matched_lines);
        CHECK_EQ_U64(ts_s.matches, ref_ts.matches);

        chunk_reader_t r_a = { abuf.data, abuf.len, 0, 17 };
        CHECK_EQ_INT(webgrep_search_archive_reader(re_m, chunk_read_cb, &r_a, &tc, NULL, NULL, &ts_r), WEBGREP_OK);
        CHECK_EQ_U64(ts_r.files_searched, 3);
        CHECK_EQ_U64(ts_r.matched_lines, ref_ts.matched_lines);
        free_buf(&abuf);
    }

    /* 2. Selective pre-decompression entry_filter skipping long_entry_document.txt -> 2 files */
    {
        archive_filter_ctx_t af = { .entries_seen = 0, .files_allowed = 0, .skip_substr = "long_entry_document" };
        webgrep_tree_config_t tc = webgrep_tree_config_default();
        tc.entry_filter = selective_archive_filter;
        tc.entry_filter_ctx = &af;
        webgrep_tree_summary_t ts_f = {0};
        CHECK_EQ_INT(webgrep_search_archive_slice(re_m, tar.data, tar.len, &tc, NULL, NULL, &ts_f), WEBGREP_OK);
        CHECK(af.entries_seen >= 3);
        CHECK_EQ_U64(ts_f.files_searched, 2);
    }

    /* 3. Nested archive (nested.zip & nested_depth3.zip): verify depth 0, 1, 2, 3 */
    {
        owned_buf_t nested = load_fixture(root, "compressed/nested.zip");
        webgrep_tree_config_t tc0 = webgrep_tree_config_default();
        tc0.max_archive_depth = 0;
        webgrep_tree_summary_t s0 = {0}, s2 = {0};
        CHECK_EQ_INT(webgrep_search_archive_slice(re_m, nested.data, nested.len, &tc0, NULL, NULL, &s0), WEBGREP_OK);

        webgrep_tree_config_t tc2 = webgrep_tree_config_default();
        tc2.max_archive_depth = 2;
        CHECK_EQ_INT(webgrep_search_archive_slice(re_m, nested.data, nested.len, &tc2, NULL, NULL, &s2), WEBGREP_OK);
        CHECK(s2.files_searched > s0.files_searched);
        CHECK(s2.matches > s0.matches);
        free_buf(&nested);

        owned_buf_t n3 = load_fixture(root, "compressed/nested_depth3.zip");
        webgrep_matcher_t *m_d3 = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"DEPTH3_NEEDLE", 13, NULL, &m_d3), WEBGREP_OK);
        webgrep_tree_config_t td1 = webgrep_tree_config_default();
        td1.max_archive_depth = 1;
        webgrep_tree_config_t td3 = webgrep_tree_config_default();
        td3.max_archive_depth = 3;
        webgrep_tree_summary_t sd1 = {0}, sd3 = {0};
        CHECK_EQ_INT(webgrep_search_archive_slice(m_d3, n3.data, n3.len, &td1, NULL, NULL, &sd1), WEBGREP_OK);
        CHECK_EQ_U64(sd1.matches, 0);
        CHECK_EQ_INT(webgrep_search_archive_slice(m_d3, n3.data, n3.len, &td3, NULL, NULL, &sd3), WEBGREP_OK);
        CHECK_EQ_U64(sd3.matches, 1);
        webgrep_matcher_free(m_d3);
        free_buf(&n3);
    }

    free_buf(&tar);
    webgrep_matcher_free(re_m);
    printf("[06/17] All 8 archive formats (incl. tar.bz2/lz4/PAX, 131B path, entry_filter, nested depth 3): PASS\n");
}

static void test_07_security_and_archive_limits(const char *root) {
    owned_buf_t bomb = load_fixture(root, "security/zip_bomb.gz");
    owned_buf_t slip_tar = load_fixture(root, "security/zip_slip.tar");
    owned_buf_t slip_zip = load_fixture(root, "security/zip_slip.zip");
    owned_buf_t corrupt_gz = load_fixture(root, "security/corrupt_truncated.gz");
    owned_buf_t corrupt_zst = load_fixture(root, "security/corrupt_truncated.zst");
    owned_buf_t archive_tar = load_fixture(root, "compressed/archive.tar");

    webgrep_matcher_t *m = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"NEEDLE", 6, NULL, &m), WEBGREP_OK);

    /* 1. Zip-Bomb: enforce max_compression_ratio & max_decode_bytes via slice AND reader */
    webgrep_config_t bomb_cfg = webgrep_config_default();
    bomb_cfg.compression = WEBGREP_COMPRESSION_GZIP;
    bomb_cfg.max_compression_ratio = 50;
    bomb_cfg.max_decode_bytes = 256 * 1024;

    webgrep_summary_t bsum1 = {0}, bsum2 = {0};
    CHECK_EQ_INT(webgrep_search_slice(m, bomb.data, bomb.len, &bomb_cfg, NULL, NULL, &bsum1), WEBGREP_ERR_BUDGET_EXCEEDED);
    CHECK_EQ_INT(bsum1.limit_hit, WEBGREP_LIMIT_DECOMPRESSED_BYTES);

    chunk_reader_t r_bomb = { bomb.data, bomb.len, 0, 17 };
    CHECK_EQ_INT(webgrep_search_reader(m, chunk_read_cb, &r_bomb, &bomb_cfg, NULL, NULL, &bsum2), WEBGREP_ERR_BUDGET_EXCEEDED);
    CHECK_EQ_INT(bsum2.limit_hit, WEBGREP_LIMIT_DECOMPRESSED_BYTES);

    /* 2. Zip-Slip TAR & ZIP -> WEBGREP_ERR_PATH_TRAVERSAL */
    webgrep_tree_summary_t tsum = {0};
    CHECK_EQ_INT(webgrep_search_archive_slice(m, slip_tar.data, slip_tar.len, NULL, NULL, NULL, &tsum), WEBGREP_ERR_PATH_TRAVERSAL);
    chunk_reader_t r_slip_tar = { slip_tar.data, slip_tar.len, 0, 17 };
    CHECK_EQ_INT(webgrep_search_archive_reader(m, chunk_read_cb, &r_slip_tar, NULL, NULL, NULL, &tsum), WEBGREP_ERR_PATH_TRAVERSAL);
    CHECK_EQ_INT(webgrep_search_archive_slice(m, slip_zip.data, slip_zip.len, NULL, NULL, NULL, &tsum), WEBGREP_ERR_PATH_TRAVERSAL);

    /* 3. WEBGREP_ERR_ARCHIVE_LIMIT via max_entries=1 and max_total_bytes=64 */
    webgrep_tree_config_t lim_entries = webgrep_tree_config_default();
    lim_entries.max_entries = 1;
    CHECK_EQ_INT(webgrep_search_archive_slice(m, archive_tar.data, archive_tar.len, &lim_entries, NULL, NULL, &tsum),
                 WEBGREP_ERR_ARCHIVE_LIMIT);

    webgrep_tree_config_t lim_bytes = webgrep_tree_config_default();
    lim_bytes.max_total_bytes = 64;
    CHECK_EQ_INT(webgrep_search_archive_slice(m, archive_tar.data, archive_tar.len, &lim_bytes, NULL, NULL, &tsum),
                 WEBGREP_ERR_ARCHIVE_LIMIT);

    chunk_reader_t r_lim = { archive_tar.data, archive_tar.len, 0, 17 };
    CHECK_EQ_INT(webgrep_search_archive_reader(m, chunk_read_cb, &r_lim, &lim_entries, NULL, NULL, &tsum),
                 WEBGREP_ERR_ARCHIVE_LIMIT);

    /* 4. Corrupt truncated .gz, .zst, .xz, .bz2, .lz4, .tar, .zip + zip_bomb.zst + many_entries.tar */
    const struct { const char *rel; int comp; } corrupt_streams[] = {
        { "security/corrupt_truncated.gz",  WEBGREP_COMPRESSION_GZIP  },
        { "security/corrupt_truncated.zst", WEBGREP_COMPRESSION_ZSTD  },
        { "security/corrupt_truncated.xz",  WEBGREP_COMPRESSION_XZ    },
        { "security/corrupt_truncated.bz2", WEBGREP_COMPRESSION_BZIP2 },
        { "security/corrupt_truncated.lz4", WEBGREP_COMPRESSION_LZ4   },
    };
    for (size_t i = 0; i < sizeof(corrupt_streams) / sizeof(corrupt_streams[0]); ++i) {
        owned_buf_t cb = load_fixture(root, corrupt_streams[i].rel);
        webgrep_config_t cg_cfg = webgrep_config_default();
        cg_cfg.compression = corrupt_streams[i].comp;
        chunk_reader_t r_c = { cb.data, cb.len, 0, 17 };
        webgrep_summary_t csum = {0};
        CHECK_EQ_INT(webgrep_search_reader(m, chunk_read_cb, &r_c, &cg_cfg, NULL, NULL, &csum), WEBGREP_ERR_IO);
        free_buf(&cb);
    }

    /* Zstd & Zip bombs + zip_slip_hardlink.tar + many_entries.tar (250 entries) */
    {
        owned_buf_t zb_zst = load_fixture(root, "security/zip_bomb.zst");
        webgrep_config_t zcfg = webgrep_config_default();
        zcfg.compression = WEBGREP_COMPRESSION_ZSTD;
        zcfg.max_compression_ratio = 50;
        zcfg.max_decode_bytes = 256 * 1024;
        webgrep_summary_t zsum = {0};
        CHECK_EQ_INT(webgrep_search_slice(m, zb_zst.data, zb_zst.len, &zcfg, NULL, NULL, &zsum), WEBGREP_ERR_BUDGET_EXCEEDED);
        CHECK_EQ_INT(zsum.limit_hit, WEBGREP_LIMIT_DECOMPRESSED_BYTES);
        free_buf(&zb_zst);

        owned_buf_t zb_zip = load_fixture(root, "security/zip_bomb.zip");
        webgrep_tree_config_t ztc = webgrep_tree_config_default();
        ztc.max_compression_ratio = 50;
        ztc.max_entry_bytes = 256 * 1024;
        CHECK_EQ_INT(webgrep_search_archive_slice(m, zb_zip.data, zb_zip.len, &ztc, NULL, NULL, &tsum), WEBGREP_ERR_ARCHIVE_LIMIT);
        free_buf(&zb_zip);

        owned_buf_t hl_tar = load_fixture(root, "security/zip_slip_hardlink.tar");
        CHECK_EQ_INT(webgrep_search_archive_slice(m, hl_tar.data, hl_tar.len, NULL, NULL, NULL, &tsum), WEBGREP_ERR_PATH_TRAVERSAL);
        free_buf(&hl_tar);

        owned_buf_t many = load_fixture(root, "security/many_entries.tar");
        webgrep_matcher_t *m_many = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"MANY_ENTRY_NEEDLE", 17, NULL, &m_many), WEBGREP_OK);
        CHECK_EQ_INT(webgrep_search_archive_slice(m_many, many.data, many.len, NULL, NULL, NULL, &tsum), WEBGREP_OK);
        CHECK_EQ_U64(tsum.files_searched, 250);
        CHECK_EQ_U64(tsum.matches, 250);
        webgrep_tree_config_t lim100 = webgrep_tree_config_default();
        lim100.max_entries = 100;
        CHECK_EQ_INT(webgrep_search_archive_slice(m_many, many.data, many.len, &lim100, NULL, NULL, &tsum), WEBGREP_ERR_ARCHIVE_LIMIT);
        webgrep_matcher_free(m_many);
        free_buf(&many);

        owned_buf_t c_zip = load_fixture(root, "security/corrupt_truncated.zip");
        CHECK_EQ_INT(webgrep_search_archive_slice(m, c_zip.data, c_zip.len, NULL, NULL, NULL, &tsum), WEBGREP_ERR_CORRUPT_ARCHIVE);
        free_buf(&c_zip);
    }

    webgrep_matcher_free(m);
    free_buf(&bomb);
    free_buf(&slip_tar);
    free_buf(&slip_zip);
    free_buf(&corrupt_gz);
    free_buf(&corrupt_zst);
    free_buf(&archive_tar);
    printf("[07/17] Security (Zip-Bombs gz/zst/zip, Zip-Slip tar/zip/hardlink, ARCHIVE_LIMIT, corrupt): PASS\n");
}

static void test_08_seekable_zstd_and_gzip_index(const char *root) {
    /*
     * Exercises ALL 10 previously-untested C ABI functions (#43-#52):
     *   #43 webgrep_zstd_seek_table_parse
     *   #44 webgrep_zstd_seek_table_free
     *   #45 webgrep_zstd_seek_table_uncompressed_size
     *   #46 webgrep_zstd_seek_table_read_at
     *   #47 webgrep_gzip_index_build
     *   #48 webgrep_gzip_index_free
     *   #49 webgrep_gzip_index_uncompressed_size
     *   #50 webgrep_gzip_index_serialize
     *   #51 webgrep_gzip_index_deserialize
     *   #52 webgrep_gzip_index_read_at
     */

    /* --- Part A: Seekable Zstd (#43-#46) --- */
    {
        const char *blk1 = "FRAME_ONE:0123456789_ALPHA_LINE\n";
        const char *blk2 = "FRAME_TWO:ABCDEFGHIJ_OMEGA_LINE_END\n";
        size_t n1 = strlen(blk1), n2 = strlen(blk2);
        size_t total_plain = n1 + n2;
        uint8_t *joined = (uint8_t *)malloc(total_plain);
        CHECK(joined != NULL);
        memcpy(joined, blk1, n1);
        memcpy(joined + n1, blk2, n2);

        owned_buf_t sz = build_seekable_zstd_2frame((const uint8_t *)blk1, n1, (const uint8_t *)blk2, n2);
        chunk_reader_t ra = { sz.data, sz.len, 0, 0 };

        webgrep_zstd_seek_table_t *tbl = NULL;
        CHECK_EQ_INT(webgrep_zstd_seek_table_parse(slice_read_at_cb, &ra, (uint64_t)sz.len, &tbl), WEBGREP_OK);
        CHECK(tbl != NULL);
        CHECK_EQ_U64(webgrep_zstd_seek_table_uncompressed_size(tbl), (uint64_t)total_plain);

        /* Cross-frame random-access read spanning frame 1 into frame 2 */
        uint8_t out[64];
        size_t got = 0;
        uint64_t off = (uint64_t)(n1 - 8);
        CHECK_EQ_INT(webgrep_zstd_seek_table_read_at(
            tbl, slice_read_at_cb, &ra, (uint64_t)sz.len, off, out, 20, 0, &got), WEBGREP_OK);
        CHECK_EQ_U64(got, 20);
        CHECK(memcmp(out, joined + off, 20) == 0);

        /* Full read from offset 0 */
        uint8_t full[128];
        CHECK_EQ_INT(webgrep_zstd_seek_table_read_at(
            tbl, slice_read_at_cb, &ra, (uint64_t)sz.len, 0, full, sizeof(full), 100, &got), WEBGREP_OK);
        CHECK_EQ_U64(got, total_plain);
        CHECK(memcmp(full, joined, total_plain) == 0);

        /* Read at/beyond EOF returns 0 bytes */
        CHECK_EQ_INT(webgrep_zstd_seek_table_read_at(
            tbl, slice_read_at_cb, &ra, (uint64_t)sz.len, (uint64_t)total_plain, out, 16, 0, &got), WEBGREP_OK);
        CHECK_EQ_U64(got, 0);

        /* I/O error during read_at -> WEBGREP_ERR_IO */
        CHECK_EQ_INT(webgrep_zstd_seek_table_read_at(
            tbl, fail_read_at_cb, NULL, (uint64_t)sz.len, 0, out, 16, 0, &got), WEBGREP_ERR_IO);

        /* Corrupt seek table -> WEBGREP_ERR_CORRUPT_ARCHIVE; I/O error -> WEBGREP_ERR_IO */
        const uint8_t garbage[32] = "NOT_A_SEEKABLE_ZSTD_STREAM_0000";
        chunk_reader_t ra_bad = { garbage, sizeof(garbage), 0, 0 };
        webgrep_zstd_seek_table_t *bad_tbl = NULL;
        CHECK_EQ_INT(webgrep_zstd_seek_table_parse(slice_read_at_cb, &ra_bad, sizeof(garbage), &bad_tbl),
                     WEBGREP_ERR_CORRUPT_ARCHIVE);
        CHECK(bad_tbl == NULL);
        CHECK_EQ_INT(webgrep_zstd_seek_table_parse(fail_read_at_cb, NULL, 64, &bad_tbl), WEBGREP_ERR_IO);

        webgrep_zstd_seek_table_free(tbl);
        free_buf(&sz);
        free(joined);

        /* Also verify real 4-frame fixture compressed/sample_seekable.txt.zst against sample.txt */
        owned_buf_t plain = load_fixture(root, "compressed/sample.txt");
        owned_buf_t seek_zst = load_fixture(root, "compressed/sample_seekable.txt.zst");
        chunk_reader_t ra_fix = { seek_zst.data, seek_zst.len, 0, 0 };
        webgrep_zstd_seek_table_t *ftbl = NULL;
        CHECK_EQ_INT(webgrep_zstd_seek_table_parse(slice_read_at_cb, &ra_fix, (uint64_t)seek_zst.len, &ftbl), WEBGREP_OK);
        CHECK(ftbl != NULL);
        CHECK_EQ_U64(webgrep_zstd_seek_table_uncompressed_size(ftbl), (uint64_t)plain.len);
        const uint64_t foffs[4] = { 0, plain.len / 4, plain.len / 2, plain.len - 64 };
        for (size_t i = 0; i < 4; ++i) {
            uint8_t fbuf[64];
            size_t fgot = 0;
            CHECK_EQ_INT(webgrep_zstd_seek_table_read_at(
                ftbl, slice_read_at_cb, &ra_fix, (uint64_t)seek_zst.len,
                foffs[i], fbuf, sizeof(fbuf), 100, &fgot), WEBGREP_OK);
            CHECK_EQ_U64(fgot, 64);
            CHECK(memcmp(fbuf, plain.data + foffs[i], 64) == 0);
        }
        webgrep_zstd_seek_table_free(ftbl);
        free_buf(&seek_zst);
        free_buf(&plain);
    }

    /* --- Part B: Indexed Gzip (#47-#52) on real 3-member sample_multimember.txt.gz --- */
    {
        owned_buf_t plain = load_fixture(root, "compressed/sample.txt");
        owned_buf_t mm_gz = load_fixture(root, "compressed/sample_multimember.txt.gz");

        chunk_reader_t stream_r = { mm_gz.data, mm_gz.len, 0, 17 };
        webgrep_gzip_index_t *idx = NULL;
        CHECK_EQ_INT(webgrep_gzip_index_build(chunk_read_cb, &stream_r, 4096, &idx), WEBGREP_OK);
        CHECK(idx != NULL);
        CHECK_EQ_U64(webgrep_gzip_index_uncompressed_size(idx), (uint64_t)plain.len);

        /* Serialize size query (out_buf=NULL) -> WEBGREP_OK */
        size_t need = 0;
        CHECK_EQ_INT(webgrep_gzip_index_serialize(idx, NULL, 0, &need), WEBGREP_OK);
        CHECK(need > 16);

        /* Undersized serialize buffer -> WEBGREP_ERR_TOO_LARGE & *out_len == need */
        uint8_t *ser = (uint8_t *)malloc(need);
        CHECK(ser != NULL);
        size_t reported = 0;
        CHECK_EQ_INT(webgrep_gzip_index_serialize(idx, ser, need - 1, &reported), WEBGREP_ERR_TOO_LARGE);
        CHECK_EQ_U64(reported, need);

        /* Full serialize + deserialize round-trip */
        CHECK_EQ_INT(webgrep_gzip_index_serialize(idx, ser, need, &reported), WEBGREP_OK);
        CHECK_EQ_U64(reported, need);

        webgrep_gzip_index_t *idx2 = NULL;
        CHECK_EQ_INT(webgrep_gzip_index_deserialize(ser, reported, &idx2), WEBGREP_OK);
        CHECK(idx2 != NULL);
        CHECK_EQ_U64(webgrep_gzip_index_uncompressed_size(idx2), (uint64_t)plain.len);

        /* Corrupt deserialize -> WEBGREP_ERR_CORRUPT_ARCHIVE */
        ser[reported - 1] ^= 0xFFu;
        webgrep_gzip_index_t *bad_idx = NULL;
        CHECK_EQ_INT(webgrep_gzip_index_deserialize(ser, reported, &bad_idx), WEBGREP_ERR_CORRUPT_ARCHIVE);
        CHECK(bad_idx == NULL);
        free(ser);

        /* Random-access reads across all 3 gzip members + full sequential read parity */
        chunk_reader_t ra_gz = { mm_gz.data, mm_gz.len, 0, 0 };
        const uint64_t offsets[4] = { 0, plain.len / 3, (plain.len * 2) / 3, plain.len - 64 };
        for (size_t i = 0; i < 4; ++i) {
            uint8_t probe_buf[64];
            size_t got = 0;
            CHECK_EQ_INT(webgrep_gzip_index_read_at(
                idx2, slice_read_at_cb, &ra_gz, (uint64_t)mm_gz.len, 1,
                offsets[i], probe_buf, sizeof(probe_buf), &got), WEBGREP_OK);
            CHECK_EQ_U64(got, 64);
            CHECK(memcmp(probe_buf, plain.data + offsets[i], 64) == 0);
        }

        /* Read past EOF returns 0 bytes; I/O failure returns WEBGREP_ERR_IO */
        uint8_t tiny[16];
        size_t got_eof = 99;
        CHECK_EQ_INT(webgrep_gzip_index_read_at(
            idx2, slice_read_at_cb, &ra_gz, (uint64_t)mm_gz.len, 1,
            (uint64_t)plain.len, tiny, sizeof(tiny), &got_eof), WEBGREP_OK);
        CHECK_EQ_U64(got_eof, 0);
        CHECK_EQ_INT(webgrep_gzip_index_read_at(
            idx2, fail_read_at_cb, NULL, (uint64_t)mm_gz.len, 1,
            0, tiny, sizeof(tiny), &got_eof), WEBGREP_ERR_IO);

        /* Corrupt gzip build -> WEBGREP_ERR_CORRUPT_ARCHIVE; failing reader -> WEBGREP_ERR_IO */
        const uint8_t bad_gz[16] = "NOT_A_GZIP_FILE";
        chunk_reader_t bad_r = { bad_gz, sizeof(bad_gz), 0, 8 };
        CHECK_EQ_INT(webgrep_gzip_index_build(chunk_read_cb, &bad_r, 0, &bad_idx), WEBGREP_ERR_CORRUPT_ARCHIVE);
        CHECK_EQ_INT(webgrep_gzip_index_build(fail_read_cb, NULL, 0, &bad_idx), WEBGREP_ERR_IO);

        webgrep_gzip_index_free(idx);
        webgrep_gzip_index_free(idx2);
        free_buf(&plain);
        free_buf(&mm_gz);
    }

    printf("[08/17] Seekable Zstd (#43-#46) & Indexed Gzip (#47-#52) full round-trip: PASS\n");
}

static void test_09_flow_pause_skip_stop_and_resume(const char *root) {
    owned_buf_t sample = load_fixture(root, "compressed/sample.txt");

    webgrep_matcher_t *re_m = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"[A-Za-z]{4,}", 12, NULL, NULL, &re_m), WEBGREP_OK);

    webgrep_summary_t ref_sum = {0};
    CHECK_EQ_INT(webgrep_search_slice(re_m, sample.data, sample.len, NULL, NULL, NULL, &ref_sum), WEBGREP_OK);
    CHECK_EQ_U64(ref_sum.matched_lines, 210);

    /* 1. Paginate with WEBGREP_FLOW_PAUSE every 3 matches */
    webgrep_resume_state_t *rs = webgrep_resume_state_new();
    CHECK(rs != NULL);
    CHECK_EQ_INT(webgrep_resume_state_is_paused(rs), 0);

    flow_ctx_t fctx = { .total_seen = 0, .page_seen = 0, .page_limit = 3, .skip_after = 0, .skip_target = 0, .stop_after = 0 };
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
    CHECK_EQ_U64(fctx.total_seen, 210);

    /* 2. WEBGREP_FLOW_SKIP_TO */
    webgrep_resume_state_reset(rs);
    CHECK_EQ_INT(webgrep_resume_state_is_paused(rs), 0);
    CHECK_EQ_U64(webgrep_resume_state_offset(rs), 0);

    flow_ctx_t sctx = { .total_seen = 0, .page_seen = 0, .page_limit = 0, .skip_after = 1, .skip_target = (uint64_t)(sample.len / 2), .stop_after = 0 };
    webgrep_summary_t ssum = {0};
    CHECK_EQ_INT(webgrep_search_slice_flow(re_m, sample.data, sample.len, NULL, rs, on_flow_line, &sctx, &ssum), WEBGREP_OK);
    CHECK(sctx.total_seen >= 1 && sctx.total_seen < 210);

    /* 3. WEBGREP_FLOW_STOP on both slice_flow and reader_flow */
    webgrep_resume_state_reset(rs);
    flow_ctx_t stctx = { .total_seen = 0, .page_seen = 0, .page_limit = 0, .skip_after = 0, .skip_target = 0, .stop_after = 5 };
    webgrep_summary_t stsum = {0};
    CHECK_EQ_INT(webgrep_search_slice_flow(re_m, sample.data, sample.len, NULL, rs, on_flow_line, &stctx, &stsum), WEBGREP_OK);
    CHECK_EQ_U64(stctx.total_seen, 5);
    CHECK_EQ_INT(stsum.stopped, 1);
    CHECK_EQ_INT(webgrep_resume_state_is_paused(rs), 0);

    webgrep_resume_state_reset(rs);
    chunk_reader_t rf_stop = { sample.data, sample.len, 0, 17 };
    flow_ctx_t rstctx = { .total_seen = 0, .page_seen = 0, .page_limit = 0, .skip_after = 0, .skip_target = 0, .stop_after = 7 };
    webgrep_summary_t rstsum = {0};
    CHECK_EQ_INT(webgrep_search_reader_flow(re_m, chunk_read_cb, &rf_stop, NULL, rs, on_flow_line, &rstctx, &rstsum), WEBGREP_OK);
    CHECK_EQ_U64(rstctx.total_seen, 7);
    CHECK_EQ_INT(rstsum.stopped, 1);

    /* 4. Full webgrep_search_reader_flow with 17B chunks */
    webgrep_resume_state_reset(rs);
    chunk_reader_t rf = { sample.data, sample.len, 0, 17 };
    flow_ctx_t rctx = { 0, 0, 0, 0, 0, 0 };
    webgrep_summary_t rsum = {0};
    CHECK_EQ_INT(webgrep_search_reader_flow(re_m, chunk_read_cb, &rf, NULL, rs, on_flow_line, &rctx, &rsum), WEBGREP_OK);
    CHECK_EQ_U64(rctx.total_seen, 210);

    webgrep_resume_state_free(rs);
    webgrep_matcher_free(re_m);
    free_buf(&sample);
    printf("[09/17] Flow.pause / Flow.skip_to / Flow.stop / ResumeState (%llu pages, 210 lines): PASS\n",
           (unsigned long long)pages);
}

static void test_10_byte_range_reverse_and_probe(const char *root) {
    owned_buf_t sample = load_fixture(root, "compressed/sample.txt");
    owned_buf_t long_lines = load_fixture(root, "boundaries/long_lines.txt");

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

    /* 2. Reverse search (slice & read_at) descending offset & parity with forward (210 lines) */
    webgrep_summary_t s_rev = {0}, s_rev_at = {0};
    line_stats_t rev_stats = {0};
    rev_stats.check_descending = 1;
    rev_stats.descending_ok = 1;
    CHECK_EQ_INT(webgrep_search_reverse_slice(re_m, sample.data, sample.len, NULL, on_line_stats, &rev_stats, &s_rev), WEBGREP_OK);
    CHECK(rev_stats.descending_ok == 1);
    CHECK_EQ_U64(s_rev.matched_lines, 210);
    CHECK_EQ_U64(rev_stats.matched_lines, 210);

    CHECK_EQ_INT(webgrep_search_reverse_at(re_m, slice_read_at_cb, &ra, (uint64_t)sample.len, 1,
                                           NULL, NULL, NULL, &s_rev_at), WEBGREP_OK);
    CHECK_EQ_U64(s_rev_at.matched_lines, 210);

    /* 3. probe_line_slice & probe_line_at partition invariant + truncated_left/right on long_lines.txt */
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
        if (p1.bytes_len > 0) CHECK(memcmp(p1.bytes_ptr, p2.bytes_ptr, p1.bytes_len) == 0);
    }

    /* Probe inside 64KiB+ line of long_lines.txt with tiny max_line_bytes=128 -> truncated_left & truncated_right */
    webgrep_probe_options_t small_po = webgrep_probe_options_default();
    small_po.max_line_bytes = 128;
    webgrep_line_probe_t lp_long = {0};
    uint64_t mid_long = 32768;
    CHECK_EQ_INT(webgrep_probe_line_slice(long_lines.data, long_lines.len, mid_long, &small_po, &lp_long), 1);
    CHECK(lp_long.truncated_left == 1);
    CHECK(lp_long.truncated_right == 1);
    CHECK(lp_long.bytes_len <= 128);

    /* Exact ground-truth marker counts on long_lines.txt: LONG_START=3, LONG_MID=3, LONG_END=3 */
    const char *long_markers[3] = { "LONG_START", "LONG_MID", "LONG_END" };
    for (size_t i = 0; i < 3; ++i) {
        webgrep_matcher_t *ml = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)long_markers[i], strlen(long_markers[i]), NULL, &ml), WEBGREP_OK);
        webgrep_summary_t sl = {0};
        CHECK_EQ_INT(webgrep_search_slice(ml, long_lines.data, long_lines.len, NULL, NULL, NULL, &sl), WEBGREP_OK);
        CHECK_EQ_U64(sl.matches, 3);
        webgrep_matcher_free(ml);
    }

    webgrep_matcher_free(re_m);
    free_buf(&sample);
    free_buf(&long_lines);
    printf("[10/17] ByteRange, search_reverse (slice+at), & probe_line (incl. long_lines truncation): PASS\n");
}

static void test_11_bloom_pull_and_cancel_basic(const char *root) {
    owned_buf_t sample = load_fixture(root, "compressed/sample.txt");

    /* 1. NgramBloom build, merge, serialize/undersized/deserialize, corrupt rejection, 0-FN */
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
    /* Undersized buffer -> WEBGREP_ERR_TOO_LARGE */
    size_t rep_len = 0;
    CHECK_EQ_INT(webgrep_bloom_serialize(b1, ser, ser_len - 1, &rep_len), WEBGREP_ERR_TOO_LARGE);
    CHECK_EQ_U64(rep_len, ser_len);

    CHECK_EQ_INT(webgrep_bloom_serialize(b1, ser, ser_len, &ser_len), WEBGREP_OK);
    CHECK_EQ_INT(webgrep_bloom_deserialize(ser, ser_len, &b3), WEBGREP_OK);

    /* Corrupt CRC32 byte -> WEBGREP_ERR_INVALID_ARG */
    ser[ser_len - 1] ^= 0x5Au;
    webgrep_bloom_t *b_bad = NULL;
    CHECK_EQ_INT(webgrep_bloom_deserialize(ser, ser_len, &b_bad), WEBGREP_ERR_INVALID_ARG);
    CHECK(b_bad == NULL);
    free(ser);

    /* Mismatched config merge -> WEBGREP_ERR_INVALID_ARG */
    webgrep_bloom_config_t bcfg_diff = bcfg;
    bcfg_diff.bit_count = bcfg.bit_count * 2;
    webgrep_bloom_t *b_diff = NULL;
    CHECK_EQ_INT(webgrep_bloom_new(&bcfg_diff, &b_diff), WEBGREP_OK);
    CHECK_EQ_INT(webgrep_bloom_merge(b1, b_diff), WEBGREP_ERR_INVALID_ARG);
    webgrep_bloom_free(b_diff);

    /* Zero-false-negative check across literal, multi, regex, regex_set */
    webgrep_matcher_t *m_hit = NULL, *m_miss = NULL, *m_re = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"Sherlock Holmes", 15, NULL, &m_hit), WEBGREP_OK);
    CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"ZXQJ987654_ABSENT", 17, NULL, &m_miss), WEBGREP_OK);
    CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"COMPRESS_NEEDLE_[A-Z]+", 22, NULL, NULL, &m_re), WEBGREP_OK);
    CHECK_EQ_INT(webgrep_bloom_may_contain(b3, m_hit), 1);
    CHECK_EQ_INT(webgrep_bloom_may_contain(b3, m_re), 1);
    CHECK_EQ_INT(webgrep_bloom_may_contain(b3, m_miss), 0);

    webgrep_bloom_free(b1);
    webgrep_bloom_free(b2);
    webgrep_bloom_free(b3);

    /* 2. Pull iterator (slice & 17-byte reader) exact 6 matches for "Sherlock Holmes" */
    webgrep_pull_t *pull = NULL;
    CHECK_EQ_INT(webgrep_pull_open_slice(m_hit, sample.data, sample.len, NULL, &pull), WEBGREP_OK);
    webgrep_line_event_t ev;
    webgrep_summary_t psum = {0};
    uint64_t pull_count = 0;
    while (webgrep_pull_next(pull, &ev, &psum) == 1) {
        CHECK(ev.bytes_ptr != NULL && ev.bytes_len > 0);
        CHECK(ev.matches_len >= 1);
        pull_count++;
    }
    CHECK_EQ_U64(psum.matches, 6);
    CHECK_EQ_U64(pull_count, psum.matched_lines);
    /* Calling pull_next again after EOF still returns 0 cleanly */
    CHECK_EQ_INT(webgrep_pull_next(pull, &ev, &psum), 0);
    webgrep_pull_free(pull);

    chunk_reader_t pr = { sample.data, sample.len, 0, 17 };
    CHECK_EQ_INT(webgrep_pull_open_reader(m_hit, chunk_read_cb, &pr, NULL, &pull), WEBGREP_OK);
    uint64_t rpull_count = 0;
    memset(&psum, 0, sizeof(psum));
    while (webgrep_pull_next(pull, &ev, &psum) == 1) rpull_count++;
    CHECK_EQ_U64(rpull_count, pull_count);
    CHECK_EQ_U64(psum.matches, 6);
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
    CHECK_EQ_INT(csum.limit_hit, WEBGREP_LIMIT_CANCELLED);

    webgrep_cancel_reset(cancel);
    memset(&csum, 0, sizeof(csum));
    CHECK_EQ_INT(webgrep_search_slice(m_hit, sample.data, sample.len, &ccfg, NULL, NULL, &csum), WEBGREP_OK);
    CHECK_EQ_U64(csum.matches, 6);

    webgrep_cancel_free(cancel);
    webgrep_matcher_free(m_hit);
    webgrep_matcher_free(m_miss);
    webgrep_matcher_free(m_re);
    free_buf(&sample);
    printf("[11/17] NgramBloom (merge/serde/corrupt/0-FN), Pull iterators, & CancelToken: PASS\n");
}

static void test_12_captures_named_replacement_and_unicode_classes(void) {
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
    CHECK(caps.full.matched == 1 && caps.full.end - caps.full.start == 8);
    CHECK(caps.groups[0].matched == 1 && memcmp(doc + caps.groups[0].start, "auth", 4) == 0);
    CHECK(caps.groups[1].matched == 1 && memcmp(doc + caps.groups[1].start, "503", 3) == 0);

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

    /* unicode_classes = 1: \d+ matches Arabic-Indic digits U+0664 U+0662 */
    webgrep_regex_options_t ro = webgrep_regex_options_default();
    ro.unicode_classes = 1;
    webgrep_matcher_t *re_uni = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"\\d+", 3, &ro, NULL, &re_uni), WEBGREP_OK);
    const uint8_t arabic[] = { 'n', '=', 0xD9, 0xA4, 0xD9, 0xA2, '!' };
    webgrep_match_t m = {0};
    CHECK_EQ_INT(webgrep_find(re_uni, arabic, sizeof(arabic), 0, &m), 1);
    CHECK_EQ_U64(m.start, 2);
    CHECK_EQ_U64(m.end, 6);

    webgrep_matcher_free(re_uni);
    webgrep_scratch_free(scratch);
    webgrep_matcher_free(re);
    printf("[12/17] Regex captures, group_index, ${name} replacement, & unicode_classes: PASS\n");
}

static void test_13_deep_config_and_u16_coordinates(const char *root) {
    owned_buf_t bin_early = load_fixture(root, "boundaries/binary_early_nul.bin");
    owned_buf_t bin_late = load_fixture(root, "boundaries/binary_late_nul.bin");
    owned_buf_t ml_blocks = load_fixture(root, "adversarial/multiline_blocks.txt");

    const char *doc =
        "line 1 alpha\n"
        "line 2 HIT_A keep\n"
        "line 3 beta\n"
        "line 4 gamma\n"
        "line 5 HIT_B keep\n"
        "line 6 delta\n"
        "line 7 HIT_C drop\n"
        "line 8 omega\n";

    webgrep_matcher_t *m_hit = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"HIT_[A-Z]", 9, NULL, NULL, &m_hit), WEBGREP_OK);

    /* 1. before_context=1, after_context=2 -> 3 matches (lines 2,5,7), context lines (1,3,4,6,8) = 5 */
    {
        webgrep_config_t cfg = webgrep_config_default();
        cfg.before_context = 1;
        cfg.after_context = 2;
        line_stats_t st = {0};
        webgrep_summary_t sum = {0};
        CHECK_EQ_INT(webgrep_search_slice(m_hit, (const uint8_t *)doc, strlen(doc), &cfg, on_line_stats, &st, &sum), WEBGREP_OK);
        CHECK_EQ_U64(sum.matched_lines, 3);
        CHECK_EQ_U64(st.matched_lines, 3);
        CHECK_EQ_U64(st.context_lines, 5);
    }

    /* 2. invert_match = 1 -> 5 non-matching lines */
    {
        webgrep_config_t cfg = webgrep_config_default();
        cfg.invert_match = 1;
        webgrep_summary_t sum = {0};
        CHECK_EQ_INT(webgrep_search_slice(m_hit, (const uint8_t *)doc, strlen(doc), &cfg, NULL, NULL, &sum), WEBGREP_OK);
        CHECK_EQ_U64(sum.matched_lines, 5);
    }

    /* 3. passthru = 1 -> 3 match lines + 5 context lines (all 8 lines delivered) */
    {
        webgrep_config_t cfg = webgrep_config_default();
        cfg.passthru = 1;
        line_stats_t st = {0};
        webgrep_summary_t sum = {0};
        CHECK_EQ_INT(webgrep_search_slice(m_hit, (const uint8_t *)doc, strlen(doc), &cfg, on_line_stats, &st, &sum), WEBGREP_OK);
        CHECK_EQ_U64(st.matched_lines, 3);
        CHECK_EQ_U64(st.context_lines, 5);
    }

    /* 4. line_regexp = 1 (whole line only) */
    {
        webgrep_matcher_t *m_exact = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"line 3 beta", 11, NULL, &m_exact), WEBGREP_OK);
        webgrep_matcher_t *m_part = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"beta", 4, NULL, &m_part), WEBGREP_OK);

        webgrep_config_t cfg = webgrep_config_default();
        cfg.line_regexp = 1;
        webgrep_summary_t s1 = {0}, s2 = {0};
        CHECK_EQ_INT(webgrep_search_slice(m_exact, (const uint8_t *)doc, strlen(doc), &cfg, NULL, NULL, &s1), WEBGREP_OK);
        CHECK_EQ_INT(webgrep_search_slice(m_part, (const uint8_t *)doc, strlen(doc), &cfg, NULL, NULL, &s2), WEBGREP_OK);
        CHECK_EQ_U64(s1.matched_lines, 1);
        CHECK_EQ_U64(s2.matched_lines, 0);
        webgrep_matcher_free(m_exact);
        webgrep_matcher_free(m_part);
    }

    /* 5. multiline + dot_all on multiline_blocks.txt */
    {
        webgrep_regex_options_t ro = webgrep_regex_options_default();
        ro.multiline = 1;
        ro.dot_all = 1;
        webgrep_matcher_t *re_ml = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_regex(
            (const uint8_t *)"SearchWindow.*?\\}", 17, &ro, NULL, &re_ml), WEBGREP_OK);
        webgrep_config_t cfg = webgrep_config_default();
        cfg.multiline = 1;
        webgrep_summary_t sml = {0};
        CHECK_EQ_INT(webgrep_search_slice(re_ml, ml_blocks.data, ml_blocks.len, &cfg, NULL, NULL, &sml), WEBGREP_OK);
        CHECK(sml.matched_lines >= 1);
        webgrep_matcher_free(re_ml);
    }

    /* 6. max_count, max_results + resume_from, max_bytes, max_output_bytes, time_budget_ns */
    {
        webgrep_config_t cfg = webgrep_config_default();
        cfg.max_count = 2;
        webgrep_summary_t smc = {0};
        CHECK_EQ_INT(webgrep_search_slice(m_hit, (const uint8_t *)doc, strlen(doc), &cfg, NULL, NULL, &smc), WEBGREP_OK);
        CHECK_EQ_U64(smc.matched_lines, 2);
        CHECK_EQ_INT(smc.stopped, 1);

        /* max_results = 2 -> resume_at populated; resuming yields the 3rd match! */
        cfg = webgrep_config_default();
        cfg.max_results = 2;
        webgrep_summary_t sr1 = {0}, sr2 = {0};
        CHECK_EQ_INT(webgrep_search_slice(m_hit, (const uint8_t *)doc, strlen(doc), &cfg, NULL, NULL, &sr1), WEBGREP_OK);
        CHECK_EQ_U64(sr1.matched_lines, 2);
        CHECK_EQ_INT(sr1.limit_hit, WEBGREP_LIMIT_MAX_RESULTS);
        CHECK_EQ_INT(sr1.has_resume_at, 1);
        CHECK(sr1.resume_at > 0);

        cfg = webgrep_config_default();
        cfg.resume_from = sr1.resume_at;
        CHECK_EQ_INT(webgrep_search_slice(m_hit, (const uint8_t *)doc, strlen(doc), &cfg, NULL, NULL, &sr2), WEBGREP_OK);
        CHECK_EQ_U64(sr2.matched_lines, 1);

        /* max_bytes = 30 -> WEBGREP_LIMIT_MAX_BYTES, partial = 1 */
        cfg = webgrep_config_default();
        cfg.max_bytes = 30;
        webgrep_summary_t sb = {0};
        CHECK_EQ_INT(webgrep_search_slice(m_hit, (const uint8_t *)doc, strlen(doc), &cfg, NULL, NULL, &sb), WEBGREP_OK);
        CHECK_EQ_INT(sb.limit_hit, WEBGREP_LIMIT_MAX_BYTES);
        CHECK_EQ_INT(sb.partial, 1);

        /* max_output_bytes = 10 -> caps output early (partial = 1) */
        cfg = webgrep_config_default();
        cfg.max_output_bytes = 10;
        webgrep_summary_t so = {0};
        CHECK_EQ_INT(webgrep_search_slice(m_hit, (const uint8_t *)doc, strlen(doc), &cfg, NULL, NULL, &so), WEBGREP_OK);
        CHECK_EQ_INT(so.partial, 1);
        CHECK(so.matched_lines < 3);

        /* time_budget_ns = 1 ns on 2 MiB buffer -> WEBGREP_LIMIT_DEADLINE */
        size_t big_len = 2u * 1024u * 1024u;
        uint8_t *big = (uint8_t *)malloc(big_len);
        CHECK(big != NULL);
        memset(big, 'x', big_len);
        for (size_t i = 63; i < big_len; i += 64) big[i] = '\n';
        cfg = webgrep_config_default();
        cfg.time_budget_ns = 1;
        webgrep_summary_t stime = {0};
        CHECK_EQ_INT(webgrep_search_slice(m_hit, big, big_len, &cfg, NULL, NULL, &stime), WEBGREP_OK);
        CHECK_EQ_INT(stime.limit_hit, WEBGREP_LIMIT_DEADLINE);
        CHECK_EQ_INT(stime.partial, 1);
        free(big);
    }

    /* 7. binary_mode (QUIT, REPORT, NONE) on binary_early_nul.bin & binary_late_nul.bin */
    {
        webgrep_matcher_t *m_eb = NULL, *m_ea = NULL, *m_lb = NULL, *m_la = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"EARLY_BEFORE_NUL", 16, NULL, &m_eb), WEBGREP_OK);
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"EARLY_AFTER_NUL", 15, NULL, &m_ea), WEBGREP_OK);
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"LATE_BEFORE_NUL", 15, NULL, &m_lb), WEBGREP_OK);
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"LATE_AFTER_NUL", 14, NULL, &m_la), WEBGREP_OK);

        webgrep_config_t cfg = webgrep_config_default();
        webgrep_summary_t s = {0};

        /* QUIT stops at NUL: AFTER_NUL not found, binary_detected == 1 */
        cfg.binary_mode = WEBGREP_BINARY_QUIT;
        CHECK_EQ_INT(webgrep_search_slice(m_ea, bin_early.data, bin_early.len, &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_INT(s.binary_detected, 1);
        CHECK_EQ_U64(s.matches, 0);

        CHECK_EQ_INT(webgrep_search_slice(m_la, bin_late.data, bin_late.len, &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_INT(s.binary_detected, 1);
        CHECK_EQ_U64(s.matches, 0);

        /* REPORT detects binary and withholds post-NUL line payload (bytes_len==0, matches_len==0) */
        cfg.binary_mode = WEBGREP_BINARY_REPORT;
        line_stats_t lst = {0};
        lst.first_bytes_len = 9999;
        CHECK_EQ_INT(webgrep_search_slice(m_ea, bin_early.data, bin_early.len, &cfg, on_line_stats, &lst, &s), WEBGREP_OK);
        CHECK_EQ_INT(s.binary_detected, 1);
        CHECK_EQ_U64(lst.matched_lines, 1);
        CHECK_EQ_U64(lst.first_bytes_len, 0);
        CHECK_EQ_U64(lst.total_spans, 0);

        /* NONE (-a/--text) searches full file with exact expected counts */
        cfg.binary_mode = WEBGREP_BINARY_NONE;
        CHECK_EQ_INT(webgrep_search_slice(m_eb, bin_early.data, bin_early.len, &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matches, 1);
        CHECK_EQ_INT(s.binary_detected, 0);
        CHECK_EQ_INT(webgrep_search_slice(m_ea, bin_early.data, bin_early.len, &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matches, 1);
        CHECK_EQ_INT(webgrep_search_slice(m_lb, bin_late.data, bin_late.len, &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matches, 2);
        CHECK_EQ_INT(webgrep_search_slice(m_la, bin_late.data, bin_late.len, &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matches, 1);

        /* Also check binary_nul_64k_edge.bin (NUL at exact 65536 boundary) & dense_matches_line.txt (256 spans > 64 stack cap!) */
        owned_buf_t bin_64k = load_fixture(root, "boundaries/binary_nul_64k_edge.bin");
        webgrep_matcher_t *m_b64 = NULL, *m_a64 = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"BEFORE_64K_NUL", 14, NULL, &m_b64), WEBGREP_OK);
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"AFTER_64K_NUL", 13, NULL, &m_a64), WEBGREP_OK);
        cfg.binary_mode = WEBGREP_BINARY_QUIT;
        CHECK_EQ_INT(webgrep_search_slice(m_a64, bin_64k.data, bin_64k.len, &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_INT(s.binary_detected, 1);
        CHECK_EQ_U64(s.matches, 0);
        cfg.binary_mode = WEBGREP_BINARY_NONE;
        CHECK_EQ_INT(webgrep_search_slice(m_b64, bin_64k.data, bin_64k.len, &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matches, 2);
        CHECK_EQ_INT(webgrep_search_slice(m_a64, bin_64k.data, bin_64k.len, &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matches, 1);
        webgrep_matcher_free(m_b64);
        webgrep_matcher_free(m_a64);
        free_buf(&bin_64k);

        owned_buf_t dense = load_fixture(root, "boundaries/dense_matches_line.txt");
        webgrep_matcher_t *m_dense = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"DENSE_TOK", 9, NULL, &m_dense), WEBGREP_OK);
        line_stats_t dst = {0};
        CHECK_EQ_INT(webgrep_search_slice(m_dense, dense.data, dense.len, NULL, on_line_stats, &dst, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matches, 256);
        CHECK_EQ_U64(dst.total_spans, 256); /* exercises heap span overflow > 64 stack spans */
        webgrep_matcher_free(m_dense);
        free_buf(&dense);

        webgrep_matcher_free(m_eb);
        webgrep_matcher_free(m_ea);
        webgrep_matcher_free(m_lb);
        webgrep_matcher_free(m_la);
    }

    /* 8. Pre-quota line_filter + literal contains/excludes + regex contains/excludes */
    {
        /* line_filter rejects HIT_A before consuming max_count=1 -> HIT_B (line 5) is delivered! */
        line_filter_ctx_t lf = { .reject_substr = "HIT_A", .calls = 0, .rejected = 0 };
        webgrep_config_t cfg = webgrep_config_default();
        cfg.max_count = 1;
        cfg.line_filter = reject_substr_line_filter;
        cfg.line_filter_ctx = &lf;
        line_stats_t st = {0};
        webgrep_summary_t s = {0};
        CHECK_EQ_INT(webgrep_search_slice(m_hit, (const uint8_t *)doc, strlen(doc), &cfg, on_line_stats, &st, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
        CHECK_EQ_U64(st.first_line_number, 5);
        CHECK_EQ_U64(lf.rejected, 1);

        /* Literal contains ("KEEP") + excludes ("hit_a") with filter_case_insensitive = 1 -> only line 5 */
        webgrep_pattern_t c_pat = { (const uint8_t *)"KEEP", 4 };
        webgrep_pattern_t x_pat = { (const uint8_t *)"hit_a", 5 };
        cfg = webgrep_config_default();
        cfg.contains_ptr = &c_pat;
        cfg.contains_len = 1;
        cfg.excludes_ptr = &x_pat;
        cfg.excludes_len = 1;
        cfg.filter_case_insensitive = 1;
        memset(&st, 0, sizeof(st));
        CHECK_EQ_INT(webgrep_search_slice(m_hit, (const uint8_t *)doc, strlen(doc), &cfg, on_line_stats, &st, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
        CHECK_EQ_U64(st.first_line_number, 5);

        /* Regex contains_regexes + excludes_regexes -> only line 2 */
        webgrep_matcher_t *re_inc = NULL, *re_exc = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"keep$", 5, NULL, NULL, &re_inc), WEBGREP_OK);
        CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"HIT_B", 5, NULL, NULL, &re_exc), WEBGREP_OK);
        const webgrep_matcher_t *inc_arr[1] = { re_inc };
        const webgrep_matcher_t *exc_arr[1] = { re_exc };
        cfg = webgrep_config_default();
        cfg.contains_regexes_ptr = inc_arr;
        cfg.contains_regexes_len = 1;
        cfg.excludes_regexes_ptr = exc_arr;
        cfg.excludes_regexes_len = 1;
        memset(&st, 0, sizeof(st));
        CHECK_EQ_INT(webgrep_search_slice(m_hit, (const uint8_t *)doc, strlen(doc), &cfg, on_line_stats, &st, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
        CHECK_EQ_U64(st.first_line_number, 2);
        webgrep_matcher_free(re_inc);
        webgrep_matcher_free(re_exc);
    }

    /* 9. UTF-16 u16_column / u16_start / u16_end accuracy + line_number_mode + initial_line_number + progress_interval */
    {
        /* "😀中 TARGET\n":
         *   😀 (U+1F600): 4 UTF-8 bytes, 2 UTF-16 code units
         *   中 (U+4E2D):  3 UTF-8 bytes, 1 UTF-16 code unit
         *   ' ':          1 UTF-8 byte,  1 UTF-16 code unit
         *   TARGET: starts at byte 8 (1-based column 9), UTF-16 offset 4 (1-based u16_column 5), len 6
         */
        const uint8_t u16_doc[] = "\xF0\x9F\x98\x80\xE4\xB8\xAD TARGET\n";
        webgrep_matcher_t *m_tgt = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"TARGET", 6, NULL, &m_tgt), WEBGREP_OK);
        webgrep_config_t cfg = webgrep_config_default();
        cfg.column = 1;
        cfg.initial_line_number = 42;
        cfg.progress_interval = 4;
        line_stats_t st = {0};
        webgrep_summary_t s = {0};
        CHECK_EQ_INT(webgrep_search_slice(m_tgt, u16_doc, sizeof(u16_doc) - 1, &cfg, on_line_stats, &st, &s), WEBGREP_OK);
        CHECK_EQ_U64(st.first_line_number, 42);
        CHECK_EQ_INT(st.first_line_number_known, 1);
        CHECK_EQ_U64(st.first_column, 9);
        CHECK_EQ_U64(st.first_u16_column, 5);
        CHECK_EQ_U64(st.first_span_start, 8);
        CHECK_EQ_U64(st.first_span_end, 14);
        CHECK_EQ_U64(st.first_span_u16_start, 4);
        CHECK_EQ_U64(st.first_span_u16_end, 10);

        /* line_number_mode = UNKNOWN suppresses line numbers */
        cfg = webgrep_config_default();
        cfg.line_number_mode = WEBGREP_LINE_NUM_UNKNOWN;
        memset(&st, 0, sizeof(st));
        CHECK_EQ_INT(webgrep_search_slice(m_tgt, u16_doc, sizeof(u16_doc) - 1, &cfg, on_line_stats, &st, &s), WEBGREP_OK);
        CHECK_EQ_INT(st.first_line_number_known, 0);
        CHECK_EQ_U64(st.first_line_number, 0);
        webgrep_matcher_free(m_tgt);
    }

    webgrep_matcher_free(m_hit);
    free_buf(&bin_early);
    free_buf(&bin_late);
    free_buf(&ml_blocks);
    printf("[13/17] Deep webgrep_config_t (ctx/inv/passthru/ml/budgets/binary/filters/u16): PASS\n");
}

static void test_14_negative_null_and_error_matrix(void) {
    webgrep_matcher_t *lit = NULL, *re = NULL, *bad = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"abc", 3, NULL, &lit), WEBGREP_OK);
    CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"a+", 2, NULL, NULL, &re), WEBGREP_OK);

    /* 1. WEBGREP_ERR_INVALID_ARG checks */
    CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"a", 1, NULL, NULL), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_matcher_compile_literal(NULL, 3, NULL, &bad), WEBGREP_ERR_INVALID_ARG);
    webgrep_find_options_t bad_fo = webgrep_find_options_default();
    bad_fo.case_mode = 99;
    CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"a", 1, &bad_fo, &bad), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_matcher_compile_multi(NULL, 2, NULL, &bad), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_matcher_compile_regex(NULL, 2, NULL, NULL, &bad), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_matcher_compile_regex_set(NULL, 2, NULL, NULL, &bad), WEBGREP_ERR_INVALID_ARG);

    webgrep_match_t m = {0};
    CHECK_EQ_INT(webgrep_find(NULL, (const uint8_t *)"abc", 3, 0, &m), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_find(lit, (const uint8_t *)"abc", 3, 0, NULL), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_find(lit, (const uint8_t *)"abc", 3, 4, &m), WEBGREP_ERR_INVALID_ARG);

    /* Wrong matcher kind -> WEBGREP_ERR_INVALID_ARG */
    size_t cnt = 0;
    uint32_t ids[4];
    CHECK_EQ_INT(webgrep_regex_set_matches(lit, (const uint8_t *)"abc", 3, ids, 4, &cnt), WEBGREP_ERR_INVALID_ARG);
    webgrep_captures_t caps;
    CHECK_EQ_INT(webgrep_find_captures(lit, (const uint8_t *)"abc", 3, 0, 0, NULL, &caps), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_find_captures(re, (const uint8_t *)"abc", 3, 0, 99, NULL, &caps), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_matcher_group_index(lit, "g", 1), WEBGREP_ERR_INVALID_ARG);

    /* Invalid config enums & non-Regex in contains_regexes_ptr */
    webgrep_config_t bad_cfg = webgrep_config_default();
    bad_cfg.encoding = 999;
    CHECK_EQ_INT(webgrep_search_slice(lit, (const uint8_t *)"abc", 3, &bad_cfg, NULL, NULL, NULL), WEBGREP_ERR_INVALID_ARG);
    bad_cfg = webgrep_config_default();
    bad_cfg.compression = 999;
    CHECK_EQ_INT(webgrep_search_slice(lit, (const uint8_t *)"abc", 3, &bad_cfg, NULL, NULL, NULL), WEBGREP_ERR_INVALID_ARG);
    bad_cfg = webgrep_config_default();
    bad_cfg.binary_mode = 99;
    CHECK_EQ_INT(webgrep_search_slice(lit, (const uint8_t *)"abc", 3, &bad_cfg, NULL, NULL, NULL), WEBGREP_ERR_INVALID_ARG);
    bad_cfg = webgrep_config_default();
    const webgrep_matcher_t *bad_arr[1] = { lit };
    bad_cfg.contains_regexes_ptr = bad_arr;
    bad_cfg.contains_regexes_len = 1;
    CHECK_EQ_INT(webgrep_search_slice(lit, (const uint8_t *)"abc", 3, &bad_cfg, NULL, NULL, NULL), WEBGREP_ERR_INVALID_ARG);

    /* Null callbacks / outputs */
    CHECK_EQ_INT(webgrep_search_reader(lit, NULL, NULL, NULL, NULL, NULL, NULL), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_search_range(lit, NULL, NULL, 0, 0, 0, 0, 0, NULL, NULL, NULL, NULL), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_search_reverse_slice(NULL, (const uint8_t *)"a", 1, NULL, NULL, NULL, NULL), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_search_reverse_at(lit, NULL, NULL, 0, 0, NULL, NULL, NULL, NULL), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_probe_line_slice((const uint8_t *)"a", 1, 0, NULL, NULL), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_probe_line_at(NULL, NULL, 0, 0, 0, NULL, 0, NULL, NULL), WEBGREP_ERR_INVALID_ARG);
    webgrep_pull_t *pull = NULL;
    CHECK_EQ_INT(webgrep_pull_open_slice(NULL, (const uint8_t *)"a", 1, NULL, &pull), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_pull_open_reader(lit, NULL, NULL, NULL, &pull), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_pull_next(NULL, NULL, NULL), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_bloom_new(NULL, NULL), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_bloom_add(NULL, (const uint8_t *)"a", 1), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_bloom_may_contain(NULL, lit), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_zstd_seek_table_parse(NULL, NULL, 0, NULL), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_gzip_index_build(NULL, NULL, 0, NULL), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_search_slice_flow(NULL, (const uint8_t *)"a", 1, NULL, NULL, NULL, NULL, NULL), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_search_reader_flow(lit, NULL, NULL, NULL, NULL, NULL, NULL, NULL), WEBGREP_ERR_INVALID_ARG);

    /* 2. WEBGREP_ERR_SYNTAX & diagnostic details */
    webgrep_compile_diag_t diag;
    memset(&diag, 0, sizeof(diag));
    CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"a\nb", 3, NULL, &bad), WEBGREP_ERR_SYNTAX);
    CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"foo([a-z]+", 10, NULL, &diag, &bad), WEBGREP_ERR_SYNTAX);
    CHECK(diag.code != 0);
    CHECK_EQ_U64(diag.line, 1);
    CHECK(diag.column >= 4);
    CHECK(diag.message[0] != '\0');

    webgrep_pattern_t bad_set[3] = {
        { (const uint8_t *)"ok1", 3 },
        { (const uint8_t *)"ok2", 3 },
        { (const uint8_t *)"[z-a]", 5 },
    };
    memset(&diag, 0, sizeof(diag));
    CHECK_EQ_INT(webgrep_matcher_compile_regex_set(bad_set, 3, NULL, &diag, &bad), WEBGREP_ERR_SYNTAX);
    CHECK_EQ_INT(diag.has_pattern_index, 1);
    CHECK_EQ_U64(diag.pattern_index, 2);
    CHECK(diag.code != 0);

    /* 3. WEBGREP_ERR_TOO_LARGE (max_patterns, max_pattern_bytes, max_repeat, max_inst) */
    webgrep_pattern_t two_pats[2] = {
        { (const uint8_t *)"alpha", 5 },
        { (const uint8_t *)"bravo", 5 },
    };
    webgrep_find_options_t fo_cap = webgrep_find_options_default();
    fo_cap.max_patterns = 1;
    CHECK_EQ_INT(webgrep_matcher_compile_multi(two_pats, 2, &fo_cap, &bad), WEBGREP_ERR_TOO_LARGE);
    fo_cap = webgrep_find_options_default();
    fo_cap.max_pattern_bytes = 6;
    CHECK_EQ_INT(webgrep_matcher_compile_multi(two_pats, 2, &fo_cap, &bad), WEBGREP_ERR_TOO_LARGE);

    webgrep_regex_options_t ro_cap = webgrep_regex_options_default();
    ro_cap.max_repeat = 5;
    CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"a{10}", 5, &ro_cap, &diag, &bad), WEBGREP_ERR_TOO_LARGE);
    ro_cap = webgrep_regex_options_default();
    ro_cap.max_inst = 4;
    CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"abcdefghij", 10, &ro_cap, &diag, &bad), WEBGREP_ERR_TOO_LARGE);

    /* 4. WEBGREP_ERR_BUDGET_EXCEEDED via ContextLinesExceeded */
    webgrep_config_t ctx_cap = webgrep_config_default();
    ctx_cap.max_context_lines = 2;
    ctx_cap.before_context = 5;
    CHECK_EQ_INT(webgrep_search_slice(lit, (const uint8_t *)"abc\n", 4, &ctx_cap, NULL, NULL, NULL),
                 WEBGREP_ERR_BUDGET_EXCEEDED);

    webgrep_matcher_free(lit);
    webgrep_matcher_free(re);
    printf("[14/17] Negative / NULL-arg / error-code matrix (INVALID_ARG/SYNTAX/TOO_LARGE/BUDGET): PASS\n");
}

/* ============================================================================
 * Section 15: Live Cross-Thread pthread Cancellation
 * ========================================================================= */

typedef struct {
    pthread_mutex_t   mu;
    pthread_cond_t    cv;
    int               started;
    int               cancel_triggered;
    uint64_t          chunks_emitted;
    uint64_t          max_chunks;
    webgrep_cancel_t *cancel;
} live_cancel_ctx_t;

static int pacing_read_cb(uint8_t *buf, size_t cap, size_t *out_n, void *userdata) {
    live_cancel_ctx_t *ctx = (live_cancel_ctx_t *)userdata;
    if (ctx->chunks_emitted >= ctx->max_chunks) {
        *out_n = 0;
        return 0;
    }

    size_t n = cap < 4096u ? cap : 4096u;
    memset(buf, 'a', n);
    if (n > 0) buf[n - 1] = '\n';
    ctx->chunks_emitted++;

    if (ctx->chunks_emitted == 1) {
        pthread_mutex_lock(&ctx->mu);
        ctx->started = 1;
        pthread_cond_signal(&ctx->cv);
        while (!ctx->cancel_triggered) {
            pthread_cond_wait(&ctx->cv, &ctx->mu);
        }
        pthread_mutex_unlock(&ctx->mu);
    }

    *out_n = n;
    return 0;
}

static void *canceller_thread(void *arg) {
    live_cancel_ctx_t *ctx = (live_cancel_ctx_t *)arg;
    pthread_mutex_lock(&ctx->mu);
    while (!ctx->started) {
        pthread_cond_wait(&ctx->cv, &ctx->mu);
    }
    webgrep_cancel_trigger(ctx->cancel);
    ctx->cancel_triggered = 1;
    pthread_cond_signal(&ctx->cv);
    pthread_mutex_unlock(&ctx->mu);
    return NULL;
}

static void test_15_live_pthread_cancellation(void) {
    webgrep_cancel_t *cancel = webgrep_cancel_new();
    CHECK(cancel != NULL);
    webgrep_matcher_t *m = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"NEVER_HIT_ZZZ", 13, NULL, &m), WEBGREP_OK);

    live_cancel_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    CHECK_EQ_INT(pthread_mutex_init(&ctx.mu, NULL), 0);
    CHECK_EQ_INT(pthread_cond_init(&ctx.cv, NULL), 0);
    ctx.max_chunks = 50000;
    ctx.cancel = cancel;

    pthread_t tid;
    CHECK_EQ_INT(pthread_create(&tid, NULL, canceller_thread, &ctx), 0);

    webgrep_config_t cfg = webgrep_config_default();
    cfg.cancel = cancel;
    cfg.buffer_size = 4096;
    webgrep_summary_t sum = {0};
    CHECK_EQ_INT(webgrep_search_reader(m, pacing_read_cb, &ctx, &cfg, NULL, NULL, &sum), WEBGREP_OK);

    CHECK_EQ_INT(pthread_join(tid, NULL), 0);
    CHECK_EQ_INT(sum.limit_hit, WEBGREP_LIMIT_CANCELLED);
    CHECK_EQ_INT(sum.partial, 1);
    CHECK(ctx.chunks_emitted >= 1 && ctx.chunks_emitted < 100);

    pthread_cond_destroy(&ctx.cv);
    pthread_mutex_destroy(&ctx.mu);
    webgrep_matcher_free(m);
    webgrep_cancel_free(cancel);
    printf("[15/17] Live cross-thread pthread cancellation (stopped after %llu chunks): PASS\n",
           (unsigned long long)ctx.chunks_emitted);
}

/* ============================================================================
 * Section 16: Multithreaded Shared Matcher Stress
 * ========================================================================= */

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

static void test_16_multithreaded_shared_matcher(const char *root) {
    owned_buf_t sample = load_fixture(root, "compressed/sample.txt");

    webgrep_matcher_t *re = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"[A-Za-z]{5,}", 12, NULL, NULL, &re), WEBGREP_OK);

    webgrep_summary_t ref = {0};
    CHECK_EQ_INT(webgrep_search_slice(re, sample.data, sample.len, NULL, NULL, NULL, &ref), WEBGREP_OK);
    CHECK_EQ_U64(ref.matched_lines, 209);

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
    printf("[16/17] Multithreaded shared matcher (4 threads x 20 iters, 209 lines): PASS\n");
}

/* ============================================================================
 * Section 17: FFI Throughput Check
 * ========================================================================= */

static void test_17_ffi_throughput_check(const char *root) {
    owned_buf_t sample = load_fixture(root, "compressed/sample.txt");
    CHECK_EQ_U64(sample.len, 14865);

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

    printf("[17/17] FFI throughput check (%d x %.2f MiB): %.1f MiB/s (%.1f us/call, sink=%llu): PASS\n",
           iters, (double)total_len / (1024.0 * 1024.0), mib_s, us_per_call,
           (unsigned long long)g_ffi_sink);
}

int main(int argc, char **argv) {
    const char *corpus_root = (argc > 1 && argv[1] && argv[1][0] != '\0') ? argv[1] : "corpus";

    printf("=== libwebgrep-corpus C11 ABI Verification & FFI Suite (59/59 API) ===\n");
    printf("Corpus root: %s\n", corpus_root);

    test_01_version_defaults_and_null_safety();
    test_02_literal_multi_regex_set_exact(corpus_root);
    test_03_whole_word_and_utf8_exact(corpus_root);
    test_04_all_17_encodings_and_charsets(corpus_root);
    test_05_all_10_compressions_and_streaming_17b(corpus_root);
    test_06_archives_formats_nested_and_filter(corpus_root);
    test_07_security_and_archive_limits(corpus_root);
    test_08_seekable_zstd_and_gzip_index(corpus_root);
    test_09_flow_pause_skip_stop_and_resume(corpus_root);
    test_10_byte_range_reverse_and_probe(corpus_root);
    test_11_bloom_pull_and_cancel_basic(corpus_root);
    test_12_captures_named_replacement_and_unicode_classes();
    test_13_deep_config_and_u16_coordinates(corpus_root);
    test_14_negative_null_and_error_matrix();
    test_15_live_pthread_cancellation();
    test_16_multithreaded_shared_matcher(corpus_root);
    test_17_ffi_throughput_check(corpus_root);

    printf("=== ALL 17 C11 ABI & FFI CHECKS PASSED (59/59 WEBGREP_API FUNCTIONS) ===\n");
    return 0;
}
