/**
 * @file cabi_suite.c
 * @brief Comprehensive C11 ABI Verification & FFI Throughput Harness for libwebgrep v0.10.3.
 *
 * Strictly conforms to -std=c11 -Wall -Wextra -Werror (with _POSIX_C_SOURCE 200809L).
 * Links against libwebgrep (static or shared), includes "webgrep.h", and exercises all
 * 60/60 exported C ABI functions against real fixture files under corpus/fixtures/
 * (or <corpus_root>/fixtures/) plus deterministic in-memory test vectors.
 *
 * Features:
 *   - Thread-safe TrackingAllocator installed via webgrep_set_allocator across all
 *     functional sections, verifying exact size & alignment match on every free and
 *     asserting live_bytes == 0 && live_blocks == 0 at the end of every section.
 *   - Dedicated Deterministic OOM Rollback sweep (fail_at_alloc = 1..N) across matcher
 *     compilation, ConfigGuard, Pull iterators, NgramBloom, GzipIndex, ZstdSeekTable,
 *     and Archive slice search.
 *   - Section-scoped failure reporting (runs all sections, exits non-zero if any fail).
 *   - CLI flags: --filter <substr>, --bench (gates FFI throughput section), [corpus_root].
 */

#define _POSIX_C_SOURCE 200809L

#include "webgrep.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdalign.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ============================================================================
 * Compile-Time Header & Status Macro Guards
 * ========================================================================= */

#ifndef WEBGREP_VERSION_MAJOR
#  error "WEBGREP_VERSION_MAJOR macro missing from webgrep.h"
#endif
#ifndef WEBGREP_VERSION_MINOR
#  error "WEBGREP_VERSION_MINOR macro missing from webgrep.h"
#endif
#ifndef WEBGREP_VERSION_PATCH
#  error "WEBGREP_VERSION_PATCH macro missing from webgrep.h"
#endif
#ifndef WEBGREP_VERSION_STRING
#  error "WEBGREP_VERSION_STRING macro missing from webgrep.h"
#endif
#ifndef WEBGREP_ERR_INVALID_ARGUMENT
#  error "WEBGREP_ERR_INVALID_ARGUMENT macro missing from webgrep.h"
#endif
#ifndef WEBGREP_ERR_OOM
#  error "WEBGREP_ERR_OOM macro missing from webgrep.h"
#endif
#ifndef WEBGREP_ERR_REGEX_SYNTAX
#  error "WEBGREP_ERR_REGEX_SYNTAX macro missing from webgrep.h"
#endif
#ifndef WEBGREP_ERR_REGEX_TOO_LARGE
#  error "WEBGREP_ERR_REGEX_TOO_LARGE macro missing from webgrep.h"
#endif
#ifndef WEBGREP_ERR_PATTERN_TOO_LARGE
#  error "WEBGREP_ERR_PATTERN_TOO_LARGE macro missing from webgrep.h"
#endif
#ifndef WEBGREP_ERR_LIMIT_EXCEEDED
#  error "WEBGREP_ERR_LIMIT_EXCEEDED macro missing from webgrep.h"
#endif
#ifndef WEBGREP_ERR_BUDGET
#  error "WEBGREP_ERR_BUDGET macro missing from webgrep.h"
#endif
#ifndef WEBGREP_ERR_READ_FAILED
#  error "WEBGREP_ERR_READ_FAILED macro missing from webgrep.h"
#endif
#ifndef WEBGREP_ERR_ARCHIVE_INVALID
#  error "WEBGREP_ERR_ARCHIVE_INVALID macro missing from webgrep.h"
#endif
#ifndef WEBGREP_ERR_ARCHIVE_CORRUPT
#  error "WEBGREP_ERR_ARCHIVE_CORRUPT macro missing from webgrep.h"
#endif
#ifndef WEBGREP_ERR_ARCHIVE
#  error "WEBGREP_ERR_ARCHIVE macro missing from webgrep.h"
#endif

_Static_assert(WEBGREP_VERSION_MAJOR == 0, "expected major version 0");
_Static_assert(WEBGREP_VERSION_MINOR == 10, "expected minor version 10");
_Static_assert(WEBGREP_VERSION_PATCH == 3, "expected patch version 3");
_Static_assert(WEBGREP_OK == 0, "WEBGREP_OK must be 0");
_Static_assert(WEBGREP_ERR_INVALID_ARG == -1, "WEBGREP_ERR_INVALID_ARG must be -1");
_Static_assert(WEBGREP_ERR_OUT_OF_MEMORY == -2, "WEBGREP_ERR_OUT_OF_MEMORY must be -2");
_Static_assert(WEBGREP_ERR_OOM == WEBGREP_ERR_OUT_OF_MEMORY, "WEBGREP_ERR_OOM alias mismatch");
_Static_assert(WEBGREP_ERR_SYNTAX == -3, "WEBGREP_ERR_SYNTAX must be -3");
_Static_assert(WEBGREP_ERR_TOO_LARGE == -4, "WEBGREP_ERR_TOO_LARGE must be -4");
_Static_assert(WEBGREP_ERR_BUDGET_EXCEEDED == -5, "WEBGREP_ERR_BUDGET_EXCEEDED must be -5");
_Static_assert(WEBGREP_ERR_IO == -6, "WEBGREP_ERR_IO must be -6");
_Static_assert(WEBGREP_ERR_CORRUPT_ARCHIVE == -7, "WEBGREP_ERR_CORRUPT_ARCHIVE must be -7");
_Static_assert(WEBGREP_ERR_ARCHIVE_LIMIT == -8, "WEBGREP_ERR_ARCHIVE_LIMIT must be -8");
_Static_assert(WEBGREP_ERR_PATH_TRAVERSAL == -9, "WEBGREP_ERR_PATH_TRAVERSAL must be -9");
_Static_assert(WEBGREP_ERR_UNSUPPORTED_FORMAT == -10, "WEBGREP_ERR_UNSUPPORTED_FORMAT must be -10");
_Static_assert(WEBGREP_ERR_PATH_TRAVERSAL != WEBGREP_ERR_CORRUPT_ARCHIVE, "PATH_TRAVERSAL must be distinct");
_Static_assert(WEBGREP_ERR_UNSUPPORTED_FORMAT != WEBGREP_ERR_CORRUPT_ARCHIVE, "UNSUPPORTED_FORMAT must be distinct");
_Static_assert(WEBGREP_ERR_PATH_TRAVERSAL != WEBGREP_ERR_UNSUPPORTED_FORMAT, "PATH_TRAVERSAL != UNSUPPORTED_FORMAT");

/* ============================================================================
 * Section-Scoped Assertion & Failure Reporting Macros
 * ========================================================================= */

static int g_sec_failed = 0;
static const char *g_current_section = "<init>";

#define FAIL_SECTION(fmt, ...)                                                   \
    do {                                                                         \
        fprintf(stderr, "FAIL [%s] [%s:%d]: " fmt "\n",                          \
                g_current_section, __FILE__, __LINE__, ##__VA_ARGS__);           \
        g_sec_failed = 1;                                                        \
        return;                                                                  \
    } while (0)

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL [%s] [%s:%d]: assertion failed: %s\n",         \
                    g_current_section, __FILE__, __LINE__, #cond);               \
            g_sec_failed = 1;                                                    \
            return;                                                              \
        }                                                                        \
    } while (0)

#define CHECK_EQ_INT(actual, expected)                                           \
    do {                                                                         \
        long long _a = (long long)(actual);                                      \
        long long _e = (long long)(expected);                                    \
        if (_a != _e) {                                                          \
            fprintf(stderr, "FAIL [%s] [%s:%d]: %s == %lld, expected %lld (%s)\n", \
                    g_current_section, __FILE__, __LINE__, #actual, _a, _e, #expected); \
            g_sec_failed = 1;                                                    \
            return;                                                              \
        }                                                                        \
    } while (0)

#define CHECK_EQ_U64(actual, expected)                                           \
    do {                                                                         \
        uint64_t _a = (uint64_t)(actual);                                        \
        uint64_t _e = (uint64_t)(expected);                                      \
        if (_a != _e) {                                                          \
            fprintf(stderr, "FAIL [%s] [%s:%d]: %s == %llu, expected %llu (%s)\n", \
                    g_current_section, __FILE__, __LINE__, #actual,              \
                    (unsigned long long)_a, (unsigned long long)_e, #expected);  \
            g_sec_failed = 1;                                                    \
            return;                                                              \
        }                                                                        \
    } while (0)

#define CHECK_RET(cond, ret_val)                                                 \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL [%s] [%s:%d]: assertion failed: %s\n",         \
                    g_current_section, __FILE__, __LINE__, #cond);               \
            g_sec_failed = 1;                                                    \
            return (ret_val);                                                    \
        }                                                                        \
    } while (0)

/* Volatile sink preventing dead-code elimination in FFI throughput checks */
static volatile uint64_t g_ffi_sink = 0;

/* ============================================================================
 * Thread-Safe TrackingAllocator for 100% Leak & OOM Verification
 * ========================================================================= */

#define TRACK_MAGIC 0x5747545241434B31ULL

typedef struct {
    void    *raw_ptr;
    size_t   req_size;
    size_t   req_align;
    uint64_t magic;
} track_hdr_t;

_Static_assert(sizeof(track_hdr_t) % _Alignof(track_hdr_t) == 0, "track_hdr_t must be naturally aligned");

typedef struct {
    atomic_size_t live_bytes;
    atomic_size_t live_blocks;
    atomic_size_t total_allocs;
    atomic_size_t total_frees;
    atomic_size_t oom_alloc_seq;
    atomic_size_t fail_at_alloc;
    atomic_size_t induced_failures;
    atomic_size_t mismatch_errors;
} tracking_alloc_t;

static tracking_alloc_t g_track;

static void tracking_reset_counters(tracking_alloc_t *ta) {
    atomic_store_explicit(&ta->live_bytes, 0, memory_order_release);
    atomic_store_explicit(&ta->live_blocks, 0, memory_order_release);
    atomic_store_explicit(&ta->total_allocs, 0, memory_order_release);
    atomic_store_explicit(&ta->total_frees, 0, memory_order_release);
    atomic_store_explicit(&ta->oom_alloc_seq, 0, memory_order_release);
    atomic_store_explicit(&ta->fail_at_alloc, 0, memory_order_release);
    atomic_store_explicit(&ta->induced_failures, 0, memory_order_release);
    atomic_store_explicit(&ta->mismatch_errors, 0, memory_order_release);
}

static void *tracking_alloc_cb(void *ctx, size_t size, size_t alignment) {
    tracking_alloc_t *ta = (tracking_alloc_t *)ctx;
    atomic_fetch_add_explicit(&ta->total_allocs, 1, memory_order_acq_rel);
    size_t seq = atomic_fetch_add_explicit(&ta->oom_alloc_seq, 1, memory_order_acq_rel) + 1;
    size_t fail_at = atomic_load_explicit(&ta->fail_at_alloc, memory_order_acquire);
    if (fail_at > 0 && seq >= fail_at) {
        atomic_fetch_add_explicit(&ta->induced_failures, 1, memory_order_acq_rel);
        return NULL;
    }

    size_t min_align = _Alignof(track_hdr_t);
    if (min_align < sizeof(void *)) min_align = sizeof(void *);
    size_t eff_align = alignment;
    if (eff_align < min_align) eff_align = min_align;
    if ((eff_align & (eff_align - 1u)) != 0) {
        size_t p = min_align;
        while (p < eff_align) p <<= 1;
        eff_align = p;
    }

    size_t prefix = ((sizeof(track_hdr_t) + eff_align - 1u) / eff_align) * eff_align;
    size_t alloc_len = prefix + (size > 0 ? size : 1u);

    void *raw = NULL;
    if (posix_memalign(&raw, eff_align, alloc_len) != 0 || !raw) {
        return NULL;
    }

    uint8_t *user_ptr = (uint8_t *)raw + prefix;
    track_hdr_t *hdr = ((track_hdr_t *)user_ptr) - 1;
    hdr->raw_ptr = raw;
    hdr->req_size = size;
    hdr->req_align = alignment;
    hdr->magic = TRACK_MAGIC;

    atomic_fetch_add_explicit(&ta->live_bytes, size, memory_order_acq_rel);
    atomic_fetch_add_explicit(&ta->live_blocks, 1, memory_order_acq_rel);
    return (void *)user_ptr;
}

static void tracking_free_cb(void *ctx, void *ptr, size_t size, size_t alignment) {
    tracking_alloc_t *ta = (tracking_alloc_t *)ctx;
    if (!ptr) return;

    track_hdr_t *hdr = ((track_hdr_t *)ptr) - 1;
    if (hdr->magic != TRACK_MAGIC) {
        fprintf(stderr, "ALLOC ERROR [%s]: corrupt magic or double free on %p\n", g_current_section, ptr);
        atomic_fetch_add_explicit(&ta->mismatch_errors, 1, memory_order_acq_rel);
        return;
    }
    if (hdr->req_size != size || hdr->req_align != alignment) {
        fprintf(stderr,
                "ALLOC ERROR [%s]: free mismatch ptr=%p alloc(size=%zu, align=%zu) != free(size=%zu, align=%zu)\n",
                g_current_section, ptr, hdr->req_size, hdr->req_align, size, alignment);
        atomic_fetch_add_explicit(&ta->mismatch_errors, 1, memory_order_acq_rel);
    }

    void *raw = hdr->raw_ptr;
    size_t orig_size = hdr->req_size;
    hdr->magic = 0;
    free(raw);

    atomic_fetch_sub_explicit(&ta->live_bytes, orig_size, memory_order_acq_rel);
    atomic_fetch_sub_explicit(&ta->live_blocks, 1, memory_order_acq_rel);
    atomic_fetch_add_explicit(&ta->total_frees, 1, memory_order_acq_rel);
}

static void install_tracking_allocator(void) {
    webgrep_allocator_t cfg = {
        .alloc = tracking_alloc_cb,
        .free  = tracking_free_cb,
        .ctx   = &g_track,
    };
    webgrep_set_allocator(&cfg);
}

/* ============================================================================
 * File, UTF-8 Validation, Compression-Builder, & Timing Helpers
 * ========================================================================= */

typedef struct {
    uint8_t *data;
    size_t   len;
} owned_buf_t;

static owned_buf_t load_fixture(const char *corpus_root, const char *rel_path) {
    owned_buf_t empty = { NULL, 0 };
    char full_path[1024];
    int n = snprintf(full_path, sizeof(full_path), "%s/fixtures/%s", corpus_root, rel_path);
    if (n <= 0 || (size_t)n >= sizeof(full_path)) {
        fprintf(stderr, "FAIL [%s]: fixture path too long: %s/fixtures/%s\n", g_current_section, corpus_root, rel_path);
        g_sec_failed = 1;
        return empty;
    }

    FILE *fp = fopen(full_path, "rb");
    if (!fp) {
        fprintf(stderr, "FAIL [%s]: cannot open fixture '%s': %s\n", g_current_section, full_path, strerror(errno));
        g_sec_failed = 1;
        return empty;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fprintf(stderr, "FAIL [%s]: fseek failed on '%s'\n", g_current_section, full_path);
        fclose(fp);
        g_sec_failed = 1;
        return empty;
    }
    long sz = ftell(fp);
    if (sz < 0) {
        fprintf(stderr, "FAIL [%s]: ftell failed on '%s'\n", g_current_section, full_path);
        fclose(fp);
        g_sec_failed = 1;
        return empty;
    }
    rewind(fp);

    size_t ulen = (size_t)sz;
    uint8_t *buf = (uint8_t *)malloc(ulen > 0 ? ulen : 1);
    if (!buf) {
        fprintf(stderr, "FAIL [%s]: OOM allocating %zu bytes for '%s'\n", g_current_section, ulen, full_path);
        fclose(fp);
        g_sec_failed = 1;
        return empty;
    }
    if (ulen > 0) {
        size_t got = fread(buf, 1, ulen, fp);
        if (got != ulen) {
            fprintf(stderr, "FAIL [%s]: short read on '%s' (%zu/%zu)\n", g_current_section, full_path, got, ulen);
            free(buf);
            fclose(fp);
            g_sec_failed = 1;
            return empty;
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
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        g_sec_failed = 1;
        return 0;
    }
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

/* Strict RFC 3629 UTF-8 validator */
static int is_valid_utf8(const uint8_t *s, size_t len) {
    size_t i = 0;
    while (i < len) {
        uint8_t b0 = s[i];
        if (b0 < 0x80u) {
            i += 1;
        } else if (b0 >= 0xC2u && b0 <= 0xDFu) {
            if (i + 1 >= len) return 0;
            uint8_t b1 = s[i + 1];
            if ((b1 & 0xC0u) != 0x80u) return 0;
            i += 2;
        } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
            if (i + 2 >= len) return 0;
            uint8_t b1 = s[i + 1];
            uint8_t b2 = s[i + 2];
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) return 0;
            if (b0 == 0xE0u && b1 < 0xA0u) return 0; /* overlong */
            if (b0 == 0xEDu && b1 >= 0xA0u) return 0; /* surrogate */
            i += 3;
        } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
            if (i + 3 >= len) return 0;
            uint8_t b1 = s[i + 1];
            uint8_t b2 = s[i + 2];
            uint8_t b3 = s[i + 3];
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) return 0;
            if (b0 == 0xF0u && b1 < 0x90u) return 0; /* overlong */
            if (b0 == 0xF4u && b1 >= 0x90u) return 0; /* > U+10FFFF */
            i += 4;
        } else {
            return 0;
        }
    }
    return 1;
}

/* Builds a valid RFC 1951 raw stored-block Deflate stream (payload len <= 65535). */
static owned_buf_t build_raw_deflate_stored(const uint8_t *payload, size_t len) {
    owned_buf_t empty = { NULL, 0 };
    CHECK_RET(len <= 65535u, empty);
    size_t total = 5u + len;
    uint8_t *buf = (uint8_t *)malloc(total);
    CHECK_RET(buf != NULL, empty);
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
    owned_buf_t empty = { NULL, 0 };
    CHECK_RET(len <= 65535u, empty);
    size_t total = 2u + 5u + len + 4u;
    uint8_t *buf = (uint8_t *)malloc(total);
    CHECK_RET(buf != NULL, empty);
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
    owned_buf_t empty = { NULL, 0 };
    CHECK_RET(n1 > 0 && n1 <= 255u, empty);
    CHECK_RET(n2 > 0 && n2 <= 255u, empty);
    size_t f1_len = 9u + n1;
    size_t f2_len = 9u + n2;
    size_t st_len = 8u + 16u + 9u;
    size_t total = f1_len + f2_len + st_len;

    uint8_t *buf = (uint8_t *)malloc(total);
    CHECK_RET(buf != NULL, empty);
    size_t pos = 0;

    /* Frame 1 */
    put_u32_le(buf + pos, 0xFD2FB528u); pos += 4;
    buf[pos++] = 0x20u;
    buf[pos++] = (uint8_t)n1;
    uint32_t bh1 = ((uint32_t)n1 << 3) | 1u;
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
    put_u32_le(buf + pos, 25u);         pos += 4;
    put_u32_le(buf + pos, (uint32_t)f1_len); pos += 4;
    put_u32_le(buf + pos, (uint32_t)n1);     pos += 4;
    put_u32_le(buf + pos, (uint32_t)f2_len); pos += 4;
    put_u32_le(buf + pos, (uint32_t)n2);     pos += 4;
    put_u32_le(buf + pos, 2u);               pos += 4;
    buf[pos++] = 0x00u;
    put_u32_le(buf + pos, 0x8F92EAB1u);      pos += 4;

    if (pos != total) {
        free(buf);
        CHECK_RET(pos == total, empty);
    }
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
    uint64_t recorded_offsets[16];
    size_t   recorded_offsets_len;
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
    if (st->recorded_offsets_len < 16) {
        st->recorded_offsets[st->recorded_offsets_len++] = ev->byte_offset;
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

/* Virtual >4 GiB RandomAccess source: 5 GiB + 128 KiB total, 0 disk, <4 KiB RAM */
typedef struct {
    uint64_t       total_size;
    uint64_t       window_base;
    const uint8_t *window_data;
    size_t         window_len;
} virtual_5gib_ctx_t;

static int virtual_5gib_read_at_cb(uint64_t offset, uint8_t *buf, size_t cap, size_t *out_n, void *userdata) {
    const virtual_5gib_ctx_t *v = (const virtual_5gib_ctx_t *)userdata;
    if (!v || !out_n) return -1;
    if (offset >= v->total_size || cap == 0) {
        *out_n = 0;
        return 0;
    }
    uint64_t avail = v->total_size - offset;
    size_t n = (avail < (uint64_t)cap) ? (size_t)avail : cap;
    uint64_t win_end = v->window_base + (uint64_t)v->window_len;
    for (size_t i = 0; i < n; ++i) {
        uint64_t pos = offset + (uint64_t)i;
        if (pos >= v->window_base && pos < win_end) {
            buf[i] = v->window_data[pos - v->window_base];
        } else {
            buf[i] = ((pos & 63ULL) == 63ULL) ? (uint8_t)'\n' : (uint8_t)' ';
        }
    }
    *out_n = n;
    return 0;
}

typedef struct {
    uint64_t total_seen;
    uint64_t page_seen;
    uint64_t page_limit;
    uint64_t skip_after;
    uint64_t skip_target;
    uint64_t stop_after;
    int      skip_issued;
    uint64_t post_skip_seen;
    uint64_t first_post_skip_offset;
    int      post_skip_offset_violation;
} flow_ctx_t;

static void on_flow_line(const webgrep_line_event_t *ev, void *userdata, webgrep_flow_t *out_flow) {
    flow_ctx_t *ctx = (flow_ctx_t *)userdata;
    if (ctx->skip_issued) {
        if (ctx->post_skip_seen == 0) {
            ctx->first_post_skip_offset = ev->byte_offset;
        }
        if (ev->byte_offset < ctx->skip_target) {
            ctx->post_skip_offset_violation = 1;
        }
        ctx->post_skip_seen++;
    }
    ctx->total_seen++;
    ctx->page_seen++;
    if (ctx->stop_after > 0 && ctx->total_seen >= ctx->stop_after) {
        out_flow->action = WEBGREP_FLOW_STOP;
    } else if (ctx->page_limit > 0 && ctx->page_seen >= ctx->page_limit) {
        out_flow->action = WEBGREP_FLOW_PAUSE;
    } else if (ctx->skip_after > 0 && ctx->total_seen == ctx->skip_after) {
        out_flow->action = WEBGREP_FLOW_SKIP_TO;
        out_flow->skip_to_offset = ctx->skip_target;
        ctx->skip_issued = 1;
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
    int         bad_ptr;
} line_filter_ctx_t;

static bool reject_substr_line_filter(void *user_data, const webgrep_line_filter_candidate_t *cand) {
    line_filter_ctx_t *ctx = (line_filter_ctx_t *)user_data;
    if (!ctx || !cand) return true;
    ctx->calls++;
    if (!cand->bytes_ptr || !cand->raw_bytes_ptr) {
        ctx->bad_ptr = 1;
        return false;
    }
    if (ctx->reject_substr &&
        bytes_contains(cand->bytes_ptr, cand->bytes_len, ctx->reject_substr, strlen(ctx->reject_substr))) {
        ctx->rejected++;
        return false;
    }
    return true;
}

/* Helper used in test_09 to find the exact byte offset of the Nth matching line (1-based) */
typedef struct {
    uint64_t target_idx;
    uint64_t count;
    uint64_t found_offset;
    int      found;
} nth_offset_ctx_t;

static int on_nth_offset_line(const webgrep_line_event_t *ev, void *userdata) {
    nth_offset_ctx_t *ctx = (nth_offset_ctx_t *)userdata;
    if (ev->is_context) return 0;
    ctx->count++;
    if (ctx->count == ctx->target_idx) {
        ctx->found_offset = ev->byte_offset;
        ctx->found = 1;
        return 1;
    }
    return 0;
}

/* ============================================================================
 * Test Sections (17 Functional Sections + 1 Gated --bench Section, 60/60 API)
 * ========================================================================= */

static void test_01_version_defaults_and_null_safety(const char *root) {
    (void)root;
    const char *ver = webgrep_version();
    CHECK(ver != NULL);
    CHECK(strcmp(ver, "0.10.3") == 0);
    CHECK(strcmp(ver, WEBGREP_VERSION_STRING) == 0);

    /* Status alias runtime verification */
    CHECK_EQ_INT(WEBGREP_ERR_INVALID_ARGUMENT, WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(WEBGREP_ERR_OOM, WEBGREP_ERR_OUT_OF_MEMORY);
    CHECK_EQ_INT(WEBGREP_ERR_REGEX_SYNTAX, WEBGREP_ERR_SYNTAX);
    CHECK_EQ_INT(WEBGREP_ERR_REGEX_TOO_LARGE, WEBGREP_ERR_TOO_LARGE);
    CHECK_EQ_INT(WEBGREP_ERR_PATTERN_TOO_LARGE, WEBGREP_ERR_TOO_LARGE);
    CHECK_EQ_INT(WEBGREP_ERR_LIMIT_EXCEEDED, WEBGREP_ERR_BUDGET_EXCEEDED);
    CHECK_EQ_INT(WEBGREP_ERR_BUDGET, WEBGREP_ERR_BUDGET_EXCEEDED);
    CHECK_EQ_INT(WEBGREP_ERR_READ_FAILED, WEBGREP_ERR_IO);
    CHECK_EQ_INT(WEBGREP_ERR_ARCHIVE_INVALID, WEBGREP_ERR_CORRUPT_ARCHIVE);
    CHECK_EQ_INT(WEBGREP_ERR_ARCHIVE_CORRUPT, WEBGREP_ERR_CORRUPT_ARCHIVE);
    CHECK_EQ_INT(WEBGREP_ERR_ARCHIVE, WEBGREP_ERR_CORRUPT_ARCHIVE);
    CHECK_EQ_INT(WEBGREP_ERR_PATH_TRAVERSAL, -9);
    CHECK_EQ_INT(WEBGREP_ERR_UNSUPPORTED_FORMAT, -10);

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

    /* Function #60: webgrep_set_allocator(NULL) restores default allocator cleanly */
    size_t allocs_before_null = atomic_load_explicit(&g_track.total_allocs, memory_order_acquire);
    webgrep_set_allocator(NULL);
    {
        webgrep_matcher_t *dm = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"alpha_[0-9]+", 12, NULL, NULL, &dm), WEBGREP_OK);
        CHECK(dm != NULL);
        webgrep_summary_t dsum = {0};
        CHECK_EQ_INT(webgrep_search_slice(dm, (const uint8_t *)"alpha_42\n", 9, NULL, NULL, NULL, &dsum), WEBGREP_OK);
        CHECK_EQ_U64(dsum.matches, 1);
        webgrep_matcher_free(dm);
    }
    size_t allocs_after_null = atomic_load_explicit(&g_track.total_allocs, memory_order_acquire);
    CHECK_EQ_U64(allocs_after_null, allocs_before_null);

    /* Partial struct (NULL callbacks) also restores default allocator safely */
    webgrep_allocator_t partial = { .alloc = NULL, .free = NULL, .ctx = NULL };
    webgrep_set_allocator(&partial);
    {
        webgrep_scratch_t *sc = webgrep_scratch_new();
        CHECK(sc != NULL);
        webgrep_scratch_free(sc);
    }
    CHECK_EQ_U64(atomic_load_explicit(&g_track.total_allocs, memory_order_acquire), allocs_before_null);

    /* Reinstall TrackingAllocator and verify allocations are intercepted again */
    install_tracking_allocator();
    {
        webgrep_matcher_t *tm = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"tracked", 7, NULL, &tm), WEBGREP_OK);
        CHECK(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire) > 0);
        webgrep_matcher_free(tm);
    }
    CHECK(atomic_load_explicit(&g_track.total_allocs, memory_order_acquire) > allocs_before_null);
    CHECK_EQ_U64(atomic_load_explicit(&g_track.live_bytes, memory_order_acquire), 0);
    CHECK_EQ_U64(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire), 0);
}

static void test_02_literal_multi_regex_set_exact(const char *root) {
    owned_buf_t sample = load_fixture(root, "compressed/sample.txt");
    owned_buf_t fp_trap = load_fixture(root, "adversarial/prefilter_fp_trap.txt");
    owned_buf_t ml_blocks = load_fixture(root, "adversarial/multiline_blocks.txt");
    owned_buf_t redos = load_fixture(root, "adversarial/redos_traps.txt");
    owned_buf_t redos_ext = load_fixture(root, "adversarial/redos_extended.txt");
    if (g_sec_failed) goto cleanup;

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
        CHECK_EQ_U64(sum_multi.matches, 5); /* 3 + 2 exact from expected_counts.json */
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

    /* 4. ReDoS linear-time verification & EXACT positive match counts (expected_counts.json v1.2.0) */
    {
        const struct {
            const char *pattern;
            uint64_t    traps_lines;
            uint64_t    traps_matches;
            uint64_t    ext_lines;
            uint64_t    ext_matches;
        } redos_cases[] = {
            { "(a+)+b",  2,   2,  2, 21 },
            { "(a|aa)+b", 2,  2,  2, 21 },
            { "a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?aaaaaaaaaaaaaaaaaaaa", 9, 124, 4, 55 },
            { "\\s+\\s+\\s+!$", 0, 0, 0, 0 },
        };

        for (size_t i = 0; i < sizeof(redos_cases) / sizeof(redos_cases[0]); ++i) {
            webgrep_compile_diag_t diag;
            memset(&diag, 0, sizeof(diag));
            webgrep_matcher_t *re = NULL;
            CHECK_EQ_INT(webgrep_matcher_compile_regex(
                (const uint8_t *)redos_cases[i].pattern, strlen(redos_cases[i].pattern), NULL, &diag, &re), WEBGREP_OK);

            uint64_t t0 = monotonic_ns();
            webgrep_summary_t sum_t = {0}, sum_e = {0};
            CHECK_EQ_INT(webgrep_search_slice(re, redos.data, redos.len, &cfg, NULL, NULL, &sum_t), WEBGREP_OK);
            CHECK_EQ_INT(webgrep_search_slice(re, redos_ext.data, redos_ext.len, &cfg, NULL, NULL, &sum_e), WEBGREP_OK);
            uint64_t elapsed_ms = (monotonic_ns() - t0) / 1000000ULL;
            CHECK(elapsed_ms < 2000ULL);
            CHECK_EQ_U64(sum_t.matched_lines, redos_cases[i].traps_lines);
            CHECK_EQ_U64(sum_t.matches, redos_cases[i].traps_matches);
            CHECK_EQ_U64(sum_e.matched_lines, redos_cases[i].ext_lines);
            CHECK_EQ_U64(sum_e.matches, redos_cases[i].ext_matches);
            webgrep_matcher_free(re);
        }

        webgrep_matcher_t *sent_m = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"REDOS_SENTINEL_MATCH", 20, NULL, &sent_m), WEBGREP_OK);
        webgrep_summary_t sum_sent = {0};
        CHECK_EQ_INT(webgrep_search_slice(sent_m, redos.data, redos.len, &cfg, NULL, NULL, &sum_sent), WEBGREP_OK);
        CHECK_EQ_U64(sum_sent.matches, 1);
        webgrep_matcher_free(sent_m);
    }

    webgrep_scratch_free(scratch);
cleanup:
    free_buf(&sample);
    free_buf(&fp_trap);
    free_buf(&ml_blocks);
    free_buf(&redos);
    free_buf(&redos_ext);
}

static void test_03_whole_word_and_utf8_exact(const char *root) {
    owned_buf_t utf8 = load_fixture(root, "encodings/utf8_multilingual.txt");
    if (g_sec_failed) goto cleanup;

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

    webgrep_summary_t fix_uni = {0}, fix_asc = {0};
    CHECK_EQ_INT(webgrep_search_slice(m_caf, utf8.data, utf8.len, &cfg_uni, NULL, NULL, &fix_uni), WEBGREP_OK);
    CHECK_EQ_INT(webgrep_search_slice(m_caf, utf8.data, utf8.len, &cfg_asc, NULL, NULL, &fix_asc), WEBGREP_OK);
    CHECK_EQ_U64(fix_uni.matches, 0);
    CHECK_EQ_U64(fix_asc.matches, 4);

    const struct { const char *needle; uint64_t expected; } tokens[] = {
        { "SHERLOCK_UTF8_NEEDLE", 2 },
        { "Kelvin",               3 },
        { "caf\xC3\xA9",          4 },
        { "stra\xC3\x9F" "e",     2 },
        { "\xE4\xB8\xAD\xE6\x96\x87\xE6\xA3\x80\xE7\xB4\xA2\xE6\xB5\x8B\xE8\xAF\x95", 3 },
        { "\xF0\x9F\x94\x8D",     2 },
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
cleanup:
    free_buf(&utf8);
}

static void test_04_all_17_encodings_and_charsets(const char *root) {
    owned_buf_t f_gbk = load_fixture(root, "encodings/gbk_sample.txt");
    owned_buf_t f_u16le = load_fixture(root, "encodings/utf16le_bom.txt");
    owned_buf_t f_u16be = load_fixture(root, "encodings/utf16be_bom.txt");
    owned_buf_t f_lat1 = load_fixture(root, "encodings/latin1_sample.txt");
    owned_buf_t f_mal = load_fixture(root, "encodings/malformed_utf8.bin");
    if (g_sec_failed) goto cleanup;

    /* 1. Exact transcoded triplet parity */
    const struct { const char *needle; uint64_t expected; } triplet_toks[] = {
        { "EngineStatus", 5 },
        { "req-100",      9 },
        { "\xE6\xA3\x80\xE7\xB4\xA2\xE5\xBC\x95\xE6\x93\x8E", 4 },
        { "\xE9\xAB\x98\xE9\x80\x9F\xE6\xA4\x9C\xE7\xB4\xA2", 1 },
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

        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_AUTO;
        cfg.charset_ptr = "text/plain; charset=gbk";
        cfg.charset_len = strlen(cfg.charset_ptr);
        CHECK_EQ_INT(webgrep_search_slice(mt, f_gbk.data, f_gbk.len, &cfg, NULL, NULL, &s_hdr), WEBGREP_OK);
        CHECK_EQ_U64(s_hdr.matches, triplet_toks[i].expected);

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

    /* 3. All remaining 10 webgrep_encoding_t modes + HTTP charset_ptr resolution */
    {
        const uint8_t doc_u8bom[] = { 0xEF, 0xBB, 0xBF, 'B', 'O', 'M', '_', 'O', 'K', '\n' };
        webgrep_matcher_t *m_bom = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"^BOM_OK$", 8, NULL, NULL, &m_bom), WEBGREP_OK);
        webgrep_config_t cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_UTF8;
        webgrep_summary_t s = {0};
        CHECK_EQ_INT(webgrep_search_slice(m_bom, doc_u8bom, sizeof(doc_u8bom), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
        webgrep_matcher_free(m_bom);

        const uint8_t doc_w1252[] = { 'p', 'r', 'i', 'c', 'e', '=', 0x80, '9', '9', '\n' };
        const uint8_t pat_euro[] = { 0xE2, 0x82, 0xAC, '9', '9' };
        webgrep_matcher_t *m_euro = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal(pat_euro, sizeof(pat_euro), NULL, &m_euro), WEBGREP_OK);
        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_WINDOWS1252;
        CHECK_EQ_INT(webgrep_search_slice(m_euro, doc_w1252, sizeof(doc_w1252), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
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
        cfg.encoding = WEBGREP_ENCODING_AUTO;
        CHECK_EQ_INT(webgrep_search_slice(m_ok, doc_u32le, sizeof(doc_u32le), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);
        CHECK_EQ_INT(webgrep_search_slice(m_ok, doc_u32be, sizeof(doc_u32be), &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matched_lines, 1);

        webgrep_matcher_t *m_han = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"\xE6\xA3\x80\xE7\xB4\xA2\xE5\xBC\x95\xE6\x93\x8E", 12, NULL, &m_han), WEBGREP_OK);
        cfg = webgrep_config_default();
        cfg.encoding = WEBGREP_ENCODING_DETECT;
        CHECK_EQ_INT(webgrep_search_slice(m_han, f_gbk.data, f_gbk.len, &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_U64(s.matches, 4);

        webgrep_matcher_free(m_han);
        webgrep_matcher_free(m_ok);
    }

    /* 4. Extended Tier 0 encoding fixtures */
    {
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
            if (g_sec_failed) {
                webgrep_matcher_free(m_es);
                webgrep_matcher_free(m_cjk);
                goto cleanup;
            }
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
            if (g_sec_failed) goto cleanup;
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

cleanup:
    free_buf(&f_gbk);
    free_buf(&f_u16le);
    free_buf(&f_u16be);
    free_buf(&f_lat1);
    free_buf(&f_mal);
}

static void test_05_all_10_compressions_and_streaming_17b(const char *root) {
    owned_buf_t plain = load_fixture(root, "compressed/sample.txt");
    owned_buf_t crlf = load_fixture(root, "boundaries/crlf_mixed.txt");
    if (g_sec_failed) goto cleanup;

    webgrep_matcher_t *m_alpha = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"COMPRESS_NEEDLE_ALPHA", 21, NULL, &m_alpha), WEBGREP_OK);

    webgrep_summary_t s_plain = {0}, s_reader = {0};
    CHECK_EQ_INT(webgrep_search_slice(m_alpha, plain.data, plain.len, NULL, NULL, NULL, &s_plain), WEBGREP_OK);
    CHECK_EQ_U64(s_plain.matches, 5);

    chunk_reader_t r_plain = { plain.data, plain.len, 0, 17 };
    CHECK_EQ_INT(webgrep_search_reader(m_alpha, chunk_read_cb, &r_plain, NULL, NULL, NULL, &s_reader), WEBGREP_OK);
    CHECK_EQ_U64(s_reader.matches, 5);
    CHECK_EQ_U64(s_reader.matched_lines, s_plain.matched_lines);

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
        if (g_sec_failed) {
            webgrep_matcher_free(m_alpha);
            goto cleanup;
        }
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
        if (g_sec_failed) {
            free_buf(&zbuf);
            free_buf(&dbuf);
            webgrep_matcher_free(m_alpha);
            goto cleanup;
        }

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

    /* BROTLI (RFC 7932 q6 vector) */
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

    /* CRLF mixed fixture exact counts */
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
cleanup:
    free_buf(&plain);
    free_buf(&crlf);
}

static void test_06_archives_formats_nested_and_filter(const char *root) {
    webgrep_matcher_t *re_m = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"[A-Za-z]{5,}", 12, NULL, NULL, &re_m), WEBGREP_OK);

    owned_buf_t tar = load_fixture(root, "compressed/archive.tar");
    if (g_sec_failed) {
        webgrep_matcher_free(re_m);
        return;
    }

    webgrep_tree_summary_t ref_ts = {0};
    line_stats_t ref_ls = {0};
    CHECK_EQ_INT(webgrep_search_archive_slice(re_m, tar.data, tar.len, NULL, on_line_stats, &ref_ls, &ref_ts), WEBGREP_OK);
    CHECK_EQ_U64(ref_ts.files_searched, 3);
    CHECK_EQ_U64(ref_ts.matched_lines, 103); /* exact from expected_counts.json v1.2.0 */
    CHECK_EQ_U64(ref_ts.matches, 566);       /* exact from expected_counts.json v1.2.0 */
    CHECK_EQ_U64(ref_ls.max_path_len, 131);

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
        if (g_sec_failed) {
            free_buf(&tar);
            webgrep_matcher_free(re_m);
            return;
        }
        webgrep_tree_config_t tc = webgrep_tree_config_default();
        tc.format = archives[i].fmt;

        webgrep_tree_summary_t ts_s = {0}, ts_r = {0};
        CHECK_EQ_INT(webgrep_search_archive_slice(re_m, abuf.data, abuf.len, &tc, NULL, NULL, &ts_s), WEBGREP_OK);
        CHECK_EQ_U64(ts_s.files_searched, 3);
        CHECK_EQ_U64(ts_s.matched_lines, 103);
        CHECK_EQ_U64(ts_s.matches, 566);

        chunk_reader_t r_a = { abuf.data, abuf.len, 0, 17 };
        CHECK_EQ_INT(webgrep_search_archive_reader(re_m, chunk_read_cb, &r_a, &tc, NULL, NULL, &ts_r), WEBGREP_OK);
        CHECK_EQ_U64(ts_r.files_searched, 3);
        CHECK_EQ_U64(ts_r.matched_lines, 103);
        CHECK_EQ_U64(ts_r.matches, 566);
        free_buf(&abuf);
    }

    /* Selective pre-decompression entry_filter */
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

    /* Nested archives (nested.zip & nested_depth3.zip) */
    {
        owned_buf_t nested = load_fixture(root, "compressed/nested.zip");
        if (g_sec_failed) {
            free_buf(&tar);
            webgrep_matcher_free(re_m);
            return;
        }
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
        if (g_sec_failed) {
            free_buf(&tar);
            webgrep_matcher_free(re_m);
            return;
        }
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
}

static void test_07_security_and_archive_limits(const char *root) {
    owned_buf_t bomb = load_fixture(root, "security/zip_bomb.gz");
    owned_buf_t zb_zst = load_fixture(root, "security/zip_bomb.zst");
    owned_buf_t zb_zip = load_fixture(root, "security/zip_bomb.zip");
    owned_buf_t slip_tar = load_fixture(root, "security/zip_slip.tar");
    owned_buf_t slip_zip = load_fixture(root, "security/zip_slip.zip");
    owned_buf_t hl_tar = load_fixture(root, "security/zip_slip_hardlink.tar");
    owned_buf_t enc_zip = load_fixture(root, "security/encrypted_entry.zip");
    owned_buf_t c_zip = load_fixture(root, "security/corrupt_truncated.zip");
    owned_buf_t c_tar = load_fixture(root, "security/corrupt_truncated.tar");
    owned_buf_t archive_tar = load_fixture(root, "compressed/archive.tar");
    if (g_sec_failed) goto cleanup;

    webgrep_matcher_t *m = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"NEEDLE", 6, NULL, &m), WEBGREP_OK);

    /* 1A. ISOLATED max_compression_ratio check (max_decode_bytes = 64 MiB >> 10 MiB bomb!) */
    {
        webgrep_config_t ratio_cfg = webgrep_config_default();
        ratio_cfg.compression = WEBGREP_COMPRESSION_GZIP;
        ratio_cfg.max_decode_bytes = 64u * 1024u * 1024u;
        ratio_cfg.max_compression_ratio = 50;

        webgrep_summary_t s1 = {0}, s2 = {0};
        CHECK_EQ_INT(webgrep_search_slice(m, bomb.data, bomb.len, &ratio_cfg, NULL, NULL, &s1), WEBGREP_ERR_BUDGET_EXCEEDED);
        CHECK_EQ_INT(s1.limit_hit, WEBGREP_LIMIT_DECOMPRESSED_BYTES);

        chunk_reader_t r_bomb = { bomb.data, bomb.len, 0, 17 };
        CHECK_EQ_INT(webgrep_search_reader(m, chunk_read_cb, &r_bomb, &ratio_cfg, NULL, NULL, &s2), WEBGREP_ERR_BUDGET_EXCEEDED);
        CHECK_EQ_INT(s2.limit_hit, WEBGREP_LIMIT_DECOMPRESSED_BYTES);

        /* Zstd bomb: isolated ratio (64 MiB byte cap, ratio=50 vs 31023x actual) */
        ratio_cfg.compression = WEBGREP_COMPRESSION_ZSTD;
        webgrep_summary_t sz = {0};
        CHECK_EQ_INT(webgrep_search_slice(m, zb_zst.data, zb_zst.len, &ratio_cfg, NULL, NULL, &sz), WEBGREP_ERR_BUDGET_EXCEEDED);
        CHECK_EQ_INT(sz.limit_hit, WEBGREP_LIMIT_DECOMPRESSED_BYTES);

        /* Moderate-ratio RFC 1952 Gzip vector (29 B -> 1032 B, ratio = 35.6x):
         * ratio=5 trips budget, ratio=100 succeeds -> proves ratio check itself is enforced! */
        static const uint8_t mod_gz[] = {
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff,
            0x73, 0x74, 0x1c, 0x05, 0xa3, 0x60, 0x14, 0x8c, 0x74, 0x00,
            0x00, 0xdb, 0xbc, 0x2d, 0x49, 0x08, 0x04, 0x00, 0x00
        };
        ratio_cfg.compression = WEBGREP_COMPRESSION_GZIP;
        ratio_cfg.max_decode_bytes = 64u * 1024u * 1024u;
        ratio_cfg.max_compression_ratio = 5;
        webgrep_summary_t sm1 = {0}, sm2 = {0};
        CHECK_EQ_INT(webgrep_search_slice(m, mod_gz, sizeof(mod_gz), &ratio_cfg, NULL, NULL, &sm1), WEBGREP_ERR_BUDGET_EXCEEDED);
        CHECK_EQ_INT(sm1.limit_hit, WEBGREP_LIMIT_DECOMPRESSED_BYTES);

        ratio_cfg.max_compression_ratio = 100;
        CHECK_EQ_INT(webgrep_search_slice(m, mod_gz, sizeof(mod_gz), &ratio_cfg, NULL, NULL, &sm2), WEBGREP_OK);
        CHECK_EQ_INT(sm2.limit_hit, WEBGREP_LIMIT_NONE);
    }

    /* 1B. ISOLATED max_decode_bytes check (max_compression_ratio = UINT64_MAX disabled!) */
    {
        webgrep_config_t bytes_cfg = webgrep_config_default();
        bytes_cfg.compression = WEBGREP_COMPRESSION_GZIP;
        bytes_cfg.max_compression_ratio = UINT64_MAX;
        bytes_cfg.max_decode_bytes = 256u * 1024u;

        webgrep_summary_t s1 = {0}, s2 = {0};
        CHECK_EQ_INT(webgrep_search_slice(m, bomb.data, bomb.len, &bytes_cfg, NULL, NULL, &s1), WEBGREP_ERR_BUDGET_EXCEEDED);
        CHECK_EQ_INT(s1.limit_hit, WEBGREP_LIMIT_DECOMPRESSED_BYTES);

        bytes_cfg.compression = WEBGREP_COMPRESSION_ZSTD;
        CHECK_EQ_INT(webgrep_search_slice(m, zb_zst.data, zb_zst.len, &bytes_cfg, NULL, NULL, &s2), WEBGREP_ERR_BUDGET_EXCEEDED);
        CHECK_EQ_INT(s2.limit_hit, WEBGREP_LIMIT_DECOMPRESSED_BYTES);
    }

    /* 2. Distinct negative status codes:
     *    PATH_TRAVERSAL (-9) vs CORRUPT_ARCHIVE (-7) vs UNSUPPORTED_FORMAT (-10) */
    {
        webgrep_tree_summary_t tsum = {0};

        /* Zip-Slip TAR, ZIP, & hardlink TAR -> WEBGREP_ERR_PATH_TRAVERSAL (-9) */
        CHECK_EQ_INT(webgrep_search_archive_slice(m, slip_tar.data, slip_tar.len, NULL, NULL, NULL, &tsum),
                     WEBGREP_ERR_PATH_TRAVERSAL);
        chunk_reader_t r_slip_tar = { slip_tar.data, slip_tar.len, 0, 17 };
        CHECK_EQ_INT(webgrep_search_archive_reader(m, chunk_read_cb, &r_slip_tar, NULL, NULL, NULL, &tsum),
                     WEBGREP_ERR_PATH_TRAVERSAL);
        CHECK_EQ_INT(webgrep_search_archive_slice(m, slip_zip.data, slip_zip.len, NULL, NULL, NULL, &tsum),
                     WEBGREP_ERR_PATH_TRAVERSAL);
        CHECK_EQ_INT(webgrep_search_archive_slice(m, hl_tar.data, hl_tar.len, NULL, NULL, NULL, &tsum),
                     WEBGREP_ERR_PATH_TRAVERSAL);

        /* Corrupt archives -> WEBGREP_ERR_CORRUPT_ARCHIVE (-7) */
        CHECK_EQ_INT(webgrep_search_archive_slice(m, c_zip.data, c_zip.len, NULL, NULL, NULL, &tsum),
                     WEBGREP_ERR_CORRUPT_ARCHIVE);
        CHECK_EQ_INT(webgrep_search_archive_slice(m, c_tar.data, c_tar.len, NULL, NULL, NULL, &tsum),
                     WEBGREP_ERR_CORRUPT_ARCHIVE);

        /* Encrypted/WinZip-AES ZIP -> WEBGREP_ERR_UNSUPPORTED_FORMAT (-10) */
        CHECK_EQ_INT(webgrep_search_archive_slice(m, enc_zip.data, enc_zip.len, NULL, NULL, NULL, &tsum),
                     WEBGREP_ERR_UNSUPPORTED_FORMAT);
        chunk_reader_t r_enc_zip = { enc_zip.data, enc_zip.len, 0, 17 };
        CHECK_EQ_INT(webgrep_search_archive_reader(m, chunk_read_cb, &r_enc_zip, NULL, NULL, NULL, &tsum),
                     WEBGREP_ERR_UNSUPPORTED_FORMAT);
    }

    /* 3. WEBGREP_ERR_ARCHIVE_LIMIT via max_entries, max_total_bytes, & zip_bomb.zip */
    {
        webgrep_tree_summary_t tsum = {0};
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

        /* Isolated ratio on zip_bomb.zip (max_entry_bytes = 64 MiB, ratio = 50) */
        webgrep_tree_config_t ztc_ratio = webgrep_tree_config_default();
        ztc_ratio.max_compression_ratio = 50;
        ztc_ratio.max_entry_bytes = 64u * 1024u * 1024u;
        ztc_ratio.max_total_bytes = 64u * 1024u * 1024u;
        CHECK_EQ_INT(webgrep_search_archive_slice(m, zb_zip.data, zb_zip.len, &ztc_ratio, NULL, NULL, &tsum),
                     WEBGREP_ERR_ARCHIVE_LIMIT);

        /* Isolated byte cap on zip_bomb.zip (ratio disabled = UINT64_MAX, max_entry_bytes = 256 KiB) */
        webgrep_tree_config_t ztc_bytes = webgrep_tree_config_default();
        ztc_bytes.max_compression_ratio = UINT64_MAX;
        ztc_bytes.max_entry_bytes = 256u * 1024u;
        CHECK_EQ_INT(webgrep_search_archive_slice(m, zb_zip.data, zb_zip.len, &ztc_bytes, NULL, NULL, &tsum),
                     WEBGREP_ERR_ARCHIVE_LIMIT);
    }

    /* 4. Corrupt truncated streams across all 7 codecs (incl. v1.2.0 .br & .zlib) + many_entries.tar */
    {
        const struct { const char *rel; int comp; } corrupt_streams[] = {
            { "security/corrupt_truncated.gz",   WEBGREP_COMPRESSION_GZIP   },
            { "security/corrupt_truncated.zst",  WEBGREP_COMPRESSION_ZSTD   },
            { "security/corrupt_truncated.xz",   WEBGREP_COMPRESSION_XZ     },
            { "security/corrupt_truncated.bz2",  WEBGREP_COMPRESSION_BZIP2  },
            { "security/corrupt_truncated.lz4",  WEBGREP_COMPRESSION_LZ4    },
            { "security/corrupt_truncated.br",   WEBGREP_COMPRESSION_BROTLI },
            { "security/corrupt_truncated.zlib", WEBGREP_COMPRESSION_ZLIB   },
        };
        for (size_t i = 0; i < sizeof(corrupt_streams) / sizeof(corrupt_streams[0]); ++i) {
            owned_buf_t cb = load_fixture(root, corrupt_streams[i].rel);
            if (g_sec_failed) {
                webgrep_matcher_free(m);
                goto cleanup;
            }
            webgrep_config_t cg_cfg = webgrep_config_default();
            cg_cfg.compression = corrupt_streams[i].comp;
            chunk_reader_t r_c = { cb.data, cb.len, 0, 17 };
            webgrep_summary_t csum = {0};
            CHECK_EQ_INT(webgrep_search_reader(m, chunk_read_cb, &r_c, &cg_cfg, NULL, NULL, &csum), WEBGREP_ERR_IO);
            free_buf(&cb);
        }

        owned_buf_t many = load_fixture(root, "security/many_entries.tar");
        if (g_sec_failed) {
            webgrep_matcher_free(m);
            goto cleanup;
        }
        webgrep_matcher_t *m_many = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"MANY_ENTRY_NEEDLE", 17, NULL, &m_many), WEBGREP_OK);
        webgrep_tree_summary_t tsum = {0};
        CHECK_EQ_INT(webgrep_search_archive_slice(m_many, many.data, many.len, NULL, NULL, NULL, &tsum), WEBGREP_OK);
        CHECK_EQ_U64(tsum.files_searched, 250);
        CHECK_EQ_U64(tsum.matches, 250);
        webgrep_tree_config_t lim100 = webgrep_tree_config_default();
        lim100.max_entries = 100;
        CHECK_EQ_INT(webgrep_search_archive_slice(m_many, many.data, many.len, &lim100, NULL, NULL, &tsum),
                     WEBGREP_ERR_ARCHIVE_LIMIT);
        webgrep_matcher_free(m_many);
        free_buf(&many);
    }

    webgrep_matcher_free(m);
cleanup:
    free_buf(&bomb);
    free_buf(&zb_zst);
    free_buf(&zb_zip);
    free_buf(&slip_tar);
    free_buf(&slip_zip);
    free_buf(&hl_tar);
    free_buf(&enc_zip);
    free_buf(&c_zip);
    free_buf(&c_tar);
    free_buf(&archive_tar);
}

static void test_08_seekable_zstd_and_gzip_index(const char *root) {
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
        if (g_sec_failed) {
            free(joined);
            free_buf(&sz);
            return;
        }
        chunk_reader_t ra = { sz.data, sz.len, 0, 0 };

        webgrep_zstd_seek_table_t *tbl = NULL;
        CHECK_EQ_INT(webgrep_zstd_seek_table_parse(slice_read_at_cb, &ra, (uint64_t)sz.len, &tbl), WEBGREP_OK);
        CHECK(tbl != NULL);
        CHECK_EQ_U64(webgrep_zstd_seek_table_uncompressed_size(tbl), (uint64_t)total_plain);

        uint8_t out[64];
        size_t got = 0;
        uint64_t off = (uint64_t)(n1 - 8);
        CHECK_EQ_INT(webgrep_zstd_seek_table_read_at(
            tbl, slice_read_at_cb, &ra, (uint64_t)sz.len, off, out, 20, 0, &got), WEBGREP_OK);
        CHECK_EQ_U64(got, 20);
        CHECK(memcmp(out, joined + off, 20) == 0);

        uint8_t full[128];
        CHECK_EQ_INT(webgrep_zstd_seek_table_read_at(
            tbl, slice_read_at_cb, &ra, (uint64_t)sz.len, 0, full, sizeof(full), 100, &got), WEBGREP_OK);
        CHECK_EQ_U64(got, total_plain);
        CHECK(memcmp(full, joined, total_plain) == 0);

        CHECK_EQ_INT(webgrep_zstd_seek_table_read_at(
            tbl, slice_read_at_cb, &ra, (uint64_t)sz.len, (uint64_t)total_plain, out, 16, 0, &got), WEBGREP_OK);
        CHECK_EQ_U64(got, 0);

        CHECK_EQ_INT(webgrep_zstd_seek_table_read_at(
            tbl, fail_read_at_cb, NULL, (uint64_t)sz.len, 0, out, 16, 0, &got), WEBGREP_ERR_IO);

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

        owned_buf_t plain = load_fixture(root, "compressed/sample.txt");
        owned_buf_t seek_zst = load_fixture(root, "compressed/sample_seekable.txt.zst");
        if (g_sec_failed) {
            free_buf(&plain);
            free_buf(&seek_zst);
            return;
        }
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

    /* --- Part B: Indexed Gzip (#47-#52) --- */
    {
        owned_buf_t plain = load_fixture(root, "compressed/sample.txt");
        owned_buf_t mm_gz = load_fixture(root, "compressed/sample_multimember.txt.gz");
        if (g_sec_failed) {
            free_buf(&plain);
            free_buf(&mm_gz);
            return;
        }

        chunk_reader_t stream_r = { mm_gz.data, mm_gz.len, 0, 17 };
        webgrep_gzip_index_t *idx = NULL;
        CHECK_EQ_INT(webgrep_gzip_index_build(chunk_read_cb, &stream_r, 4096, &idx), WEBGREP_OK);
        CHECK(idx != NULL);
        CHECK_EQ_U64(webgrep_gzip_index_uncompressed_size(idx), (uint64_t)plain.len);

        size_t need = 0;
        CHECK_EQ_INT(webgrep_gzip_index_serialize(idx, NULL, 0, &need), WEBGREP_OK);
        CHECK(need > 16);

        uint8_t *ser = (uint8_t *)malloc(need);
        CHECK(ser != NULL);
        size_t reported = 0;
        CHECK_EQ_INT(webgrep_gzip_index_serialize(idx, ser, need - 1, &reported), WEBGREP_ERR_TOO_LARGE);
        CHECK_EQ_U64(reported, need);

        CHECK_EQ_INT(webgrep_gzip_index_serialize(idx, ser, need, &reported), WEBGREP_OK);
        CHECK_EQ_U64(reported, need);

        webgrep_gzip_index_t *idx2 = NULL;
        CHECK_EQ_INT(webgrep_gzip_index_deserialize(ser, reported, &idx2), WEBGREP_OK);
        CHECK(idx2 != NULL);
        CHECK_EQ_U64(webgrep_gzip_index_uncompressed_size(idx2), (uint64_t)plain.len);

        ser[reported - 1] ^= 0xFFu;
        webgrep_gzip_index_t *bad_idx = NULL;
        CHECK_EQ_INT(webgrep_gzip_index_deserialize(ser, reported, &bad_idx), WEBGREP_ERR_CORRUPT_ARCHIVE);
        CHECK(bad_idx == NULL);
        free(ser);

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

        uint8_t tiny[16];
        size_t got_eof = 99;
        CHECK_EQ_INT(webgrep_gzip_index_read_at(
            idx2, slice_read_at_cb, &ra_gz, (uint64_t)mm_gz.len, 1,
            (uint64_t)plain.len, tiny, sizeof(tiny), &got_eof), WEBGREP_OK);
        CHECK_EQ_U64(got_eof, 0);
        CHECK_EQ_INT(webgrep_gzip_index_read_at(
            idx2, fail_read_at_cb, NULL, (uint64_t)mm_gz.len, 1,
            0, tiny, sizeof(tiny), &got_eof), WEBGREP_ERR_IO);

        const uint8_t bad_gz[16] = "NOT_A_GZIP_FILE";
        chunk_reader_t bad_r = { bad_gz, sizeof(bad_gz), 0, 8 };
        CHECK_EQ_INT(webgrep_gzip_index_build(chunk_read_cb, &bad_r, 0, &bad_idx), WEBGREP_ERR_CORRUPT_ARCHIVE);
        CHECK_EQ_INT(webgrep_gzip_index_build(fail_read_cb, NULL, 0, &bad_idx), WEBGREP_ERR_IO);

        webgrep_gzip_index_free(idx);
        webgrep_gzip_index_free(idx2);
        free_buf(&plain);
        free_buf(&mm_gz);
    }
}

static void test_09_flow_pause_skip_stop_and_resume(const char *root) {
    owned_buf_t sample = load_fixture(root, "compressed/sample.txt");
    if (g_sec_failed) return;

    webgrep_matcher_t *re_m = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"[A-Za-z]{4,}", 12, NULL, NULL, &re_m), WEBGREP_OK);

    webgrep_summary_t ref_sum = {0};
    CHECK_EQ_INT(webgrep_search_slice(re_m, sample.data, sample.len, NULL, NULL, NULL, &ref_sum), WEBGREP_OK);
    CHECK_EQ_U64(ref_sum.matched_lines, 210);

    /* 1. Paginate with WEBGREP_FLOW_PAUSE every 3 matches */
    webgrep_resume_state_t *rs = webgrep_resume_state_new();
    CHECK(rs != NULL);
    CHECK_EQ_INT(webgrep_resume_state_is_paused(rs), 0);

    flow_ctx_t fctx = {0};
    fctx.page_limit = 3;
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

    /* 2. Tightened WEBGREP_FLOW_SKIP_TO: exact byte_offset >= skip_target + exact remaining count */
    nth_offset_ctx_t nth = { .target_idx = 100, .count = 0, .found_offset = 0, .found = 0 };
    CHECK_EQ_INT(webgrep_search_slice(re_m, sample.data, sample.len, NULL, on_nth_offset_line, &nth, NULL), WEBGREP_OK);
    CHECK_EQ_INT(nth.found, 1);
    CHECK(nth.found_offset > 0 && nth.found_offset < sample.len);

    webgrep_resume_state_reset(rs);
    CHECK_EQ_INT(webgrep_resume_state_is_paused(rs), 0);
    CHECK_EQ_U64(webgrep_resume_state_offset(rs), 0);

    flow_ctx_t sctx = {0};
    sctx.skip_after = 1;
    sctx.skip_target = nth.found_offset;
    webgrep_summary_t ssum = {0};
    CHECK_EQ_INT(webgrep_search_slice_flow(re_m, sample.data, sample.len, NULL, rs, on_flow_line, &sctx, &ssum), WEBGREP_OK);
    CHECK_EQ_INT(sctx.skip_issued, 1);
    CHECK_EQ_INT(sctx.post_skip_offset_violation, 0);
    CHECK(sctx.first_post_skip_offset >= sctx.skip_target);
    CHECK_EQ_U64(sctx.first_post_skip_offset, nth.found_offset);
    /* 1 line before skip (line #1) + lines #100..#210 (111 lines) = 112 exact! */
    CHECK_EQ_U64(sctx.post_skip_seen, 111);
    CHECK_EQ_U64(sctx.total_seen, 112);

    /* 3. WEBGREP_FLOW_STOP on both slice_flow and reader_flow */
    webgrep_resume_state_reset(rs);
    flow_ctx_t stctx = {0};
    stctx.stop_after = 5;
    webgrep_summary_t stsum = {0};
    CHECK_EQ_INT(webgrep_search_slice_flow(re_m, sample.data, sample.len, NULL, rs, on_flow_line, &stctx, &stsum), WEBGREP_OK);
    CHECK_EQ_U64(stctx.total_seen, 5);
    CHECK_EQ_INT(stsum.stopped, 1);
    CHECK_EQ_INT(webgrep_resume_state_is_paused(rs), 0);

    webgrep_resume_state_reset(rs);
    chunk_reader_t rf_stop = { sample.data, sample.len, 0, 17 };
    flow_ctx_t rstctx = {0};
    rstctx.stop_after = 7;
    webgrep_summary_t rstsum = {0};
    CHECK_EQ_INT(webgrep_search_reader_flow(re_m, chunk_read_cb, &rf_stop, NULL, rs, on_flow_line, &rstctx, &rstsum), WEBGREP_OK);
    CHECK_EQ_U64(rstctx.total_seen, 7);
    CHECK_EQ_INT(rstsum.stopped, 1);

    /* 4. Full webgrep_search_reader_flow with 17B chunks */
    webgrep_resume_state_reset(rs);
    chunk_reader_t rf = { sample.data, sample.len, 0, 17 };
    flow_ctx_t rctx = {0};
    webgrep_summary_t rsum = {0};
    CHECK_EQ_INT(webgrep_search_reader_flow(re_m, chunk_read_cb, &rf, NULL, rs, on_flow_line, &rctx, &rsum), WEBGREP_OK);
    CHECK_EQ_U64(rctx.total_seen, 210);

    webgrep_resume_state_free(rs);
    webgrep_matcher_free(re_m);
    free_buf(&sample);
}

static void test_10_byte_range_reverse_and_probe(const char *root) {
    owned_buf_t sample = load_fixture(root, "compressed/sample.txt");
    owned_buf_t long_lines = load_fixture(root, "boundaries/long_lines.txt");
    if (g_sec_failed) goto cleanup;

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

    /* 3. probe_line_slice & probe_line_at partition invariant + long_lines truncation */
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

    webgrep_probe_options_t small_po = webgrep_probe_options_default();
    small_po.max_line_bytes = 128;
    webgrep_line_probe_t lp_long = {0};
    CHECK_EQ_INT(webgrep_probe_line_slice(long_lines.data, long_lines.len, 32768, &small_po, &lp_long), 1);
    CHECK(lp_long.truncated_left == 1);
    CHECK(lp_long.truncated_right == 1);
    CHECK(lp_long.bytes_len <= 128);

    const char *long_markers[3] = { "LONG_START", "LONG_MID", "LONG_END" };
    for (size_t i = 0; i < 3; ++i) {
        webgrep_matcher_t *ml = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)long_markers[i], strlen(long_markers[i]), NULL, &ml), WEBGREP_OK);
        webgrep_summary_t sl = {0};
        CHECK_EQ_INT(webgrep_search_slice(ml, long_lines.data, long_lines.len, NULL, NULL, NULL, &sl), WEBGREP_OK);
        CHECK_EQ_U64(sl.matches, 3);
        webgrep_matcher_free(ml);
    }

    /* 4. >4 GiB virtual read_at (0x1_0000_0000ULL boundary) 64-bit offset fidelity */
    {
        const char *win_lines =
            "prefix filler line\n"
            "hit1 OFFSET_PAST_4GIB_MARKER alpha\n"
            "middle filler line\n"
            "hit2 OFFSET_PAST_4GIB_MARKER beta\n"
            "hit3 OFFSET_PAST_4GIB_MARKER gamma\n";
        size_t win_len = strlen(win_lines);
        const uint64_t base_off = 0x100001000ULL; /* 4 GiB + 4 KiB (aligned to 64B filler newline at base-1) */
        const uint64_t total_sz = (5ULL << 30) + 131072ULL; /* 5 GiB + 128 KiB */

        virtual_5gib_ctx_t vctx = {
            .total_size  = total_sz,
            .window_base = base_off,
            .window_data = (const uint8_t *)win_lines,
            .window_len  = win_len,
        };

        webgrep_matcher_t *m_4g = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal(
            (const uint8_t *)"OFFSET_PAST_4GIB_MARKER", 23, NULL, &m_4g), WEBGREP_OK);

        webgrep_config_t cfg_4g = webgrep_config_default();
        cfg_4g.range_align_lines = 1;
        line_stats_t st_4g = {0};
        webgrep_summary_t sum_4g = {0};

        CHECK_EQ_INT(webgrep_search_range(
            m_4g, virtual_5gib_read_at_cb, &vctx, total_sz, 1,
            base_off, base_off + (uint64_t)win_len, 1,
            &cfg_4g, on_line_stats, &st_4g, &sum_4g), WEBGREP_OK);

        CHECK_EQ_U64(sum_4g.matched_lines, 3);
        CHECK_EQ_U64(sum_4g.matches, 3);
        CHECK_EQ_U64(st_4g.recorded_offsets_len, 3);

        uint64_t exp_off0 = base_off + (uint64_t)strlen("prefix filler line\n");
        uint64_t exp_off1 = exp_off0 + (uint64_t)strlen("hit1 OFFSET_PAST_4GIB_MARKER alpha\nmiddle filler line\n");
        uint64_t exp_off2 = exp_off1 + (uint64_t)strlen("hit2 OFFSET_PAST_4GIB_MARKER beta\n");

        CHECK(st_4g.recorded_offsets[0] > 0x100000000ULL);
        CHECK_EQ_U64(st_4g.recorded_offsets[0], exp_off0);
        CHECK_EQ_U64(st_4g.recorded_offsets[1], exp_off1);
        CHECK_EQ_U64(st_4g.recorded_offsets[2], exp_off2);

        /* Probe line at 64-bit offset >4 GiB */
        uint8_t pbuf64[256];
        webgrep_line_probe_t lp64 = {0};
        CHECK_EQ_INT(webgrep_probe_line_at(
            virtual_5gib_read_at_cb, &vctx, total_sz, 1,
            exp_off1 + 5, pbuf64, sizeof(pbuf64), NULL, &lp64), 1);
        CHECK_EQ_U64(lp64.start_offset, exp_off1);
        CHECK(lp64.start_offset > 0x100000000ULL);
        CHECK(bytes_contains(lp64.bytes_ptr, lp64.bytes_len, "OFFSET_PAST_4GIB_MARKER beta", 28));

        /* Reverse search inside >4 GiB byte range */
        webgrep_config_t rev_4g_cfg = webgrep_config_default();
        rev_4g_cfg.has_byte_range = 1;
        rev_4g_cfg.has_byte_range_end = 1;
        rev_4g_cfg.byte_range_start = base_off;
        rev_4g_cfg.byte_range_end = base_off + (uint64_t)win_len;
        line_stats_t rev_4g_st = {0};
        rev_4g_st.check_descending = 1;
        rev_4g_st.descending_ok = 1;
        webgrep_summary_t rev_4g_sum = {0};
        CHECK_EQ_INT(webgrep_search_reverse_at(
            m_4g, virtual_5gib_read_at_cb, &vctx, total_sz, 1,
            &rev_4g_cfg, on_line_stats, &rev_4g_st, &rev_4g_sum), WEBGREP_OK);
        CHECK_EQ_U64(rev_4g_sum.matched_lines, 3);
        CHECK_EQ_INT(rev_4g_st.descending_ok, 1);
        CHECK_EQ_U64(rev_4g_st.recorded_offsets[0], exp_off2);
        CHECK_EQ_U64(rev_4g_st.recorded_offsets[2], exp_off0);

        webgrep_matcher_free(m_4g);
    }

    webgrep_matcher_free(re_m);
cleanup:
    free_buf(&sample);
    free_buf(&long_lines);
}

static void test_11_bloom_pull_and_cancel_basic(const char *root) {
    owned_buf_t sample = load_fixture(root, "compressed/sample.txt");
    owned_buf_t f_mal = load_fixture(root, "encodings/malformed_utf8.bin");
    if (g_sec_failed) goto cleanup;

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
    size_t rep_len = 0;
    CHECK_EQ_INT(webgrep_bloom_serialize(b1, ser, ser_len - 1, &rep_len), WEBGREP_ERR_TOO_LARGE);
    CHECK_EQ_U64(rep_len, ser_len);

    CHECK_EQ_INT(webgrep_bloom_serialize(b1, ser, ser_len, &ser_len), WEBGREP_OK);
    CHECK_EQ_INT(webgrep_bloom_deserialize(ser, ser_len, &b3), WEBGREP_OK);

    ser[ser_len - 1] ^= 0x5Au;
    webgrep_bloom_t *b_bad = NULL;
    CHECK_EQ_INT(webgrep_bloom_deserialize(ser, ser_len, &b_bad), WEBGREP_ERR_INVALID_ARG);
    CHECK(b_bad == NULL);
    free(ser);

    webgrep_bloom_config_t bcfg_diff = bcfg;
    bcfg_diff.bit_count = bcfg.bit_count * 2;
    webgrep_bloom_t *b_diff = NULL;
    CHECK_EQ_INT(webgrep_bloom_new(&bcfg_diff, &b_diff), WEBGREP_OK);
    CHECK_EQ_INT(webgrep_bloom_merge(b1, b_diff), WEBGREP_ERR_INVALID_ARG);
    webgrep_bloom_free(b_diff);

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
        CHECK(ev.text_ptr == ev.bytes_ptr); /* zero-copy on valid UTF-8 */
        CHECK(ev.matches_len >= 1);
        pull_count++;
    }
    CHECK_EQ_U64(psum.matches, 6);
    CHECK_EQ_U64(pull_count, psum.matched_lines);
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

    /* 2B. webgrep_pull_next UTF-8 contract on corpus/fixtures/encodings/malformed_utf8.bin:
     *     bytes_ptr preserves raw invalid bytes, text_ptr is 100% valid UTF-8 with U+FFFD! */
    {
        webgrep_matcher_t *m_mal = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"VALID_NEEDLE_OK", 15, NULL, &m_mal), WEBGREP_OK);

        webgrep_config_t mcfg = webgrep_config_default();
        mcfg.encoding = WEBGREP_ENCODING_NONE;
        mcfg.binary_mode = WEBGREP_BINARY_NONE;
        mcfg.passthru = 1;

        /* Test both slice pull and 17B streaming reader pull */
        for (int mode = 0; mode < 2; ++mode) {
            webgrep_pull_t *mp = NULL;
            chunk_reader_t mr = { f_mal.data, f_mal.len, 0, 17 };
            if (mode == 0) {
                CHECK_EQ_INT(webgrep_pull_open_slice(m_mal, f_mal.data, f_mal.len, &mcfg, &mp), WEBGREP_OK);
            } else {
                CHECK_EQ_INT(webgrep_pull_open_reader(m_mal, chunk_read_cb, &mr, &mcfg, &mp), WEBGREP_OK);
            }

            uint64_t total_lines = 0;
            uint64_t valid_lines = 0;
            uint64_t malformed_lines = 0;
            uint64_t matched_lines = 0;
            webgrep_summary_t msum = {0};
            webgrep_line_event_t mev;
            int rc;
            while ((rc = webgrep_pull_next(mp, &mev, &msum)) == 1) {
                total_lines++;
                if (!mev.is_context) matched_lines++;
                CHECK(mev.bytes_ptr != NULL && mev.text_ptr != NULL);
                /* text_ptr MUST ALWAYS be 100% valid UTF-8 */
                CHECK(is_valid_utf8(mev.text_ptr, mev.text_len) == 1);
                /* bytes_ptr MUST match raw bytes at byte_offset in fixture */
                CHECK(mev.byte_offset + mev.bytes_len <= (uint64_t)f_mal.len);
                CHECK(memcmp(mev.bytes_ptr, f_mal.data + mev.byte_offset, mev.bytes_len) == 0);

                if (is_valid_utf8(mev.bytes_ptr, mev.bytes_len)) {
                    valid_lines++;
                    CHECK(mev.text_ptr == mev.bytes_ptr);
                    CHECK_EQ_U64(mev.text_len, mev.bytes_len);
                } else {
                    malformed_lines++;
                    CHECK(mev.text_ptr != mev.bytes_ptr);
                    CHECK(bytes_contains(mev.text_ptr, mev.text_len, "\xEF\xBF\xBD", 3) == 1);
                }
            }
            CHECK_EQ_INT(rc, 0);
            CHECK_EQ_U64(total_lines, 11);     /* exact from expected_counts.json */
            CHECK_EQ_U64(malformed_lines, 9);  /* exact from expected_counts.json */
            CHECK_EQ_U64(valid_lines, 2);
            CHECK_EQ_U64(matched_lines, 6);    /* VALID_NEEDLE_OK hits 2 valid + 4 malformed lines */
            CHECK_EQ_U64(msum.matches, 6);
            webgrep_pull_free(mp);
        }
        webgrep_matcher_free(m_mal);
    }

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
cleanup:
    free_buf(&sample);
    free_buf(&f_mal);
}

static void test_12_captures_named_replacement_and_unicode_classes(const char *root) {
    (void)root;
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
}

static void test_13_deep_config_and_u16_coordinates(const char *root) {
    owned_buf_t bin_early = load_fixture(root, "boundaries/binary_early_nul.bin");
    owned_buf_t bin_late = load_fixture(root, "boundaries/binary_late_nul.bin");
    owned_buf_t ml_blocks = load_fixture(root, "adversarial/multiline_blocks.txt");
    if (g_sec_failed) goto cleanup;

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

    /* 1. before_context=1, after_context=2 */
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

    /* 2. invert_match = 1 */
    {
        webgrep_config_t cfg = webgrep_config_default();
        cfg.invert_match = 1;
        webgrep_summary_t sum = {0};
        CHECK_EQ_INT(webgrep_search_slice(m_hit, (const uint8_t *)doc, strlen(doc), &cfg, NULL, NULL, &sum), WEBGREP_OK);
        CHECK_EQ_U64(sum.matched_lines, 5);
    }

    /* 3. passthru = 1 */
    {
        webgrep_config_t cfg = webgrep_config_default();
        cfg.passthru = 1;
        line_stats_t st = {0};
        webgrep_summary_t sum = {0};
        CHECK_EQ_INT(webgrep_search_slice(m_hit, (const uint8_t *)doc, strlen(doc), &cfg, on_line_stats, &st, &sum), WEBGREP_OK);
        CHECK_EQ_U64(st.matched_lines, 3);
        CHECK_EQ_U64(st.context_lines, 5);
    }

    /* 4. line_regexp = 1 */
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

    /* 5. multiline + dot_all on multiline_blocks.txt (exact counts from expected_counts.json v1.2.0) */
    {
        webgrep_regex_options_t ro = webgrep_regex_options_default();
        ro.multiline = 1;
        ro.dot_all = 1;
        webgrep_matcher_t *re_ml = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_regex(
            (const uint8_t *)"struct\\s+\\w+\\s*\\{.*?\\}", 22, &ro, NULL, &re_ml), WEBGREP_OK);
        webgrep_config_t cfg = webgrep_config_default();
        cfg.multiline = 1;
        webgrep_summary_t sml = {0};
        CHECK_EQ_INT(webgrep_search_slice(re_ml, ml_blocks.data, ml_blocks.len, &cfg, NULL, NULL, &sml), WEBGREP_OK);
        CHECK_EQ_U64(sml.matched_lines, 2);
        CHECK_EQ_U64(sml.matches, 2);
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

        cfg = webgrep_config_default();
        cfg.max_bytes = 30;
        webgrep_summary_t sb = {0};
        CHECK_EQ_INT(webgrep_search_slice(m_hit, (const uint8_t *)doc, strlen(doc), &cfg, NULL, NULL, &sb), WEBGREP_OK);
        CHECK_EQ_INT(sb.limit_hit, WEBGREP_LIMIT_MAX_BYTES);
        CHECK_EQ_INT(sb.partial, 1);

        cfg = webgrep_config_default();
        cfg.max_output_bytes = 10;
        webgrep_summary_t so = {0};
        CHECK_EQ_INT(webgrep_search_slice(m_hit, (const uint8_t *)doc, strlen(doc), &cfg, NULL, NULL, &so), WEBGREP_OK);
        CHECK_EQ_INT(so.partial, 1);
        CHECK(so.matched_lines < 3);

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

    /* 7. binary_mode (QUIT, REPORT, NONE) */
    {
        webgrep_matcher_t *m_eb = NULL, *m_ea = NULL, *m_lb = NULL, *m_la = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"EARLY_BEFORE_NUL", 16, NULL, &m_eb), WEBGREP_OK);
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"EARLY_AFTER_NUL", 15, NULL, &m_ea), WEBGREP_OK);
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"LATE_BEFORE_NUL", 15, NULL, &m_lb), WEBGREP_OK);
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"LATE_AFTER_NUL", 14, NULL, &m_la), WEBGREP_OK);

        webgrep_config_t cfg = webgrep_config_default();
        webgrep_summary_t s = {0};

        cfg.binary_mode = WEBGREP_BINARY_QUIT;
        CHECK_EQ_INT(webgrep_search_slice(m_ea, bin_early.data, bin_early.len, &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_INT(s.binary_detected, 1);
        CHECK_EQ_U64(s.matches, 0);

        CHECK_EQ_INT(webgrep_search_slice(m_la, bin_late.data, bin_late.len, &cfg, NULL, NULL, &s), WEBGREP_OK);
        CHECK_EQ_INT(s.binary_detected, 1);
        CHECK_EQ_U64(s.matches, 0);

        cfg.binary_mode = WEBGREP_BINARY_REPORT;
        line_stats_t lst = {0};
        lst.first_bytes_len = 9999;
        CHECK_EQ_INT(webgrep_search_slice(m_ea, bin_early.data, bin_early.len, &cfg, on_line_stats, &lst, &s), WEBGREP_OK);
        CHECK_EQ_INT(s.binary_detected, 1);
        CHECK_EQ_U64(lst.matched_lines, 1);
        CHECK_EQ_U64(lst.first_bytes_len, 0);
        CHECK_EQ_U64(lst.total_spans, 0);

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

        owned_buf_t bin_64k = load_fixture(root, "boundaries/binary_nul_64k_edge.bin");
        if (!g_sec_failed) {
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
        }
        free_buf(&bin_64k);

        owned_buf_t dense = load_fixture(root, "boundaries/dense_matches_line.txt");
        if (!g_sec_failed) {
            webgrep_matcher_t *m_dense = NULL;
            CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"DENSE_TOK", 9, NULL, &m_dense), WEBGREP_OK);
            line_stats_t dst = {0};
            CHECK_EQ_INT(webgrep_search_slice(m_dense, dense.data, dense.len, NULL, on_line_stats, &dst, &s), WEBGREP_OK);
            CHECK_EQ_U64(s.matches, 256);
            CHECK_EQ_U64(dst.total_spans, 256);
            webgrep_matcher_free(m_dense);
        }
        free_buf(&dense);

        webgrep_matcher_free(m_eb);
        webgrep_matcher_free(m_ea);
        webgrep_matcher_free(m_lb);
        webgrep_matcher_free(m_la);
    }

    /* 8. Pre-quota line_filter + literal contains/excludes + regex contains/excludes */
    {
        line_filter_ctx_t lf = { .reject_substr = "HIT_A", .calls = 0, .rejected = 0, .bad_ptr = 0 };
        webgrep_config_t cfg = webgrep_config_default();
        cfg.max_count = 1;
        cfg.line_filter = reject_substr_line_filter;
        cfg.line_filter_ctx = &lf;
        line_stats_t st = {0};
        webgrep_summary_t s = {0};
        CHECK_EQ_INT(webgrep_search_slice(m_hit, (const uint8_t *)doc, strlen(doc), &cfg, on_line_stats, &st, &s), WEBGREP_OK);
        CHECK_EQ_INT(lf.bad_ptr, 0);
        CHECK_EQ_U64(s.matched_lines, 1);
        CHECK_EQ_U64(st.first_line_number, 5);
        CHECK_EQ_U64(lf.rejected, 1);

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

    /* 9. UTF-16 u16_column / u16_start / u16_end accuracy */
    {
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

        cfg = webgrep_config_default();
        cfg.line_number_mode = WEBGREP_LINE_NUM_UNKNOWN;
        memset(&st, 0, sizeof(st));
        CHECK_EQ_INT(webgrep_search_slice(m_tgt, u16_doc, sizeof(u16_doc) - 1, &cfg, on_line_stats, &st, &s), WEBGREP_OK);
        CHECK_EQ_INT(st.first_line_number_known, 0);
        CHECK_EQ_U64(st.first_line_number, 0);
        webgrep_matcher_free(m_tgt);
    }

    webgrep_matcher_free(m_hit);
cleanup:
    free_buf(&bin_early);
    free_buf(&bin_late);
    free_buf(&ml_blocks);
}

static void test_14_negative_null_and_error_matrix(const char *root) {
    (void)root;
    webgrep_matcher_t *lit = NULL, *re = NULL, *bad = NULL;
    CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"abc", 3, NULL, &lit), WEBGREP_OK);
    CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"a+", 2, NULL, NULL, &re), WEBGREP_OK);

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

    size_t cnt = 0;
    uint32_t ids[4];
    CHECK_EQ_INT(webgrep_regex_set_matches(lit, (const uint8_t *)"abc", 3, ids, 4, &cnt), WEBGREP_ERR_INVALID_ARG);
    webgrep_captures_t caps;
    CHECK_EQ_INT(webgrep_find_captures(lit, (const uint8_t *)"abc", 3, 0, 0, NULL, &caps), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_find_captures(re, (const uint8_t *)"abc", 3, 0, 99, NULL, &caps), WEBGREP_ERR_INVALID_ARG);
    CHECK_EQ_INT(webgrep_matcher_group_index(lit, "g", 1), WEBGREP_ERR_INVALID_ARG);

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

    webgrep_config_t ctx_cap = webgrep_config_default();
    ctx_cap.max_context_lines = 2;
    ctx_cap.before_context = 5;
    CHECK_EQ_INT(webgrep_search_slice(lit, (const uint8_t *)"abc\n", 4, &ctx_cap, NULL, NULL, NULL),
                 WEBGREP_ERR_BUDGET_EXCEEDED);

    webgrep_matcher_free(lit);
    webgrep_matcher_free(re);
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

static void test_15_live_pthread_cancellation(const char *root) {
    (void)root;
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
}

/* ============================================================================
 * Section 16: Multithreaded Shared Matcher Stress (under TrackingAllocator)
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
    if (g_sec_failed) return;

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
}

/* ============================================================================
 * Section 17: Deterministic OOM Rollback Sweep (fail_at_alloc = 1..N)
 * ========================================================================= */

static void oom_arm(size_t fail_at) {
    atomic_store_explicit(&g_track.oom_alloc_seq, 0, memory_order_release);
    atomic_store_explicit(&g_track.induced_failures, 0, memory_order_release);
    atomic_store_explicit(&g_track.fail_at_alloc, fail_at, memory_order_release);
}

static void oom_disarm(void) {
    atomic_store_explicit(&g_track.fail_at_alloc, 0, memory_order_release);
}

static void test_17_deterministic_oom_rollback(const char *root) {
    owned_buf_t tar_buf = load_fixture(root, "compressed/archive.tar");
    owned_buf_t zip_buf = load_fixture(root, "compressed/archive.zip");
    owned_buf_t mm_gz = load_fixture(root, "compressed/sample_multimember.txt.gz");
    owned_buf_t seek_zst = load_fixture(root, "compressed/sample_seekable.txt.zst");
    owned_buf_t f_mal = load_fixture(root, "encodings/malformed_utf8.bin");
    if (g_sec_failed) goto cleanup;

    const size_t max_sweep = 4096;

    /* 1. webgrep_matcher_compile_literal */
    {
        int saw_oom = 0, completed = 0;
        for (size_t k = 1; k <= max_sweep; ++k) {
            oom_arm(k);
            webgrep_matcher_t *m = NULL;
            int rc = webgrep_matcher_compile_literal((const uint8_t *)"oom_literal_needle", 18, NULL, &m);
            oom_disarm();
            if (rc == WEBGREP_OK) {
                CHECK(m != NULL);
                webgrep_matcher_free(m);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_bytes, memory_order_acquire), 0);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire), 0);
                if (atomic_load_explicit(&g_track.induced_failures, memory_order_acquire) == 0) {
                    completed = 1;
                    break;
                }
            } else {
                CHECK_EQ_INT(rc, WEBGREP_ERR_OUT_OF_MEMORY);
                CHECK_EQ_INT(rc, WEBGREP_ERR_OOM);
                CHECK(m == NULL);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_bytes, memory_order_acquire), 0);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire), 0);
                saw_oom = 1;
            }
        }
        CHECK(saw_oom && completed);
    }

    /* 2. webgrep_matcher_compile_multi */
    {
        const webgrep_pattern_t pats[4] = {
            { (const uint8_t *)"alpha_oom", 9 },
            { (const uint8_t *)"bravo_oom", 9 },
            { (const uint8_t *)"charlie_oom", 11 },
            { (const uint8_t *)"delta_oom", 9 },
        };
        int saw_oom = 0, completed = 0;
        for (size_t k = 1; k <= max_sweep; ++k) {
            oom_arm(k);
            webgrep_matcher_t *m = NULL;
            int rc = webgrep_matcher_compile_multi(pats, 4, NULL, &m);
            oom_disarm();
            if (rc == WEBGREP_OK) {
                CHECK(m != NULL);
                webgrep_matcher_free(m);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_bytes, memory_order_acquire), 0);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire), 0);
                if (atomic_load_explicit(&g_track.induced_failures, memory_order_acquire) == 0) {
                    completed = 1;
                    break;
                }
            } else {
                CHECK_EQ_INT(rc, WEBGREP_ERR_OUT_OF_MEMORY);
                CHECK(m == NULL);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_bytes, memory_order_acquire), 0);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire), 0);
                saw_oom = 1;
            }
        }
        CHECK(saw_oom && completed);
    }

    /* 3. webgrep_matcher_compile_regex */
    {
        int saw_oom = 0, completed = 0;
        for (size_t k = 1; k <= max_sweep; ++k) {
            oom_arm(k);
            webgrep_matcher_t *m = NULL;
            int rc = webgrep_matcher_compile_regex((const uint8_t *)"(?P<lvl>ERROR|WARN):[0-9]{2,4}", 30, NULL, NULL, &m);
            oom_disarm();
            if (rc == WEBGREP_OK) {
                CHECK(m != NULL);
                webgrep_matcher_free(m);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_bytes, memory_order_acquire), 0);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire), 0);
                if (atomic_load_explicit(&g_track.induced_failures, memory_order_acquire) == 0) {
                    completed = 1;
                    break;
                }
            } else {
                CHECK_EQ_INT(rc, WEBGREP_ERR_OUT_OF_MEMORY);
                CHECK(m == NULL);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_bytes, memory_order_acquire), 0);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire), 0);
                saw_oom = 1;
            }
        }
        CHECK(saw_oom && completed);
    }

    /* 4. webgrep_matcher_compile_regex_set */
    {
        const webgrep_pattern_t rset[3] = {
            { (const uint8_t *)"err_[0-9]+", 10 },
            { (const uint8_t *)"warn_[a-z]+", 11 },
            { (const uint8_t *)"fatal_[A-Z]+", 12 },
        };
        int saw_oom = 0, completed = 0;
        for (size_t k = 1; k <= max_sweep; ++k) {
            oom_arm(k);
            webgrep_matcher_t *m = NULL;
            int rc = webgrep_matcher_compile_regex_set(rset, 3, NULL, NULL, &m);
            oom_disarm();
            if (rc == WEBGREP_OK) {
                CHECK(m != NULL);
                webgrep_matcher_free(m);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_bytes, memory_order_acquire), 0);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire), 0);
                if (atomic_load_explicit(&g_track.induced_failures, memory_order_acquire) == 0) {
                    completed = 1;
                    break;
                }
            } else {
                CHECK_EQ_INT(rc, WEBGREP_ERR_OUT_OF_MEMORY);
                CHECK(m == NULL);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_bytes, memory_order_acquire), 0);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire), 0);
                saw_oom = 1;
            }
        }
        CHECK(saw_oom && completed);
    }

    /* 5. ConfigGuard (contains / excludes / contains_regexes / excludes_regexes) */
    {
        webgrep_matcher_t *m_base = NULL, *m_inc = NULL, *m_exc = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"HIT", 3, NULL, &m_base), WEBGREP_OK);
        CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"keep", 4, NULL, NULL, &m_inc), WEBGREP_OK);
        CHECK_EQ_INT(webgrep_matcher_compile_regex((const uint8_t *)"drop", 4, NULL, NULL, &m_exc), WEBGREP_OK);

        size_t base_bytes = atomic_load_explicit(&g_track.live_bytes, memory_order_acquire);
        size_t base_blocks = atomic_load_explicit(&g_track.live_blocks, memory_order_acquire);

        const webgrep_pattern_t c_pats[2] = { { (const uint8_t *)"A", 1 }, { (const uint8_t *)"B", 1 } };
        const webgrep_pattern_t x_pats[2] = { { (const uint8_t *)"X", 1 }, { (const uint8_t *)"Y", 1 } };
        const webgrep_matcher_t *inc_arr[1] = { m_inc };
        const webgrep_matcher_t *exc_arr[1] = { m_exc };

        webgrep_config_t cfg = webgrep_config_default();
        cfg.contains_ptr = c_pats;
        cfg.contains_len = 2;
        cfg.excludes_ptr = x_pats;
        cfg.excludes_len = 2;
        cfg.contains_regexes_ptr = inc_arr;
        cfg.contains_regexes_len = 1;
        cfg.excludes_regexes_ptr = exc_arr;
        cfg.excludes_regexes_len = 1;

        const char *doc = "HIT A B keep\nHIT A B drop\n";
        int saw_oom = 0, completed = 0;
        for (size_t k = 1; k <= max_sweep; ++k) {
            oom_arm(k);
            webgrep_summary_t sum = {0};
            int rc = webgrep_search_slice(m_base, (const uint8_t *)doc, strlen(doc), &cfg, NULL, NULL, &sum);
            oom_disarm();
            CHECK_EQ_U64(atomic_load_explicit(&g_track.live_bytes, memory_order_acquire), base_bytes);
            CHECK_EQ_U64(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire), base_blocks);
            if (rc == WEBGREP_OK) {
                CHECK_EQ_U64(sum.matched_lines, 1);
                if (atomic_load_explicit(&g_track.induced_failures, memory_order_acquire) == 0) {
                    completed = 1;
                    break;
                }
            } else {
                CHECK_EQ_INT(rc, WEBGREP_ERR_OUT_OF_MEMORY);
                saw_oom = 1;
            }
        }
        CHECK(saw_oom && completed);

        webgrep_matcher_free(m_base);
        webgrep_matcher_free(m_inc);
        webgrep_matcher_free(m_exc);
        CHECK_EQ_U64(atomic_load_explicit(&g_track.live_bytes, memory_order_acquire), 0);
        CHECK_EQ_U64(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire), 0);
    }

    /* 6. webgrep_pull_open_slice & webgrep_pull_next (including malformed UTF-8 cur_text alloc!) */
    {
        webgrep_matcher_t *m_mal = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"VALID_NEEDLE_OK", 15, NULL, &m_mal), WEBGREP_OK);
        size_t base_bytes = atomic_load_explicit(&g_track.live_bytes, memory_order_acquire);
        size_t base_blocks = atomic_load_explicit(&g_track.live_blocks, memory_order_acquire);

        webgrep_config_t pcfg = webgrep_config_default();
        pcfg.encoding = WEBGREP_ENCODING_NONE;
        pcfg.binary_mode = WEBGREP_BINARY_NONE;

        int saw_oom = 0, completed = 0;
        for (size_t k = 1; k <= max_sweep; ++k) {
            oom_arm(k);
            webgrep_pull_t *p = NULL;
            int rc = webgrep_pull_open_slice(m_mal, f_mal.data, f_mal.len, &pcfg, &p);
            if (rc == WEBGREP_OK) {
                webgrep_line_event_t ev;
                webgrep_summary_t sum = {0};
                int nrc;
                while ((nrc = webgrep_pull_next(p, &ev, &sum)) == 1) {}
                rc = nrc;
                webgrep_pull_free(p);
            } else {
                CHECK(p == NULL);
            }
            oom_disarm();
            CHECK_EQ_U64(atomic_load_explicit(&g_track.live_bytes, memory_order_acquire), base_bytes);
            CHECK_EQ_U64(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire), base_blocks);
            if (rc == WEBGREP_OK) {
                if (atomic_load_explicit(&g_track.induced_failures, memory_order_acquire) == 0) {
                    completed = 1;
                    break;
                }
            } else {
                CHECK_EQ_INT(rc, WEBGREP_ERR_OUT_OF_MEMORY);
                saw_oom = 1;
            }
        }
        CHECK(saw_oom && completed);

        /* Also sweep webgrep_pull_open_reader + webgrep_pull_next */
        saw_oom = 0;
        completed = 0;
        for (size_t k = 1; k <= max_sweep; ++k) {
            chunk_reader_t cr = { f_mal.data, f_mal.len, 0, 31 };
            oom_arm(k);
            webgrep_pull_t *p = NULL;
            int rc = webgrep_pull_open_reader(m_mal, chunk_read_cb, &cr, &pcfg, &p);
            if (rc == WEBGREP_OK) {
                webgrep_line_event_t ev;
                webgrep_summary_t sum = {0};
                int nrc;
                while ((nrc = webgrep_pull_next(p, &ev, &sum)) == 1) {}
                rc = nrc;
                webgrep_pull_free(p);
            } else {
                CHECK(p == NULL);
            }
            oom_disarm();
            CHECK_EQ_U64(atomic_load_explicit(&g_track.live_bytes, memory_order_acquire), base_bytes);
            CHECK_EQ_U64(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire), base_blocks);
            if (rc == WEBGREP_OK) {
                if (atomic_load_explicit(&g_track.induced_failures, memory_order_acquire) == 0) {
                    completed = 1;
                    break;
                }
            } else {
                CHECK_EQ_INT(rc, WEBGREP_ERR_OUT_OF_MEMORY);
                saw_oom = 1;
            }
        }
        CHECK(saw_oom && completed);

        webgrep_matcher_free(m_mal);
        CHECK_EQ_U64(atomic_load_explicit(&g_track.live_bytes, memory_order_acquire), 0);
        CHECK_EQ_U64(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire), 0);
    }

    /* 7. webgrep_bloom_new (Bloom creation) */
    {
        webgrep_bloom_config_t bcfg = webgrep_bloom_config_default();
        int saw_oom = 0, completed = 0;
        for (size_t k = 1; k <= max_sweep; ++k) {
            oom_arm(k);
            webgrep_bloom_t *b = NULL;
            int rc = webgrep_bloom_new(&bcfg, &b);
            oom_disarm();
            if (rc == WEBGREP_OK) {
                CHECK(b != NULL);
                webgrep_bloom_free(b);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_bytes, memory_order_acquire), 0);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire), 0);
                if (atomic_load_explicit(&g_track.induced_failures, memory_order_acquire) == 0) {
                    completed = 1;
                    break;
                }
            } else {
                CHECK_EQ_INT(rc, WEBGREP_ERR_OUT_OF_MEMORY);
                CHECK(b == NULL);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_bytes, memory_order_acquire), 0);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire), 0);
                saw_oom = 1;
            }
        }
        CHECK(saw_oom && completed);
    }

    /* 8. webgrep_gzip_index_build */
    {
        int saw_oom = 0, completed = 0;
        for (size_t k = 1; k <= max_sweep; ++k) {
            chunk_reader_t cr = { mm_gz.data, mm_gz.len, 0, 256 };
            oom_arm(k);
            webgrep_gzip_index_t *idx = NULL;
            int rc = webgrep_gzip_index_build(chunk_read_cb, &cr, 4096, &idx);
            oom_disarm();
            if (rc == WEBGREP_OK) {
                CHECK(idx != NULL);
                webgrep_gzip_index_free(idx);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_bytes, memory_order_acquire), 0);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire), 0);
                if (atomic_load_explicit(&g_track.induced_failures, memory_order_acquire) == 0) {
                    completed = 1;
                    break;
                }
            } else {
                CHECK_EQ_INT(rc, WEBGREP_ERR_OUT_OF_MEMORY);
                CHECK(idx == NULL);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_bytes, memory_order_acquire), 0);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire), 0);
                saw_oom = 1;
            }
        }
        CHECK(saw_oom && completed);
    }

    /* 9. webgrep_zstd_seek_table_parse */
    {
        chunk_reader_t ra = { seek_zst.data, seek_zst.len, 0, 0 };
        int saw_oom = 0, completed = 0;
        for (size_t k = 1; k <= max_sweep; ++k) {
            oom_arm(k);
            webgrep_zstd_seek_table_t *tbl = NULL;
            int rc = webgrep_zstd_seek_table_parse(slice_read_at_cb, &ra, (uint64_t)seek_zst.len, &tbl);
            oom_disarm();
            if (rc == WEBGREP_OK) {
                CHECK(tbl != NULL);
                webgrep_zstd_seek_table_free(tbl);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_bytes, memory_order_acquire), 0);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire), 0);
                if (atomic_load_explicit(&g_track.induced_failures, memory_order_acquire) == 0) {
                    completed = 1;
                    break;
                }
            } else {
                CHECK_EQ_INT(rc, WEBGREP_ERR_OUT_OF_MEMORY);
                CHECK(tbl == NULL);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_bytes, memory_order_acquire), 0);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire), 0);
                saw_oom = 1;
            }
        }
        CHECK(saw_oom && completed);
    }

    /* 10. webgrep_search_archive_slice (.tar and .zip) */
    {
        webgrep_matcher_t *m_arch = NULL;
        CHECK_EQ_INT(webgrep_matcher_compile_literal((const uint8_t *)"ARCHIVE_NEEDLE_HIT", 18, NULL, &m_arch), WEBGREP_OK);
        size_t base_bytes = atomic_load_explicit(&g_track.live_bytes, memory_order_acquire);
        size_t base_blocks = atomic_load_explicit(&g_track.live_blocks, memory_order_acquire);

        const owned_buf_t *arch_list[2] = { &tar_buf, &zip_buf };
        for (int a = 0; a < 2; ++a) {
            int saw_oom = 0, completed = 0;
            for (size_t k = 1; k <= max_sweep; ++k) {
                oom_arm(k);
                webgrep_tree_summary_t tsum = {0};
                int rc = webgrep_search_archive_slice(m_arch, arch_list[a]->data, arch_list[a]->len, NULL, NULL, NULL, &tsum);
                oom_disarm();
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_bytes, memory_order_acquire), base_bytes);
                CHECK_EQ_U64(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire), base_blocks);
                if (rc == WEBGREP_OK) {
                    CHECK_EQ_U64(tsum.matches, 3);
                    if (atomic_load_explicit(&g_track.induced_failures, memory_order_acquire) == 0) {
                        completed = 1;
                        break;
                    }
                } else {
                    CHECK_EQ_INT(rc, WEBGREP_ERR_OUT_OF_MEMORY);
                    saw_oom = 1;
                }
            }
            CHECK(saw_oom && completed);
        }

        webgrep_matcher_free(m_arch);
        CHECK_EQ_U64(atomic_load_explicit(&g_track.live_bytes, memory_order_acquire), 0);
        CHECK_EQ_U64(atomic_load_explicit(&g_track.live_blocks, memory_order_acquire), 0);
    }

cleanup:
    oom_disarm();
    free_buf(&tar_buf);
    free_buf(&zip_buf);
    free_buf(&mm_gz);
    free_buf(&seek_zst);
    free_buf(&f_mal);
}

/* ============================================================================
 * Section 18: FFI Throughput Benchmark (Gated behind --bench)
 * ========================================================================= */

static void test_18_ffi_throughput_check(const char *root) {
    owned_buf_t sample = load_fixture(root, "compressed/sample.txt");
    if (g_sec_failed) return;
    CHECK_EQ_U64(sample.len, 14865);

    const size_t target_len = 1024u * 1024u;
    size_t reps = (target_len + sample.len - 1u) / sample.len;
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
    CHECK_EQ_U64(sum.matches, 0);
    CHECK_EQ_U64(sum.bytes_searched, (uint64_t)total_len);
    g_ffi_sink ^= sum.bytes_searched + sum.matched_lines;

    const int iters = 32;
    uint64_t t0 = monotonic_ns();
    for (int i = 0; i < iters; ++i) {
        memset(&sum, 0, sizeof(sum));
        CHECK_EQ_INT(webgrep_search_slice(lit, hay, total_len, &cfg, NULL, NULL, &sum), WEBGREP_OK);
        CHECK_EQ_U64(sum.matches, 0);
        CHECK_EQ_U64(sum.bytes_searched, (uint64_t)total_len);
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

    printf("    FFI throughput (%d x %.2f MiB): %.1f MiB/s (%.1f us/call, matches=0, bytes_searched=%zu)\n",
           iters, (double)total_len / (1024.0 * 1024.0), mib_s, us_per_call, total_len);
}

/* ============================================================================
 * Section Registry & Main CLI Driver (--filter <substr>, --bench, [root])
 * ========================================================================= */

typedef void (*section_fn_t)(const char *root);

typedef struct {
    const char  *name;
    const char  *desc;
    section_fn_t fn;
    int          is_bench;
} section_entry_t;

static const section_entry_t k_sections[] = {
    { "01_version_defaults",   "Version (0.10.3), status macros, defaults, NULL safety, & allocator fallback", test_01_version_defaults_and_null_safety, 0 },
    { "02_matchers_redos",     "Literal, Multi, Regex, RegexSet, & ReDoS exact ground-truth counts",           test_02_literal_multi_regex_set_exact,    0 },
    { "03_whole_word_utf8",    "Whole-word UNICODE vs ASCII & utf8_multilingual exact counts",                 test_03_whole_word_and_utf8_exact,        0 },
    { "04_encodings_charsets", "All 17 encodings, extended fixtures, & HTTP charset_ptr hints",                test_04_all_17_encodings_and_charsets,    0 },
    { "05_compressions_17b",   "All 10 compression codecs & 17B streaming",                                    test_05_all_10_compressions_and_streaming_17b, 0 },
    { "06_archives_nested",    "All 8 archive formats (PAX/131B path, entry_filter, nested depth 3)",          test_06_archives_formats_nested_and_filter, 0 },
    { "07_security_limits",    "Security (isolated ratio/bytes bombs, PATH_TRAVERSAL/CORRUPT/UNSUPPORTED)",    test_07_security_and_archive_limits,      0 },
    { "08_seekable_gzip_zstd", "Seekable Zstd (#43-#46) & Indexed Gzip (#47-#52) full round-trip",             test_08_seekable_zstd_and_gzip_index,     0 },
    { "09_flow_resume",        "Flow.pause / Flow.skip_to (exact) / Flow.stop / ResumeState",                  test_09_flow_pause_skip_stop_and_resume,  0 },
    { "10_range_rev_probe_4g", "ByteRange, reverse, probe_line, & >4 GiB 64-bit virtual read_at",              test_10_byte_range_reverse_and_probe,     0 },
    { "11_bloom_pull_cancel",  "NgramBloom, Pull iterators (incl. malformed UTF-8 U+FFFD), & CancelToken",     test_11_bloom_pull_and_cancel_basic,      0 },
    { "12_captures_replace",   "Regex captures, group_index, ${name} replacement, & unicode_classes",          test_12_captures_named_replacement_and_unicode_classes, 0 },
    { "13_deep_config_u16",    "Deep webgrep_config_t (ctx/inv/passthru/ml/budgets/binary/filters/u16)",       test_13_deep_config_and_u16_coordinates,  0 },
    { "14_negative_errors",    "Negative / NULL-arg / error-code matrix",                                      test_14_negative_null_and_error_matrix,   0 },
    { "15_live_cancellation",  "Live cross-thread pthread cancellation",                                       test_15_live_pthread_cancellation,        0 },
    { "16_mt_shared_matcher",  "Multithreaded shared matcher (4 threads x 20 iters, TrackingAllocator)",       test_16_multithreaded_shared_matcher,     0 },
    { "17_oom_rollback",       "Deterministic OOM rollback sweep (fail_at_alloc = 1..N, zero leaks)",          test_17_deterministic_oom_rollback,       0 },
    { "18_ffi_throughput",     "FFI throughput benchmark (--bench only)",                                      test_18_ffi_throughput_check,             1 },
};

int main(int argc, char **argv) {
    const char *corpus_root = "corpus";
    const char *filter = NULL;
    int run_bench = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--bench") == 0) {
            run_bench = 1;
        } else if (strcmp(argv[i], "--filter") == 0) {
            if (i + 1 < argc) {
                filter = argv[++i];
            } else {
                fprintf(stderr, "ERROR: --filter requires an argument\n");
                return 2;
            }
        } else if (strncmp(argv[i], "--filter=", 9) == 0) {
            filter = argv[i] + 9;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: cabi-suite [--filter <substr>] [--bench] [corpus_root]\n");
            return 0;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "ERROR: unknown flag '%s'\n", argv[i]);
            return 2;
        } else if (argv[i][0] != '\0') {
            corpus_root = argv[i];
        }
    }

    const size_t total_sections = sizeof(k_sections) / sizeof(k_sections[0]);
    printf("=== libwebgrep-corpus C11 ABI Verification Suite v0.10.3 (60/60 WEBGREP_API) ===\n");
    printf("Corpus root: %s | Mode: %s%s%s\n",
           corpus_root,
           run_bench ? "bench+conformance" : "conformance",
           filter ? " | Filter: " : "",
           filter ? filter : "");

    tracking_reset_counters(&g_track);
    install_tracking_allocator();

    size_t ran = 0;
    size_t passed = 0;
    size_t failed = 0;

    for (size_t i = 0; i < total_sections; ++i) {
        const section_entry_t *sec = &k_sections[i];
        if (sec->is_bench && !run_bench) continue;
        if (filter && strstr(sec->name, filter) == NULL && strstr(sec->desc, filter) == NULL) {
            continue;
        }

        ran++;
        g_sec_failed = 0;
        g_current_section = sec->name;

        /* Ensure clean allocator state at section start */
        atomic_store_explicit(&g_track.fail_at_alloc, 0, memory_order_release);
        atomic_store_explicit(&g_track.induced_failures, 0, memory_order_release);
        size_t allocs_start = atomic_load_explicit(&g_track.total_allocs, memory_order_acquire);
        size_t mismatches_start = atomic_load_explicit(&g_track.mismatch_errors, memory_order_acquire);

        sec->fn(corpus_root);

        /* Re-arm tracking allocator in case a failing section exited early while NULL */
        atomic_store_explicit(&g_track.fail_at_alloc, 0, memory_order_release);
        install_tracking_allocator();

        size_t live_b = atomic_load_explicit(&g_track.live_bytes, memory_order_acquire);
        size_t live_n = atomic_load_explicit(&g_track.live_blocks, memory_order_acquire);
        size_t mismatches = atomic_load_explicit(&g_track.mismatch_errors, memory_order_acquire) - mismatches_start;
        size_t sec_allocs = atomic_load_explicit(&g_track.total_allocs, memory_order_acquire) - allocs_start;

        if (!g_sec_failed) {
            if (live_b != 0 || live_n != 0) {
                fprintf(stderr,
                        "FAIL [%s]: MEMORY LEAK DETECTED: live_bytes=%zu, live_blocks=%zu\n",
                        sec->name, live_b, live_n);
                g_sec_failed = 1;
            }
            if (mismatches != 0) {
                fprintf(stderr,
                        "FAIL [%s]: ALLOCATOR SIZE/ALIGNMENT MISMATCHES: %zu\n",
                        sec->name, mismatches);
                g_sec_failed = 1;
            }
        }

        if (g_sec_failed) {
            failed++;
            printf("[FAIL] %-22s %s\n", sec->name, sec->desc);
            /* Reset leaked counters so subsequent sections still get clean isolation reporting */
            atomic_store_explicit(&g_track.live_bytes, 0, memory_order_release);
            atomic_store_explicit(&g_track.live_blocks, 0, memory_order_release);
        } else {
            passed++;
            printf("[PASS] %-22s %s (allocs=%zu, leaks=0)\n", sec->name, sec->desc, sec_allocs);
        }
    }

    webgrep_set_allocator(NULL);

    if (ran == 0) {
        fprintf(stderr, "ERROR: --filter '%s' matched 0 sections\n", filter ? filter : "");
        return 2;
    }

    if (failed > 0) {
        fprintf(stderr, "=== C11 ABI SUITE FAILED: %zu/%zu sections failed ===\n", failed, ran);
        return 1;
    }

    printf("=== ALL %zu/%zu C11 ABI SECTIONS PASSED (60/60 WEBGREP_API, 0 LEAKS) ===\n", passed, ran);
    return 0;
}
