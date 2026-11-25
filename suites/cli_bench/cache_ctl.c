/**
 * @file cache_ctl.c
 * @brief Native Linux OS Page-Cache Control & Direct-execve Affinity Benchmark Helper.
 *
 * Strictly conforms to -std=c11 -O2 -Wall -Wextra -Werror on Linux.
 *
 * Subcommands:
 *   cache-ctl warm <path...>
 *       Recursively sequential-reads files to populate the OS page cache and
 *       reports best-effort mincore(2) residency % as JSON.
 *
 *   cache-ctl cold <path...>
 *       Recursively fsync + posix_fadvise(POSIX_FADV_DONTNEED) to evict file
 *       data pages without root, verifying mincore(2) residency (0.0%) as JSON.
 *
 *   cache-ctl exec [--cpu <core_list>] [--stdout <file_or_null>] [--stderr <file_or_null>] -- <cmd...>
 *       Pins CPU affinity via sched_setaffinity, redirects stdout/stderr, executes
 *       <cmd...> directly via execve(2) (zero /bin/sh overhead), measures
 *       CLOCK_MONOTONIC_RAW elapsed ns + wait4(2) rusage (maxrss_kb, utime_ms,
 *       stime_ms), and emits a single JSON line.
 */

#define _GNU_SOURCE

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

/* ============================================================================
 * Page-Cache Warmup, Eviction, & mincore(2) Accounting
 * ========================================================================= */

typedef struct {
    uint64_t files;
    uint64_t bytes;
    uint64_t resident_pages;
    uint64_t total_pages;
    uint64_t mincore_errors;
} cache_stats_t;

static cache_stats_t g_stats;
static long g_page_size = 4096;

static void check_file_residency(const char *fpath, cache_stats_t *st_acc) {
    int fd = open(fpath, O_RDONLY);
    if (fd < 0) return;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        close(fd);
        return;
    }

    size_t sz = (size_t)st.st_size;
    size_t ps = (size_t)g_page_size;
    size_t npages = (sz + ps - 1) / ps;

    void *addr = mmap(NULL, sz, PROT_READ, MAP_PRIVATE, fd, 0);
    if (addr != MAP_FAILED) {
        unsigned char *vec = (unsigned char *)malloc(npages);
        if (vec) {
            if (mincore(addr, sz, vec) == 0) {
                uint64_t res = 0;
                for (size_t i = 0; i < npages; ++i) {
                    res += (vec[i] & 1u);
                }
                st_acc->resident_pages += res;
                st_acc->total_pages += (uint64_t)npages;
            } else {
                st_acc->mincore_errors++;
            }
            free(vec);
        }
        munmap(addr, sz);
    }
    close(fd);
}

static void warm_single_file(const char *fpath, cache_stats_t *st_acc) {
    int fd = open(fpath, O_RDONLY);
    if (fd < 0) return;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return;
    }

    st_acc->files++;
    st_acc->bytes += (uint64_t)st.st_size;

    const size_t chunk = 1024u * 1024u;
    uint8_t *buf = (uint8_t *)malloc(chunk);
    if (buf) {
        volatile uint8_t sink = 0;
        ssize_t n;
        while ((n = read(fd, buf, chunk)) > 0) {
            for (ssize_t i = 0; i < n; i += g_page_size) {
                sink ^= buf[i];
            }
        }
        (void)sink;
        free(buf);
    }
    close(fd);
}

static void evict_single_file(const char *fpath, cache_stats_t *st_acc) {
    int fd = open(fpath, O_RDONLY);
    if (fd < 0) return;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return;
    }

    st_acc->files++;
    st_acc->bytes += (uint64_t)st.st_size;

    (void)fsync(fd);
    (void)posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
    close(fd);
}

static int nftw_warm_cb(const char *fpath, const struct stat *sb, int typeflag, struct FTW *ftwbuf) {
    (void)sb;
    (void)ftwbuf;
    if (typeflag == FTW_F) {
        warm_single_file(fpath, &g_stats);
    }
    return 0;
}

static int nftw_cold_cb(const char *fpath, const struct stat *sb, int typeflag, struct FTW *ftwbuf) {
    (void)sb;
    (void)ftwbuf;
    if (typeflag == FTW_F) {
        evict_single_file(fpath, &g_stats);
    }
    return 0;
}

static int nftw_residency_cb(const char *fpath, const struct stat *sb, int typeflag, struct FTW *ftwbuf) {
    (void)sb;
    (void)ftwbuf;
    if (typeflag == FTW_F) {
        check_file_residency(fpath, &g_stats);
    }
    return 0;
}

static int cmd_warm(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr, "Usage: cache-ctl warm <path...>\n");
        return 2;
    }
    memset(&g_stats, 0, sizeof(g_stats));

    for (int i = 0; i < argc; ++i) {
        struct stat st;
        if (lstat(argv[i], &st) != 0) {
            fprintf(stderr, "cache-ctl warm: cannot stat '%s': %s\n", argv[i], strerror(errno));
            return 1;
        }
        if (S_ISDIR(st.st_mode)) {
            (void)nftw(argv[i], nftw_warm_cb, 32, FTW_PHYS);
            (void)nftw(argv[i], nftw_residency_cb, 32, FTW_PHYS);
        } else if (S_ISREG(st.st_mode)) {
            warm_single_file(argv[i], &g_stats);
            check_file_residency(argv[i], &g_stats);
        }
    }

    double pct = (g_stats.total_pages > 0)
                     ? (100.0 * (double)g_stats.resident_pages / (double)g_stats.total_pages)
                     : 100.0;
    printf("{\"op\":\"warm\",\"files\":%llu,\"bytes\":%llu,"
           "\"resident_pages\":%llu,\"total_pages\":%llu,"
           "\"residency_pct\":%.3f,\"mincore_errors\":%llu}\n",
           (unsigned long long)g_stats.files,
           (unsigned long long)g_stats.bytes,
           (unsigned long long)g_stats.resident_pages,
           (unsigned long long)g_stats.total_pages,
           pct,
           (unsigned long long)g_stats.mincore_errors);
    return 0;
}

static int cmd_cold(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr, "Usage: cache-ctl cold <path...>\n");
        return 2;
    }

    cache_stats_t final_stats;
    memset(&final_stats, 0, sizeof(final_stats));

    for (int attempt = 0; attempt < 3; ++attempt) {
        memset(&g_stats, 0, sizeof(g_stats));
        for (int i = 0; i < argc; ++i) {
            struct stat st;
            if (lstat(argv[i], &st) != 0) {
                fprintf(stderr, "cache-ctl cold: cannot stat '%s': %s\n", argv[i], strerror(errno));
                return 1;
            }
            if (S_ISDIR(st.st_mode)) {
                (void)nftw(argv[i], nftw_cold_cb, 32, FTW_PHYS);
            } else if (S_ISREG(st.st_mode)) {
                evict_single_file(argv[i], &g_stats);
            }
        }
        /* Measure residency after eviction */
        g_stats.resident_pages = 0;
        g_stats.total_pages = 0;
        g_stats.mincore_errors = 0;
        for (int i = 0; i < argc; ++i) {
            struct stat st;
            if (lstat(argv[i], &st) != 0) continue;
            if (S_ISDIR(st.st_mode)) {
                (void)nftw(argv[i], nftw_residency_cb, 32, FTW_PHYS);
            } else if (S_ISREG(st.st_mode)) {
                check_file_residency(argv[i], &g_stats);
            }
        }
        final_stats = g_stats;
        if (final_stats.resident_pages == 0) {
            break;
        }
    }

    double pct = (final_stats.total_pages > 0)
                     ? (100.0 * (double)final_stats.resident_pages / (double)final_stats.total_pages)
                     : 0.0;
    printf("{\"op\":\"cold\",\"files\":%llu,\"bytes\":%llu,"
           "\"resident_pages\":%llu,\"total_pages\":%llu,"
           "\"residency_pct\":%.3f,\"mincore_errors\":%llu}\n",
           (unsigned long long)final_stats.files,
           (unsigned long long)final_stats.bytes,
           (unsigned long long)final_stats.resident_pages,
           (unsigned long long)final_stats.total_pages,
           pct,
           (unsigned long long)final_stats.mincore_errors);
    return 0;
}

/* ============================================================================
 * CPU Affinity Parsing & Direct execve Measurement
 * ========================================================================= */

static int parse_cpu_list(const char *spec, cpu_set_t *mask) {
    CPU_ZERO(mask);
    if (!spec || spec[0] == '\0') return -1;

    long ncpu_raw = sysconf(_SC_NPROCESSORS_ONLN);
    int max_cpu = (ncpu_raw > 0 && ncpu_raw < CPU_SETSIZE) ? (int)ncpu_raw : CPU_SETSIZE;

    const char *p = spec;
    int added = 0;
    while (*p != '\0') {
        while (*p == ',' || isspace((unsigned char)*p)) p++;
        if (*p == '\0') break;

        char *end = NULL;
        long lo = strtol(p, &end, 10);
        if (end == p || lo < 0 || lo >= CPU_SETSIZE) return -1;
        long hi = lo;
        long step = 1;
        p = end;

        if (*p == '-') {
            p++;
            hi = strtol(p, &end, 10);
            if (end == p || hi < lo || hi >= CPU_SETSIZE) return -1;
            p = end;
            if (*p == ':') {
                p++;
                step = strtol(p, &end, 10);
                if (end == p || step <= 0) return -1;
                p = end;
            }
        }
        if (*p != '\0' && *p != ',') return -1;

        for (long c = lo; c <= hi; c += step) {
            if (c < max_cpu) {
                CPU_SET((int)c, mask);
                added++;
            }
        }
    }

    if (added == 0) {
        /* Fallback to CPU 0 if requested core list was beyond online count */
        CPU_SET(0, mask);
    }
    return 0;
}

static void exec_direct(char *const argv[]) {
    const char *cmd = argv[0];
    if (strchr(cmd, '/') != NULL) {
        execve(cmd, argv, environ);
        _exit(errno == ENOENT ? 127 : 126);
    }

    const char *path_env = getenv("PATH");
    if (!path_env || path_env[0] == '\0') {
        path_env = "/usr/bin:/bin";
    }
    size_t cmd_len = strlen(cmd);
    const char *p = path_env;
    char candidate[4096];

    while (*p != '\0') {
        const char *colon = strchr(p, ':');
        size_t dir_len = colon ? (size_t)(colon - p) : strlen(p);
        if (dir_len == 0) {
            if (cmd_len + 2 < sizeof(candidate)) {
                snprintf(candidate, sizeof(candidate), "./%s", cmd);
                execve(candidate, argv, environ);
            }
        } else if (dir_len + 1 + cmd_len + 1 <= sizeof(candidate)) {
            memcpy(candidate, p, dir_len);
            candidate[dir_len] = '/';
            memcpy(candidate + dir_len + 1, cmd, cmd_len + 1);
            execve(candidate, argv, environ);
        }
        if (!colon) break;
        p = colon + 1;
    }
    _exit(127);
}

static uint64_t monotonic_raw_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0) {
        clock_gettime(CLOCK_MONOTONIC, &ts);
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmd_exec(int argc, char **argv) {
    const char *cpu_spec = NULL;
    const char *stdout_path = "/dev/null";
    const char *stderr_path = NULL;
    int cmd_idx = -1;

    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--") == 0) {
            cmd_idx = i + 1;
            break;
        } else if (strcmp(argv[i], "--cpu") == 0 && i + 1 < argc) {
            cpu_spec = argv[++i];
        } else if (strcmp(argv[i], "--stdout") == 0 && i + 1 < argc) {
            stdout_path = argv[++i];
        } else if (strcmp(argv[i], "--stderr") == 0 && i + 1 < argc) {
            stderr_path = argv[++i];
        } else {
            fprintf(stderr, "cache-ctl exec: unknown option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (cmd_idx < 0 || cmd_idx >= argc) {
        fprintf(stderr, "Usage: cache-ctl exec [--cpu <list>] [--stdout <path|null>] [--stderr <path|null>] -- <cmd...>\n");
        return 2;
    }

    cpu_set_t mask;
    int use_affinity = 0;
    if (cpu_spec != NULL && strcmp(cpu_spec, "all") != 0 && strcmp(cpu_spec, "none") != 0) {
        if (parse_cpu_list(cpu_spec, &mask) != 0) {
            fprintf(stderr, "cache-ctl exec: invalid --cpu list '%s'\n", cpu_spec);
            return 2;
        }
        use_affinity = 1;
    }

    const char *eff_stdout = (strcmp(stdout_path, "null") == 0) ? "/dev/null" : stdout_path;
    const char *eff_stderr = (stderr_path && strcmp(stderr_path, "null") == 0) ? "/dev/null" : stderr_path;

    uint64_t t0 = monotonic_raw_ns();
    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "cache-ctl exec: fork failed: %s\n", strerror(errno));
        return 1;
    }

    if (pid == 0) {
        if (use_affinity) {
            (void)sched_setaffinity(0, sizeof(mask), &mask);
        }
        if (eff_stdout != NULL && strcmp(eff_stdout, "inherit") != 0) {
            int out_fd = open(eff_stdout, O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (out_fd < 0) _exit(125);
            if (dup2(out_fd, STDOUT_FILENO) < 0) _exit(125);
            close(out_fd);
        }
        if (eff_stderr != NULL && strcmp(eff_stderr, "inherit") != 0) {
            int err_fd = open(eff_stderr, O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (err_fd < 0) _exit(125);
            if (dup2(err_fd, STDERR_FILENO) < 0) _exit(125);
            close(err_fd);
        }
        exec_direct(&argv[cmd_idx]);
    }

    int status = 0;
    struct rusage ru;
    memset(&ru, 0, sizeof(ru));
    pid_t wpid;
    do {
        wpid = wait4(pid, &status, 0, &ru);
    } while (wpid < 0 && errno == EINTR);
    uint64_t t1 = monotonic_raw_ns();

    if (wpid < 0) {
        fprintf(stderr, "cache-ctl exec: wait4 failed: %s\n", strerror(errno));
        return 1;
    }

    int exit_code = -1;
    int term_sig = 0;
    if (WIFEXITED(status)) {
        exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        term_sig = WTERMSIG(status);
        exit_code = 128 + term_sig;
    }

    uint64_t elapsed_ns = (t1 >= t0) ? (t1 - t0) : 0;
    double elapsed_ms = (double)elapsed_ns / 1e6;
    double utime_ms = (double)ru.ru_utime.tv_sec * 1000.0 + (double)ru.ru_utime.tv_usec / 1000.0;
    double stime_ms = (double)ru.ru_stime.tv_sec * 1000.0 + (double)ru.ru_stime.tv_usec / 1000.0;
    long maxrss_kb = ru.ru_maxrss; /* KiB on Linux */

    printf("{\"op\":\"exec\",\"exit_code\":%d,\"signal\":%d,"
           "\"elapsed_ns\":%llu,\"elapsed_ms\":%.6f,"
           "\"maxrss_kb\":%ld,\"utime_ms\":%.3f,\"stime_ms\":%.3f}\n",
           exit_code,
           term_sig,
           (unsigned long long)elapsed_ns,
           elapsed_ms,
           maxrss_kb,
           utime_ms,
           stime_ms);
    return 0;
}

int main(int argc, char **argv) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps > 0) g_page_size = ps;

    if (argc < 2) {
        fprintf(stderr,
                "Usage:\n"
                "  %s warm <path...>\n"
                "  %s cold <path...>\n"
                "  %s exec [--cpu <core_list>] [--stdout <file|null>] [--stderr <file|null>] -- <cmd...>\n",
                argv[0], argv[0], argv[0]);
        return 2;
    }

    if (strcmp(argv[1], "warm") == 0) {
        return cmd_warm(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "cold") == 0) {
        return cmd_cold(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "exec") == 0) {
        return cmd_exec(argc - 2, argv + 2);
    }

    fprintf(stderr, "cache-ctl: unknown subcommand '%s'\n", argv[1]);
    return 2;
}
