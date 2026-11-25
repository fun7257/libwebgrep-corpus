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
 *   cache-ctl cold [--evict-only] [--allow-tmpfs] <path...>
 *       Verifies target filesystems are not tmpfs/ramfs (unless --allow-tmpfs),
 *       recursively invokes posix_fadvise(POSIX_FADV_DONTNEED) to evict file
 *       data pages without root, and (unless --evict-only) verifies post-eviction
 *       mincore(2) residency <= 1.0% on non-empty regular files.
 *
 *   cache-ctl exec [--cpu <core_list>] [--stdout <file_or_null>] [--stderr <file_or_null>] -- <cmd...>
 *       Validates and pins CPU affinity via sched_setaffinity BEFORE fork() and
 *       CLOCK_MONOTONIC_RAW t0 timing start, redirects stdout/stderr, executes
 *       <cmd...> directly via execve(2) (zero /bin/sh overhead), measures
 *       elapsed ns + wait4(2) rusage (maxrss_kb, utime_ms, stime_ms), and emits
 *       a single JSON line.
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
#include <sys/vfs.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

#ifndef TMPFS_MAGIC
#define TMPFS_MAGIC 0x01021994UL
#endif
#ifndef RAMFS_MAGIC
#define RAMFS_MAGIC 0x858458f6UL
#endif

/* ============================================================================
 * Page-Cache Warmup, Eviction, & mincore(2) Accounting
 * ========================================================================= */

typedef struct {
    uint64_t files;
    uint64_t bytes;
    uint64_t resident_pages;
    uint64_t total_pages;
    uint64_t mincore_errors;
    uint64_t fadvise_errors;
    int saw_tmpfs;
    int allow_tmpfs;
    int aborted_tmpfs;
} cache_stats_t;

static cache_stats_t g_stats;
static long g_page_size = 4096;

static int is_ram_backed_fd(int fd, unsigned long *out_magic) {
    struct statfs sfs;
    if (fstatfs(fd, &sfs) != 0) {
        if (out_magic) *out_magic = 0;
        return 0;
    }
    unsigned long ftype = (unsigned long)sfs.f_type;
    if (out_magic) *out_magic = ftype;
    return (ftype == (unsigned long)TMPFS_MAGIC || ftype == (unsigned long)RAMFS_MAGIC);
}

static int check_path_not_tmpfs(const char *fpath, int allow_tmpfs, int *saw_tmpfs) {
    int fd = open(fpath, O_RDONLY);
    if (fd < 0) return 0;
    unsigned long magic = 0;
    int ram_backed = is_ram_backed_fd(fd, &magic);
    close(fd);
    if (ram_backed) {
        if (saw_tmpfs) *saw_tmpfs = 1;
        if (!allow_tmpfs) {
            fprintf(stderr,
                    "cache-ctl cold: '%s' resides on RAM-backed filesystem (f_type=0x%lx, tmpfs/ramfs); "
                    "page-cache eviction is ineffective (pass --allow-tmpfs to override)\n",
                    fpath, magic);
            return -1;
        }
    }
    return 0;
}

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

static int evict_single_file(const char *fpath, cache_stats_t *st_acc) {
    int fd = open(fpath, O_RDONLY);
    if (fd < 0) return 0;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return 0;
    }

    unsigned long magic = 0;
    if (is_ram_backed_fd(fd, &magic)) {
        st_acc->saw_tmpfs = 1;
        if (!st_acc->allow_tmpfs) {
            st_acc->aborted_tmpfs = 1;
            fprintf(stderr,
                    "cache-ctl cold: '%s' resides on RAM-backed filesystem (f_type=0x%lx, tmpfs/ramfs); "
                    "page-cache eviction is ineffective (pass --allow-tmpfs to override)\n",
                    fpath, magic);
            close(fd);
            return -1;
        }
    }

    st_acc->files++;
    st_acc->bytes += (uint64_t)st.st_size;

    int rc = posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
    if (rc != 0) {
        st_acc->fadvise_errors++;
        fprintf(stderr, "cache-ctl cold: posix_fadvise(DONTNEED) failed for '%s': %s\n",
                fpath, strerror(rc));
    }
    close(fd);
    return 0;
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
        if (evict_single_file(fpath, &g_stats) != 0) {
            return 1; /* stop nftw traversal immediately */
        }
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
    int allow_tmpfs = 0;
    int evict_only = 0;
    int path_start = 0;

    while (path_start < argc) {
        if (strcmp(argv[path_start], "--allow-tmpfs") == 0) {
            allow_tmpfs = 1;
            path_start++;
        } else if (strcmp(argv[path_start], "--evict-only") == 0) {
            evict_only = 1;
            path_start++;
        } else if (strcmp(argv[path_start], "--") == 0) {
            path_start++;
            break;
        } else if (argv[path_start][0] == '-' && argv[path_start][1] != '\0') {
            fprintf(stderr, "cache-ctl cold: unknown option '%s'\n", argv[path_start]);
            return 2;
        } else {
            break;
        }
    }

    int npaths = argc - path_start;
    char **paths = argv + path_start;
    if (npaths < 1) {
        fprintf(stderr, "Usage: cache-ctl cold [--evict-only] [--allow-tmpfs] <path...>\n");
        return 2;
    }

    /* Preflight stat + filesystem check on every top-level target */
    int saw_tmpfs_top = 0;
    for (int i = 0; i < npaths; ++i) {
        struct stat st;
        if (lstat(paths[i], &st) != 0) {
            fprintf(stderr, "cache-ctl cold: cannot stat '%s': %s\n", paths[i], strerror(errno));
            return 1;
        }
        if (check_path_not_tmpfs(paths[i], allow_tmpfs, &saw_tmpfs_top) != 0) {
            return 3;
        }
    }

    if (evict_only) {
        /* Single eviction pass only: avoids re-warming VFS dentry/inode slabs with a 2nd mmap+mincore walk. */
        memset(&g_stats, 0, sizeof(g_stats));
        g_stats.allow_tmpfs = allow_tmpfs;
        g_stats.saw_tmpfs = saw_tmpfs_top;

        for (int i = 0; i < npaths; ++i) {
            struct stat st;
            if (lstat(paths[i], &st) != 0) {
                fprintf(stderr, "cache-ctl cold: cannot stat '%s': %s\n", paths[i], strerror(errno));
                return 1;
            }
            if (S_ISDIR(st.st_mode)) {
                (void)nftw(paths[i], nftw_cold_cb, 32, FTW_PHYS);
            } else if (S_ISREG(st.st_mode)) {
                (void)evict_single_file(paths[i], &g_stats);
            }
            if (g_stats.aborted_tmpfs) {
                return 3;
            }
        }

        printf("{\"op\":\"cold\",\"evict_only\":true,\"tmpfs\":%s,"
               "\"files\":%llu,\"bytes\":%llu,"
               "\"resident_pages\":null,\"total_pages\":null,"
               "\"residency_pct\":null,\"mincore_errors\":0,"
               "\"fadvise_errors\":%llu}\n",
               g_stats.saw_tmpfs ? "true" : "false",
               (unsigned long long)g_stats.files,
               (unsigned long long)g_stats.bytes,
               (unsigned long long)g_stats.fadvise_errors);
        return (g_stats.fadvise_errors > 0) ? 1 : 0;
    }

    cache_stats_t final_stats;
    memset(&final_stats, 0, sizeof(final_stats));

    for (int attempt = 0; attempt < 3; ++attempt) {
        memset(&g_stats, 0, sizeof(g_stats));
        g_stats.allow_tmpfs = allow_tmpfs;
        g_stats.saw_tmpfs = saw_tmpfs_top;

        for (int i = 0; i < npaths; ++i) {
            struct stat st;
            if (lstat(paths[i], &st) != 0) {
                fprintf(stderr, "cache-ctl cold: cannot stat '%s': %s\n", paths[i], strerror(errno));
                return 1;
            }
            if (S_ISDIR(st.st_mode)) {
                (void)nftw(paths[i], nftw_cold_cb, 32, FTW_PHYS);
            } else if (S_ISREG(st.st_mode)) {
                (void)evict_single_file(paths[i], &g_stats);
            }
            if (g_stats.aborted_tmpfs) {
                return 3;
            }
        }
        /* Measure residency after eviction */
        g_stats.resident_pages = 0;
        g_stats.total_pages = 0;
        g_stats.mincore_errors = 0;
        for (int i = 0; i < npaths; ++i) {
            struct stat st;
            if (lstat(paths[i], &st) != 0) continue;
            if (S_ISDIR(st.st_mode)) {
                (void)nftw(paths[i], nftw_residency_cb, 32, FTW_PHYS);
            } else if (S_ISREG(st.st_mode)) {
                check_file_residency(paths[i], &g_stats);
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
    printf("{\"op\":\"cold\",\"evict_only\":false,\"tmpfs\":%s,"
           "\"files\":%llu,\"bytes\":%llu,"
           "\"resident_pages\":%llu,\"total_pages\":%llu,"
           "\"residency_pct\":%.3f,\"mincore_errors\":%llu,"
           "\"fadvise_errors\":%llu}\n",
           final_stats.saw_tmpfs ? "true" : "false",
           (unsigned long long)final_stats.files,
           (unsigned long long)final_stats.bytes,
           (unsigned long long)final_stats.resident_pages,
           (unsigned long long)final_stats.total_pages,
           pct,
           (unsigned long long)final_stats.mincore_errors,
           (unsigned long long)final_stats.fadvise_errors);

    if (final_stats.fadvise_errors > 0) {
        return 1;
    }
    if (!allow_tmpfs && final_stats.total_pages > 0 && pct > 1.0) {
        fprintf(stderr,
                "cache-ctl cold: post-eviction residency %.3f%% > 1.0%% (%llu/%llu pages remain resident)\n",
                pct,
                (unsigned long long)final_stats.resident_pages,
                (unsigned long long)final_stats.total_pages);
        return 1;
    }
    return 0;
}

/* ============================================================================
 * CPU Affinity Parsing & Direct execve Measurement
 * ========================================================================= */

static int parse_cpu_list(const char *spec, cpu_set_t *mask) {
    CPU_ZERO(mask);
    if (!spec || spec[0] == '\0') return -1;

    cpu_set_t allowed;
    CPU_ZERO(&allowed);
    int have_allowed = (sched_getaffinity(0, sizeof(allowed), &allowed) == 0);
    long ncpu_conf = sysconf(_SC_NPROCESSORS_CONF);
    int upper_bound = (ncpu_conf > 0 && ncpu_conf < CPU_SETSIZE) ? (int)ncpu_conf : CPU_SETSIZE;

    const char *p = spec;
    int added = 0;
    while (*p != '\0') {
        while (*p == ',' || isspace((unsigned char)*p)) p++;
        if (*p == '\0') break;

        char *end = NULL;
        long lo = strtol(p, &end, 10);
        if (end == p || lo < 0 || lo >= upper_bound) return -1;
        long hi = lo;
        long step = 1;
        p = end;

        if (*p == '-') {
            p++;
            hi = strtol(p, &end, 10);
            if (end == p || hi < lo || hi >= upper_bound) return -1;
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
            if (have_allowed && !CPU_ISSET((int)c, &allowed)) {
                return -1;
            }
            CPU_SET((int)c, mask);
            added++;
        }
    }

    if (added == 0) {
        return -1;
    }
    return 0;
}

static int resolve_exec_path(const char *cmd, char *out_buf, size_t out_cap) {
    if (!cmd || cmd[0] == '\0') return -1;
    if (strchr(cmd, '/') != NULL) {
        size_t len = strlen(cmd);
        if (len + 1 > out_cap) return -1;
        memcpy(out_buf, cmd, len + 1);
        return 0;
    }

    const char *path_env = getenv("PATH");
    if (!path_env || path_env[0] == '\0') {
        path_env = "/usr/bin:/bin";
    }
    size_t cmd_len = strlen(cmd);
    const char *p = path_env;
    while (*p != '\0') {
        const char *colon = strchr(p, ':');
        size_t dir_len = colon ? (size_t)(colon - p) : strlen(p);
        if (dir_len == 0) {
            if (cmd_len + 2 < out_cap) {
                snprintf(out_buf, out_cap, "./%s", cmd);
                if (access(out_buf, X_OK) == 0) return 0;
            }
        } else if (dir_len + 1 + cmd_len + 1 <= out_cap) {
            memcpy(out_buf, p, dir_len);
            out_buf[dir_len] = '/';
            memcpy(out_buf + dir_len + 1, cmd, cmd_len + 1);
            if (access(out_buf, X_OK) == 0) return 0;
        }
        if (!colon) break;
        p = colon + 1;
    }
    return -1;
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
    if (cpu_spec != NULL && strcmp(cpu_spec, "all") != 0 && strcmp(cpu_spec, "none") != 0) {
        if (parse_cpu_list(cpu_spec, &mask) != 0) {
            fprintf(stderr, "cache-ctl exec: invalid or offline/disallowed --cpu list '%s'\n", cpu_spec);
            return 2;
        }
        /* Apply CPU affinity BEFORE fork() and t0 so parent setup is outside elapsed_ns
         * and the child inherits the pinned affinity mask directly. */
        if (sched_setaffinity(0, sizeof(mask), &mask) != 0) {
            fprintf(stderr, "cache-ctl exec: sched_setaffinity('%s') failed: %s\n",
                    cpu_spec, strerror(errno));
            return 2;
        }
    }

    const char *eff_stdout = (strcmp(stdout_path, "null") == 0) ? "/dev/null" : stdout_path;
    const char *eff_stderr = (stderr_path && strcmp(stderr_path, "null") == 0) ? "/dev/null" : stderr_path;

    /* Pre-resolve executable path outside timed region */
    char resolved_path[4096];
    int resolved_ok = (resolve_exec_path(argv[cmd_idx], resolved_path, sizeof(resolved_path)) == 0);

    /* Pre-open redirected stdout/stderr descriptors outside timed region */
    int pre_out_fd = -1;
    int pre_err_fd = -1;
    if (eff_stdout != NULL && strcmp(eff_stdout, "inherit") != 0) {
        pre_out_fd = open(eff_stdout, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (pre_out_fd < 0) {
            fprintf(stderr, "cache-ctl exec: cannot open stdout '%s': %s\n", eff_stdout, strerror(errno));
            return 1;
        }
    }
    if (eff_stderr != NULL && strcmp(eff_stderr, "inherit") != 0) {
        pre_err_fd = open(eff_stderr, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (pre_err_fd < 0) {
            if (pre_out_fd >= 0) close(pre_out_fd);
            fprintf(stderr, "cache-ctl exec: cannot open stderr '%s': %s\n", eff_stderr, strerror(errno));
            return 1;
        }
    }

    uint64_t t0 = monotonic_raw_ns();
    pid_t pid = fork();
    if (pid < 0) {
        if (pre_out_fd >= 0) close(pre_out_fd);
        if (pre_err_fd >= 0) close(pre_err_fd);
        fprintf(stderr, "cache-ctl exec: fork failed: %s\n", strerror(errno));
        return 1;
    }

    if (pid == 0) {
        if (pre_out_fd >= 0) {
            if (dup2(pre_out_fd, STDOUT_FILENO) < 0) _exit(125);
            if (pre_out_fd != STDOUT_FILENO && pre_out_fd != pre_err_fd) close(pre_out_fd);
        }
        if (pre_err_fd >= 0) {
            if (dup2(pre_err_fd, STDERR_FILENO) < 0) _exit(125);
            if (pre_err_fd != STDERR_FILENO) close(pre_err_fd);
        }
        if (!resolved_ok) {
            _exit(127);
        }
        execve(resolved_path, &argv[cmd_idx], environ);
        _exit(errno == ENOENT ? 127 : 126);
    }

    if (pre_out_fd >= 0) close(pre_out_fd);
    if (pre_err_fd >= 0) close(pre_err_fd);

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
                "  %s cold [--evict-only] [--allow-tmpfs] <path...>\n"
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
