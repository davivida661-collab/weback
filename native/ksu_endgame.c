/*
 * Shared KernelSU endgame for both exploit paths.
 *
 * Extracted from the 99491 endgame so the 98260 path (run.sh + launcher)
 * and the 99491 path (endgame99491.c) use one implementation of: manager
 * discovery, module SHA-256 verification, ko_patch, module load, GRANT_ROOT,
 * ksud install, feature policy, and the final su/enforcing checks.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "ksu_endgame.h"

#define KSU_MAGIC1 0xdeadbeefU
#define KSU_MAGIC2 0xcafebabeU
#define KSU_IOCTL_GRANT_ROOT 0x4b01UL

extern int ko_patch_cli(int argc, char **argv);

/* ------------------------------------------------------------- feature policy */

/*
 * Applied after GRANT_ROOT.  su_request=0 denies unapproved apps silently
 * (no prompt), shell_su_adb_only=0 keeps su usable for app/Shizuku shell
 * processes, su_compat/sulog/zygisk keep the manager usable in this session.
 */
const struct ksu_feature ksu_feature_policy[] = {
    { "su_compat", "1" },
    { "su_request", "0" },
    { "sulog", "1" },
    { "shell_su_adb_only", "0" },
    { "zygisk", "1" },
    { "zygisk_next", "1" },
};
const size_t ksu_feature_policy_count =
    sizeof(ksu_feature_policy) / sizeof(ksu_feature_policy[0]);

/* --------------------------------------------------------------- state */

static char g_manager_pkg[128];
static char g_ksud[512];
static int g_su_ok;
static int g_bad_dispatch;
static int g_disable_modules;

const char *ksu_endgame_manager_pkg(void)
{
    return g_manager_pkg;
}

const char *ksu_endgame_ksud_path(void)
{
    return g_ksud;
}

void ksu_endgame_set_manager(const char *pkg)
{
    if (pkg && *pkg)
        snprintf(g_manager_pkg, sizeof(g_manager_pkg), "%s", pkg);
    else
        g_manager_pkg[0] = 0;
}

void ksu_endgame_set_ksud(const char *path)
{
    if (path && *path)
        snprintf(g_ksud, sizeof(g_ksud), "%s", path);
    else
        g_ksud[0] = 0;
}

void ksu_endgame_set_disable_modules(int on)
{
    g_disable_modules = on;
}

/* ---------------------------------------------------------------- SHA-256 */

struct sha256 {
    uint32_t h[8];
    uint64_t len;
    unsigned char buf[64];
    size_t used;
};

static const uint32_t sha_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static uint32_t ror32(uint32_t x, int n)
{
    return (x >> n) | (x << (32 - n));
}

static void sha256_block(struct sha256 *s, const unsigned char *p)
{
    uint32_t w[64], a, b, c, d, e, f, g, h;

    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
               ((uint32_t)p[i * 4 + 2] << 8) | p[i * 4 + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t x = w[i - 15], y = w[i - 2];

        w[i] = w[i - 16] + (ror32(x, 7) ^ ror32(x, 18) ^ (x >> 3)) + w[i - 7] +
               (ror32(y, 17) ^ ror32(y, 19) ^ (y >> 10));
    }
    a = s->h[0]; b = s->h[1]; c = s->h[2]; d = s->h[3];
    e = s->h[4]; f = s->h[5]; g = s->h[6]; h = s->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = h + (ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25)) +
                      ((e & f) ^ (~e & g)) + sha_k[i] + w[i];
        uint32_t t2 = (ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22)) +
                      ((a & b) ^ (a & c) ^ (b & c));

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d;
    s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}

static void sha256_init(struct sha256 *s)
{
    s->h[0] = 0x6a09e667; s->h[1] = 0xbb67ae85;
    s->h[2] = 0x3c6ef372; s->h[3] = 0xa54ff53a;
    s->h[4] = 0x510e527f; s->h[5] = 0x9b05688c;
    s->h[6] = 0x1f83d9ab; s->h[7] = 0x5be0cd19;
    s->len = 0;
    s->used = 0;
}

static void sha256_update(struct sha256 *s, const unsigned char *p, size_t n)
{
    s->len += n;
    while (n) {
        size_t k = 64 - s->used;

        if (k > n)
            k = n;
        memcpy(s->buf + s->used, p, k);
        s->used += k;
        p += k;
        n -= k;
        if (s->used == 64) {
            sha256_block(s, s->buf);
            s->used = 0;
        }
    }
}

static void sha256_final(struct sha256 *s, unsigned char out[32])
{
    uint64_t bits = s->len * 8;
    unsigned char pad[72];
    size_t padlen = (s->used < 56) ? (56 - s->used) : (120 - s->used);

    memset(pad, 0, sizeof(pad));
    pad[0] = 0x80;
    for (int i = 0; i < 8; i++)
        pad[padlen + i] = (unsigned char)(bits >> (56 - 8 * i));
    sha256_update(s, pad, padlen + 8);
    for (int i = 0; i < 8; i++) {
        out[i * 4] = (unsigned char)(s->h[i] >> 24);
        out[i * 4 + 1] = (unsigned char)(s->h[i] >> 16);
        out[i * 4 + 2] = (unsigned char)(s->h[i] >> 8);
        out[i * 4 + 3] = (unsigned char)s->h[i];
    }
}

int ksu_endgame_sha256_file(const char *path, char hex[65])
{
    unsigned char buf[65536], dig[32];
    struct sha256 s;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n;

    if (fd < 0)
        return -1;
    sha256_init(&s);
    while ((n = read(fd, buf, sizeof(buf))) > 0)
        sha256_update(&s, buf, (size_t)n);
    close(fd);
    if (n < 0)
        return -1;
    sha256_final(&s, dig);
    for (int i = 0; i < 32; i++)
        sprintf(hex + i * 2, "%02x", dig[i]);
    hex[64] = 0;
    return 0;
}

int ksu_endgame_verify_hash(const char *path, const char *expected_hex)
{
    char actual[65];

    if (!expected_hex || !*expected_hex)
        return 0;
    if (ksu_endgame_sha256_file(path, actual) != 0)
        return -1;
    if (strcmp(actual, expected_hex) != 0) {
        printf("[-] module hash mismatch: %s\n", actual);
        printf("[-] expected %s; refusing to load\n", expected_hex);
        return -1;
    }
    printf("[ksu] module sha256=%s\n", actual);
    return 0;
}

int ksu_endgame_lookup_hash(const char *manifest, const char *rel, char out[65])
{
    FILE *f = fopen(manifest, "r");
    char line[512];

    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f)) {
        char hash[65], path[256];

        if (sscanf(line, "%64s %255s", hash, path) == 2 &&
            strcmp(path, rel) == 0) {
            snprintf(out, 65, "%s", hash);
            fclose(f);
            return 0;
        }
    }
    fclose(f);
    return -1;
}

/* --------------------------------------------------------------- helpers */

static long now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static int copy_file(const char *src, const char *dst, int mode)
{
    unsigned char buf[65536];
    int in = open(src, O_RDONLY | O_CLOEXEC);
    int out;
    ssize_t n;

    if (in < 0)
        return -1;
    out = open(dst, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, mode);
    if (out < 0) {
        close(in);
        return -1;
    }
    while ((n = read(in, buf, sizeof(buf))) > 0) {
        unsigned char *p = buf;
        ssize_t left = n;

        while (left > 0) {
            ssize_t w = write(out, p, (size_t)left);

            if (w <= 0) {
                close(in);
                close(out);
                return -1;
            }
            p += w;
            left -= w;
        }
    }
    close(in);
    close(out);
    if (n < 0)
        return -1;
    chmod(dst, mode);
    return 0;
}

static int run_argv(char *const av[], char *out, size_t cap, long timeout_ms)
{
    int op[2] = { -1, -1 };
    pid_t p;
    long dl;
    size_t used = 0;
    int st = -1;

    if (out && cap) {
        if (pipe(op) != 0)
            return -1;
    }
    p = fork();
    if (p == 0) {
        if (op[1] >= 0) {
            dup2(op[1], STDOUT_FILENO);
            dup2(op[1], STDERR_FILENO);
            close(op[0]);
            close(op[1]);
        }
        execv(av[0], av);
        _exit(127);
    }
    if (p < 0)
        return -1;
    if (op[1] >= 0)
        close(op[1]);
    if (op[0] >= 0)
        fcntl(op[0], F_SETFL, O_NONBLOCK);
    dl = now_ms() + timeout_ms;
    while (now_ms() < dl) {
        int w = waitpid(p, &st, WNOHANG);

        if (w == p)
            break;
        if (op[0] >= 0 && out && used + 1 < cap) {
            ssize_t r = read(op[0], out + used, cap - 1 - used);

            if (r > 0)
                used += (size_t)r;
        } else if (op[0] >= 0) {
            char tmp[512];

            (void)!read(op[0], tmp, sizeof(tmp));
        }
        usleep(20000);
    }
    if (st < 0 || !WIFEXITED(st)) {
        kill(p, SIGKILL);
        waitpid(p, &st, 0);
        if (op[0] >= 0)
            close(op[0]);
        if (out && cap)
            out[used] = 0;
        return -1;
    }
    if (op[0] >= 0) {
        for (;;) {
            ssize_t r;

            if (out && used + 1 < cap) {
                r = read(op[0], out + used, cap - 1 - used);
                if (r <= 0)
                    break;
                used += (size_t)r;
            } else {
                char tmp[512];

                if (read(op[0], tmp, sizeof(tmp)) <= 0)
                    break;
            }
        }
        close(op[0]);
    }
    if (out && cap)
        out[used] = 0;
    return WEXITSTATUS(st);
}

/* Locate a KernelSU `su` binary. Late-load installs it at
 * /data/adb/ksu/bin/su (a symlink to /data/adb/ksud, created by
 * stage_install); /system/bin/su only exists on GKI/OneSU builds that
 * install it system-wide. Hardcoding /system/bin/su made every probe
 * fail with exit 127 ("su: inaccessible or not found") on devices like
 * the Galaxy A17 even though the module was live and ksud was staged.
 * Probe all known locations, preferring the late-load one. */
static const char *ksu_su_path(void)
{
    static const char *candidates[] = {
        "/data/adb/ksu/bin/su",
        "/data/adb/ksu/bin/ksud",
        "/system/bin/su",
        "/system/xbin/su",
        "/data/adb/su",
        NULL
    };
    int i;

    /* No caching: stage_install creates /data/adb/ksu/bin/su during the
     * run, so a path probed too early must not stick for later probes. */
    for (i = 0; candidates[i]; i++) {
        if (access(candidates[i], X_OK) == 0)
            return candidates[i];
    }
    return NULL;
}

static int run_su_cmd(const char *cmd, char *out, size_t cap, long timeout_ms)
{
    const char *su = ksu_su_path();
    char *av[4];

    if (!su) {
        if (out && cap)
            out[0] = 0;
        return -1;
    }
    av[0] = (char *)su;
    av[1] = (char *)"-c";
    av[2] = (char *)cmd;
    av[3] = NULL;
    return run_argv(av, out, cap, timeout_ms);
}

/* Run a shell command as root: through su when the KernelSU channel is
 * usable, otherwise from the current (GRANT_ROOT) root creds. */
static int stage_cmd(const char *cmd, char *out, size_t cap, long timeout_ms)
{
    char *av[4];

    if (g_su_ok) {
        const char *su = ksu_su_path();

        if (su) {
            av[0] = (char *)su;
            av[1] = (char *)"-c";
            av[2] = (char *)cmd;
            av[3] = NULL;
            return run_argv(av, out, cap, timeout_ms);
        }
    }
    av[0] = (char *)"/system/bin/sh";
    av[1] = (char *)"-c";
    av[2] = (char *)cmd;
    av[3] = NULL;
    return run_argv(av, out, cap, timeout_ms);
}

int ksu_endgame_su_cmd(const char *cmd, char *out, size_t cap)
{
    return run_su_cmd(cmd, out, cap, 10000);
}

int ksu_endgame_module_live(void)
{
    FILE *f = fopen("/proc/modules", "r");
    char line[256];
    int live = 0;

    if (!f)
        return 0;
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "kernelsu ", 9)) {
            live = 1;
            break;
        }
    }
    fclose(f);
    return live;
}

int ksu_endgame_grant_root(void)
{
    int fd = -1;
    long rc, g;

    /* Try prctl-based KernelSU grant first (works on newer KSU/OneSU forks). */
    errno = 0;
    rc = syscall(SYS_prctl, 0xdeadbeefu, 0u, 0u, 0u, 0u);
    printf("[ksu] prctl grant rc=%ld errno=%d uid=%d euid=%d\n", rc, errno,
           (int)getuid(), (int)geteuid());
    if (geteuid() == 0)
        return 0;

    errno = 0;
    rc = syscall(SYS_reboot, KSU_MAGIC1, KSU_MAGIC2, 0, &fd);
    printf("[ksu] grant fd rc=%ld errno=%d fd=%d\n", rc, errno, fd);
    if (rc < 0 || fd < 0)
        return (geteuid() == 0) ? 0 : -1;
    errno = 0;
    g = ioctl(fd, KSU_IOCTL_GRANT_ROOT, 0);
    printf("[ksu] GRANT_ROOT rc=%ld errno=%d uid=%d euid=%d\n", g, errno,
           (int)getuid(), (int)geteuid());
    close(fd);
    return g == 0 ? 0 : -1;
}

static int self_dir(char *out, size_t cap)
{
    ssize_t n = readlink("/proc/self/exe", out, cap - 1);
    char *slash;

    if (n <= 0)
        return -1;
    out[n] = 0;
    slash = strrchr(out, '/');
    if (!slash)
        return -1;
    *slash = 0;
    return 0;
}

/* --------------------------------------------------------------- manager */

static int manager_dir_ok(const char *dir, const char *pkg, char *apk,
                          size_t apkcap)
{
    static const char *rel[] = {
        "/lib/arm64/libksud.so",
        "/lib/arm64-v8a/libksud.so",
    };
    char p[1024];

    snprintf(p, sizeof(p), "%s/base.apk", dir);
    if (access(p, R_OK) != 0)
        return -1;
    for (size_t i = 0; i < sizeof(rel) / sizeof(rel[0]); i++) {
        char lp[1200];

        snprintf(lp, sizeof(lp), "%s%s", dir, rel[i]);
        if (access(lp, R_OK) == 0) {
            snprintf(apk, apkcap, "%s", p);
            return 0;
        }
    }
    (void)pkg;
    return -1;
}

/* Locate an installed manager package.  `pm path` can take several seconds
 * when the system is loaded, so the /data/app scan is authoritative and
 * `pm` is only a fallback. */
static int find_manager_for_pkg(const char *pkg, char *apk, size_t apkcap,
                                char *lib, size_t libcap, int *appid)
{
    char out[2048] = "";
    char *av[] = { (char *)"/system/bin/pm", (char *)"path",
                   (char *)pkg, NULL };
    char *line, *dir;
    struct stat st;
    int app_uid = -1;
    size_t plen = strlen(pkg);
    char dpath[256];
    static const char *cand[] = {
        "/lib/arm64/libksud.so",
        "/lib/arm64-v8a/libksud.so",
    };

    apk[0] = 0;
    {
        DIR *d = opendir("/data/app");
        struct dirent *e;

        if (d) {
            while ((e = readdir(d)) != NULL) {
                char sub[1024];
                struct stat dst;

                if (e->d_name[0] == '.')
                    continue;
                if (strncmp(e->d_name, pkg, plen) == 0 &&
                    e->d_name[plen] == '-') {
                    snprintf(sub, sizeof(sub), "/data/app/%s", e->d_name);
                    if (manager_dir_ok(sub, pkg, apk, apkcap) == 0)
                        break;
                } else {
                    char s1[1024];
                    DIR *d2;
                    struct dirent *e2;

                    snprintf(s1, sizeof(s1), "/data/app/%s", e->d_name);
                    if (stat(s1, &dst) != 0 || !S_ISDIR(dst.st_mode))
                        continue;
                    d2 = opendir(s1);
                    if (!d2)
                        continue;
                    while ((e2 = readdir(d2)) != NULL) {
                        if (strncmp(e2->d_name, pkg, plen) == 0 &&
                            e2->d_name[plen] == '-') {
                            snprintf(sub, sizeof(sub), "%s/%s", s1,
                                     e2->d_name);
                            if (manager_dir_ok(sub, pkg, apk, apkcap) == 0)
                                break;
                            sub[0] = 0;
                        }
                    }
                    closedir(d2);
                    if (sub[0])
                        break;
                }
            }
            closedir(d);
        }
    }
    if (!apk[0]) {
        int rr;

        rr = run_argv(av, out, sizeof(out), 30000);
        if (rr != 0)
            return -1;
        line = strstr(out, "package:");
        if (!line)
            return -1;
        line += 8;
        for (char *p = line; *p; p++) {
            if (*p == '\n' || *p == '\r') {
                *p = 0;
                break;
            }
        }
        if (strncmp(line, "/data/app/", 10) != 0)
            return -1;
        snprintf(apk, apkcap, "%s", line);
    }
    if (stat(apk, &st) != 0)
        return -1;
    /*
     * The APK file is owned by system (uid 1000) on modern Android, so
     * stat() gives appid 1000, not the manager's appid. That wrong value
     * gets seeded into ksu_manager_appid and the real manager is never
     * crowned. Resolve the true uid from /data/system/packages.list
     * (format: "<pkg> <uid> ..."), falling back to the data dir owner.
     */
    *appid = (int)(st.st_uid % 100000u);
    {
        FILE *pf = fopen("/data/system/packages.list", "r");

        if (pf) {
            char line[512];

            while (fgets(line, sizeof(line), pf)) {
                char pbuf[256];
                long u = -1;
                char *sp;

                if (sscanf(line, "%255s %ld", pbuf, &u) == 2 &&
                    strcmp(pbuf, pkg) == 0 && u > 0) {
                    *appid = (int)(u % 100000);
                    break;
                }
                (void)sp;
            }
            fclose(pf);
        }
    }
    if (*appid <= 0 || *appid >= 100000 || *appid == 1000) {
        snprintf(dpath, sizeof(dpath), "/data/user/0/%s", pkg);
        if (stat(dpath, &st) == 0)
            app_uid = (int)(st.st_uid % 100000u);
        else {
            snprintf(dpath, sizeof(dpath), "/data/data/%s", pkg);
            if (stat(dpath, &st) == 0)
                app_uid = (int)(st.st_uid % 100000u);
        }
        if (app_uid > 0 && app_uid < 100000 && app_uid != 1000)
            *appid = app_uid;
    }
    printf("[ksu] manager %s resolved appid=%d\n", pkg, *appid);
    snprintf(lib, libcap, "%s", apk);
    dir = strrchr(lib, '/');
    if (!dir)
        return -1;
    *dir = 0;
    {
        char dirbuf[1024];

        snprintf(dirbuf, sizeof(dirbuf), "%s", lib);
        for (size_t i = 0; i < sizeof(cand) / sizeof(cand[0]); i++) {
            int ac;

            snprintf(lib, libcap, "%s%s", dirbuf, cand[i]);
            ac = access(lib, R_OK);
            if (ac == 0)
                return 0;
        }
    }
    return -1;
}

static int find_manager(const char *want, const char *libenv, int env_appid,
                        char *apk, size_t apkcap, char *lib, size_t libcap,
                        int *appid)
{
    static const char *known[] = {
        "com.rifsxd.ksunext",
        "me.weishu.kernelsu",
        "com.derq31.kernelsu",
        "com.kowx712.kernelsu",
        "com.sukisu.ultra",
        "com.resukisu.resukisu",
        "com.king.kernelsu",
        "com.dark.ksu.manager",
        NULL
    };

    if (want && *want) {
        int found = find_manager_for_pkg(want, apk, apkcap, lib, libcap, appid);
        if (libenv && access(libenv, R_OK) == 0) {
            snprintf(lib, libcap, "%s", libenv);
            if (found != 0 && env_appid > 0)
                *appid = env_appid;
            if (found != 0)
                snprintf(apk, apkcap, "%s", want);
            return 0;
        }
        if (found == 0)
            return 0;
        /* last resort: manager appid from env but no lib path */
        if (env_appid > 0) {
            *appid = env_appid;
            snprintf(apk, apkcap, "%s", want);
        }
        return -1;
    }
    if (libenv && access(libenv, R_OK) == 0) {
        /* trust env lib path and infer appid from manager package if given */
        snprintf(lib, libcap, "%s", libenv);
        *appid = env_appid > 0 ? env_appid : 0;
        for (int i = 0; known[i]; i++) {
            char tapk[1024], tlib[1024];
            int ta = 0;
            if (find_manager_for_pkg(known[i], tapk, sizeof(tapk), tlib, sizeof(tlib), &ta) == 0) {
                snprintf(apk, apkcap, "%s", tapk);
                if (env_appid <= 0) *appid = ta;
                snprintf(lib, libcap, "%s", libenv);
                return 0;
            }
        }
        return 0;
    }
    for (int i = 0; known[i]; i++) {
        if (find_manager_for_pkg(known[i], apk, apkcap, lib, libcap, appid) == 0)
            return 0;
    }
    return -1;
}

int ksu_endgame_find_manager(const char *want_pkg, const char *want_lib,
                             int want_appid, char *apk, size_t apkcap,
                             char *lib, size_t libcap, int *appid)
{
    return find_manager(want_pkg, want_lib, want_appid, apk, apkcap, lib,
                        libcap, appid);
}

/* ------------------------------------------------------------- materialize */

int ksu_endgame_materialize(const struct ksu_endgame_config *cfg)
{
    char apk[1024], manager_lib[1024];
    char slide[32];
    char *patch_av[7];
    int appid = cfg->manager_appid;

    if (!cfg || !cfg->module || !cfg->syms || !cfg->release ||
        !cfg->patched || !cfg->ksud) {
        printf("[-] ksu materialize config incomplete\n");
        return -1;
    }
    if (find_manager(cfg->manager_pkg, cfg->manager_lib, cfg->manager_appid,
                     apk, sizeof(apk), manager_lib, sizeof(manager_lib),
                     &appid) != 0) {
        printf("[-] no usable KernelSU manager/libksud.so found%s%s\n",
               cfg->manager_pkg ? " for " : "",
               cfg->manager_pkg ? cfg->manager_pkg : "");
        return -1;
    }
    if (cfg->manager_pkg && *cfg->manager_pkg)
        snprintf(g_manager_pkg, sizeof(g_manager_pkg), "%s", cfg->manager_pkg);
    printf("[ksu] manager=%s appid=%d lib=%s\n",
           cfg->manager_pkg && *cfg->manager_pkg ? cfg->manager_pkg : "(auto)",
           appid, manager_lib);

    if (ksu_endgame_verify_hash(cfg->module, cfg->module_sha256) != 0)
        return -1;

    snprintf(g_ksud, sizeof(g_ksud), "%s", cfg->ksud);
    if (copy_file(manager_lib, g_ksud, 0755) != 0) {
        printf("[-] cannot stage ksud at %s\n", g_ksud);
        return -1;
    }
    printf("[ksu] ksud=%s\n", g_ksud);

    snprintf(slide, sizeof(slide), "%#llx", cfg->slide);
    unlink(cfg->patched);
    patch_av[0] = (char *)"ko_patch";
    patch_av[1] = (char *)cfg->module;
    patch_av[2] = (char *)cfg->patched;
    patch_av[3] = (char *)cfg->syms;
    patch_av[4] = slide;
    patch_av[5] = (char *)cfg->release;
    patch_av[6] = NULL;

    /* ko_patch reads this to seed ksu_manager_appid for late-load. */
    if (appid > 0) {
        char nbuf[24];

        snprintf(nbuf, sizeof(nbuf), "%d", appid);
        setenv("CVE_KSU_MANAGER_APPID", nbuf, 1);
    }
    printf("[ksu] patching module slide=%s appid=%d\n", slide, appid);
    if (ko_patch_cli(6, patch_av) != 0) {
        printf("[-] ko_patch failed; refusing to load an unpatched module\n");
        unlink(cfg->patched);
        return -1;
    }
    chmod(cfg->patched, 0644);
    setenv("CVE_KSU_PATCHED", cfg->patched, 1);
    printf("[ksu] module patched: %s\n", cfg->patched);
    return 0;
}

/* ----------------------------------------------------------- child loader */

int ksu_endgame_load_fd(int fd, const void *buf, size_t len,
                        int *init_ret, int *init_errno,
                        int *finit_ret, int *finit_errno)
{
    long rc;
    int err;

    if (init_ret)
        *init_ret = 0;
    if (init_errno)
        *init_errno = 0;
    if (finit_ret)
        *finit_ret = 0;
    if (finit_errno)
        *finit_errno = 0;
    if (buf && len) {
        errno = 0;
        rc = syscall(SYS_init_module, buf, len, "allow_shell=1");
        err = errno;
        if (init_ret)
            *init_ret = (int)rc;
        if (init_errno)
            *init_errno = err;
        printf("[ksu] init_module rc=%ld errno=%d\n", rc, err);
        if (rc == 0)
            return 0;
    }
    if (fd >= 0) {
        errno = 0;
        rc = syscall(SYS_finit_module, fd, "allow_shell=1", 0);
        err = errno;
        if (finit_ret)
            *finit_ret = (int)rc;
        if (finit_errno)
            *finit_errno = err;
        printf("[ksu] finit_module rc=%ld errno=%d\n", rc, err);
        if (rc == 0)
            return 0;
    }
    return -1;
}

int ksu_endgame_load_module(const char *path)
{
    unsigned char *img = NULL;
    ssize_t n;
    int fd, err;
    long rc;

    if (!path || !*path) {
        printf("[-] module path missing\n");
        return -1;
    }
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        printf("[-] open %s failed errno=%d\n", path, errno);
        return -1;
    }
    errno = 0;
    rc = syscall(SYS_finit_module, fd, "allow_shell=1", 0);
    err = errno;
    close(fd);
    printf("[ksu] finit_module rc=%ld errno=%d\n", rc, err);
    if (rc != 0) {
        struct stat st;
        int f = open(path, O_RDONLY | O_CLOEXEC);

        if (f >= 0 && fstat(f, &st) == 0 && st.st_size > 0) {
            img = malloc((size_t)st.st_size);
            if (img) {
                size_t used = 0;

                while (used < (size_t)st.st_size &&
                       (n = read(f, img + used, (size_t)st.st_size - used)) > 0)
                    used += (size_t)n;
                if (used == (size_t)st.st_size) {
                    errno = 0;
                    rc = syscall(SYS_init_module, img, used,
                                 "allow_shell=1");
                    printf("[ksu] init_module rc=%ld errno=%d\n", rc, errno);
                }
                free(img);
            }
        }
        if (f >= 0)
            close(f);
    }
    if (rc != 0)
        return -1;
    ksu_endgame_dump_kmsg("load");
    return 0;
}

/* ----------------------------------------------------------- stage install */

static void feature_policy_cmd(char *out, size_t cap)
{
    size_t used = 0;

    out[0] = 0;
    for (size_t i = 0; i < ksu_feature_policy_count; i++) {
        int n = snprintf(out + used, cap - used,
                         "/data/adb/ksud feature set %s %s 2>/dev/null; ",
                         ksu_feature_policy[i].name,
                         ksu_feature_policy[i].value);

        if (n < 0 || (size_t)n >= cap - used)
            break;
        used += (size_t)n;
    }
}

/* OneSU's `late-load` daemonizes before it runs the module stages and only
 * force-stops/restarts the manager after every stage finishes.  Watching the
 * manager pid is therefore a reliable completion signal. */
static int manager_pid(void)
{
    char out[128], cmd[192], *p, *e;
    char *av[] = { (char *)"/system/bin/sh", (char *)"-c", cmd, NULL };
    long v;

    if (!g_manager_pkg[0])
        return -1;
    snprintf(cmd, sizeof(cmd), "pidof '%s' 2>/dev/null", g_manager_pkg);
    if (run_argv(av, out, sizeof(out), 5000) != 0)
        return -1;
    for (p = out; *p && (*p < '0' || *p > '9'); p++)
        ;
    if (!*p)
        return -1;
    v = strtol(p, &e, 10);
    if (e == p || v <= 0 || v >= 0x7fffffffL)
        return -1;
    return (int)v;
}

static int su_root_ready(void)
{
    char out[128], *e;
    long v;

    out[0] = 0;
    if (ksu_endgame_su_cmd("id -u", out, sizeof(out)) != 0)
        return 0;
    v = strtol(out, &e, 10);
    return e != out && v == 0;
}

static void wait_late_load_complete(int before)
{
    int now = -1, changed = 0;

    printf("[ksu] waiting for late-load completion (manager pid=%d)\n", before);
    for (int i = 0; i < 240; i++) {
        now = manager_pid();
        if (!changed && now > 0 && (before <= 0 || now != before)) {
            changed = 1;
            printf("[ksu] manager restarted: pid %d -> %d; waiting for su\n",
                   before, now);
        }
        if (changed && (i % 4 == 0) && su_root_ready()) {
            printf("[ksu] late-load complete: manager pid %d -> %d\n", before,
                   now);
            return;
        }
        if (i && i % 20 == 0)
            printf("[ksu] late-load: still waiting (manager pid=%d)\n", now);
        usleep(250000);
    }
    printf("[ksu] late-load completion not observed (manager pid=%d); continuing anyway\n",
           now);
}

/* stage_install() runs once in the root child and again in the parent.  Without
 * a marker the late-load path runs twice.  Key the marker by boot_id so a
 * later boot always re-stages, while a second call in the same boot is a no-op. */
static int stage_marker(char *buf, size_t cap)
{
    char boot[64] = "";
    FILE *f = fopen("/proc/sys/kernel/random/boot_id", "r");
    size_t n;

    if (!f)
        return -1;
    n = fread(boot, 1, sizeof(boot) - 1, f);
    fclose(f);
    while (n && (boot[n - 1] == '\n' || boot[n - 1] == '\r'))
        boot[--n] = 0;
    if (!boot[0])
        return -1;
    snprintf(buf, cap, "/data/local/tmp/ksu-stage-%s", boot);
    return 0;
}

/* Put the user's saved feature config back if stage_install replaced it. */
static int restore_feature_snapshot(void)
{
    char out[512];

    return stage_cmd("if [ -f /data/adb/ksu/.feature_config.weback.bak ]; then "
                     "cp -f /data/adb/ksu/.feature_config.weback.bak /data/adb/ksu/.feature_config && "
                     "rm -f /data/adb/ksu/.feature_config.weback.bak || exit 1; "
                     "/data/adb/ksud feature load >/dev/null 2>&1 || exit 2; fi",
                     out, sizeof(out), 15000);
}

/* Success path: restore the saved shell policy for next boot, persist
 * su_request=0 so unapproved apps are denied silently (no prompt), and leave
 * shell su open in runtime for this app-launched boot. */
static int finalize_feature_config(void)
{
    char out[512];
    int rc = restore_feature_snapshot();

    if (rc != 0)
        printf("[ksu] feature snapshot restore rc=%d; keeping current feature state\n", rc);
    return stage_cmd("/data/adb/ksud feature set su_request 0 >/dev/null 2>&1; "
                     "/data/adb/ksud feature save >/dev/null 2>&1; "
                     "/data/adb/ksud feature set shell_su_adb_only 0 >/dev/null 2>&1",
                     out, sizeof(out), 15000);
}

int ksu_endgame_stage_install(void)
{
    char out[2048], cmd[1200], marker[128], policy[512];
    int have_marker = stage_marker(marker, sizeof(marker)) == 0;
    int rc;

    if (have_marker && access(marker, F_OK) == 0) {
        printf("[ksu] stage already applied this boot; skipping duplicate setup\n");
        return 0;
    }
    if (!g_ksud[0]) {
        printf("[-] ksud path not staged\n");
        return -1;
    }
    snprintf(cmd, sizeof(cmd),
             "mkdir -p /data/adb/ksu/bin /data/adb/modules && "
             "cp -f %s /data/adb/ksud && chmod 755 /data/adb/ksud && "
             /* /data/adb is normally 0700 root:root. The shell (uid 2000,
              * via Shizuku) then cannot even traverse to
              * /data/adb/ksu/bin/su and every probe dies with
              * "sh: /data/adb/ksud: inaccessible or not found" (127)
              * although the files exist. Open execute-only traversal
              * (0111 keeps the contents unlistable) on the path the
              * shell must reach; the binary itself stays 0755. */
             "chmod 0711 /data /data/adb /data/adb/ksu /data/adb/ksu/bin",
             g_ksud);
    rc = stage_cmd(cmd, out, sizeof(out), 15000);
    printf("[ksu] stage cp rc=%d: %s\n", rc, out);
    if (rc != 0)
        return -1;
    rc = stage_cmd("/data/adb/ksud install", out, sizeof(out), 30000);
    printf("[ksu] ksud install rc=%d: %s\n", rc, out);
    if (rc != 0)
        return -1;
    (void)stage_cmd("ln -sf /data/adb/ksud /data/adb/ksu/bin/su && "
                    "ln -sf /data/adb/ksud /data/adb/ksu/bin/ksud",
                    out, sizeof(out), 10000);
    /* Also expose su through this app's own assets dir (0755, created
     * by run.sh): the path is reachable by shell even if a later
     * `ksud install`/restorecon tightens /data/adb again. The symlink
     * name matters: ksud only acts as su when argv[0] ends in "/su". */
    {
        char sdir[512];

        if (self_dir(sdir, sizeof(sdir)) == 0) {
            snprintf(cmd, sizeof(cmd),
                     "ln -sf /data/adb/ksud '%s/su' && chmod 0755 '%s'",
                     sdir, sdir);
            (void)stage_cmd(cmd, out, sizeof(out), 10000);
        }
    }

    /* The kernel module is already live, so OneSU's late-load command skips
     * loading its own (possibly mismatched) ko and instead runs the full
     * late-load userspace path.  Back up the user's config once, disable
     * unapproved-app prompts (su_request 0), and keep shell su usable. */
    rc = stage_cmd("if [ ! -f /data/adb/ksu/.feature_config.weback.bak ] && "
                   "[ -f /data/adb/ksu/.feature_config ]; then "
                   "cp -f /data/adb/ksu/.feature_config /data/adb/ksu/.feature_config.weback.bak || exit 1; fi; "
                   "/data/adb/ksud feature set shell_su_adb_only 0 >/dev/null 2>&1 || exit 2; "
                   "/data/adb/ksud feature set su_request 0 >/dev/null 2>&1 || exit 3; "
                   "/data/adb/ksud feature save >/dev/null 2>&1 || exit 4",
                   out, sizeof(out), 15000);
    printf("[ksu] temporary feature policy rc=%d\n", rc);
    if (rc != 0) {
        (void)restore_feature_snapshot();
        printf("[-] cannot set temporary OneSU feature policy; refusing incomplete setup\n");
        return -1;
    }
    int late_ok = 0;
    if (g_manager_pkg[0]) {
        int before = manager_pid();

        snprintf(cmd, sizeof(cmd),
                 "/data/adb/ksud late-load --allow-shell --package-name '%s'",
                 g_manager_pkg);
        rc = stage_cmd(cmd, out, sizeof(out), 45000);
        printf("[ksu] ksud late-load rc=%d: %s\n", rc, out);
        late_ok = rc == 0;
        if (late_ok)
            wait_late_load_complete(before);
    }

    feature_policy_cmd(policy, sizeof(policy));
    (void)stage_cmd(policy, out, sizeof(out), 15000);

    /* Apply module/userspace stages now. late-load should handle this, but on
     * some OneSU/LKM setups modules still don't activate until a soft reboot. */
    rc = stage_cmd("/data/adb/ksud post-fs-data", out, sizeof(out), 60000);
    printf("[ksu] ksud post-fs-data rc=%d\n", rc);
    rc = stage_cmd("/data/adb/ksud services", out, sizeof(out), 30000);
    printf("[ksu] ksud services rc=%d: %s\n", rc, out);
    rc = stage_cmd("/data/adb/ksud boot-completed", out, sizeof(out), 30000);
    printf("[ksu] ksud boot-completed rc=%d: %s\n", rc, out);
    (void)stage_cmd("/data/adb/ksud module update 2>/dev/null; "
                    "/data/adb/ksud module mount 2>/dev/null; "
                    "/data/adb/ksud metamodule mount 2>/dev/null",
                    out, sizeof(out), 30000);
    /* Try to start enabled module service scripts for live activation. */
    (void)stage_cmd("for d in /data/adb/modules/*; do "
                    "[ -d \"$d\" ] || continue; "
                    "[ -f \"$d/disable\" ] && continue; "
                    "[ -f \"$d/remove\" ] && continue; "
                    "if [ -f \"$d/service.sh\" ]; then "
                    "sh \"$d/service.sh\" >/dev/null 2>&1 & fi; "
                    "done",
                    out, sizeof(out), 15000);
    if (!late_ok) {
        (void)stage_cmd("nohup /data/adb/ksud sudaemon >/dev/null 2>&1 &",
                        out, sizeof(out), 10000);
    }
    (void)stage_cmd("/data/adb/ksud debug mark refresh", out, sizeof(out),
                    10000);

    /* late-load restarts the manager itself. Only force-stop here when the
     * fallback path was used so the manager still re-reads fresh state. */
    if (!late_ok && g_manager_pkg[0]) {
        snprintf(cmd, sizeof(cmd), "am force-stop %s", g_manager_pkg);
        (void)stage_cmd(cmd, out, sizeof(out), 10000);
    }
    /* The Manager's "Install" screen copies a user-picked file to
     * cache/boot.img and runs `ksud boot-patch -b <that file>`. If the
     * picked file is not a real Android boot image (wrong file, partial
     * copy, OTA payload), ksud prints "Patch Error: invalid boot image"
     * — scary but unrelated to this late-load jailbreak, which never
     * patches boot.img. A stale cache/boot.img left by a failed attempt
     * makes the next visit fail the same way, so clear it here. This
     * does not touch the real boot partition. */
    if (g_manager_pkg[0]) {
        snprintf(cmd, sizeof(cmd),
                 "rm -f /data/data/%s/cache/boot.img "
                 "/data/data/%s/cache/download-boot.img "
                 "/data/user/0/%s/cache/boot.img "
                 "/data/user/0/%s/cache/download-boot.img",
                 g_manager_pkg, g_manager_pkg, g_manager_pkg, g_manager_pkg);
        (void)stage_cmd(cmd, out, sizeof(out), 5000);
    }
    if (have_marker) {
        snprintf(cmd, sizeof(cmd), "touch '%s'", marker);
        (void)stage_cmd(cmd, out, sizeof(out), 5000);
        /* run.sh reuses a live module only when this marker exists: it
         * proves the live module was loaded by a build whose
         * is_manager_apk patch returns true (mov w0,#1). A module loaded
         * by an older build (NOP patch, manager never crowned) has no
         * marker this boot and must not be silently reused. */
        (void)stage_cmd("printf 'manager-sign-fixed\\n' > /data/local/tmp/weback-manager-sign-fixed",
                        out, sizeof(out), 5000);
    }
    return 0;
}

/* ----------------------------------------------------------- kmsg helpers */

void ksu_endgame_dump_kmsg(const char *tag)
{
    unsigned char *buf;
    long n;
    char dir[512], path[700];
    int f;

    buf = malloc(1 << 20);
    if (!buf)
        return;
    errno = 0;
    n = syscall(116 /* __NR_syslog */, 3 /* READ_ALL */, buf, 1 << 20);
    if (self_dir(dir, sizeof(dir)) != 0)
        snprintf(dir, sizeof(dir), "/data/local/tmp");
    snprintf(path, sizeof(path), "%s/kmsg_%s.txt", dir, tag);
    f = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (f >= 0) {
        if (n > 0) {
            long i;

            for (i = 0; i + 11 <= n; i++) {
                if (!memcmp(buf + i, "128MB range", 11)) {
                    g_bad_dispatch = 1;
                    break;
                }
            }
            (void)write(f, buf, (size_t)n);
        } else {
            char m[128];
            int l = snprintf(m, sizeof(m), "syslog n=%ld errno=%d\n", n, errno);

            (void)write(f, m, (size_t)l);
        }
        close(f);
    }
    free(buf);
}

int ksu_endgame_kmsg_bad(void)
{
    char dir[512], path[700];
    unsigned char *buf;
    int f;
    ssize_t n;
    long i;

    if (self_dir(dir, sizeof(dir)) != 0)
        snprintf(dir, sizeof(dir), "/data/local/tmp");
    snprintf(path, sizeof(path), "%s/kmsg_load.txt", dir);
    f = open(path, O_RDONLY | O_CLOEXEC);
    if (f < 0)
        return 0;
    buf = malloc(1 << 20);
    if (!buf) {
        close(f);
        return 0;
    }
    n = read(f, buf, 1 << 20);
    close(f);
    if (n <= 0) {
        free(buf);
        return 0;
    }
    for (i = 0; i + 11 <= n; i++) {
        if (!memcmp(buf + i, "128MB range", 11)) {
            free(buf);
            return 1;
        }
    }
    free(buf);
    return 0;
}

/* --------------------------------------------------------- parent finish */

int ksu_endgame_finish(void)
{
    long dl = now_ms() + 20000L;
    char out[512];
    int ok = 0, restore_rc;

    while (now_ms() < dl && !ksu_endgame_module_live())
        usleep(100000);
    if (!ksu_endgame_module_live()) {
        printf("[-] kernelsu module not live\n");
        return -1;
    }
    printf("[ksu] module live\n");

    /* The victim child runs GRANT_ROOT and stages ksud itself, possibly
     * after the capcheck result reached us.  Give it time to finish before
     * falling back to our own (non-root) creds. */
    dl = now_ms() + 30000L;
    while (now_ms() < dl) {
        if (ksu_endgame_kmsg_bad()) {
            g_bad_dispatch = 1;
            break;
        }
        out[0] = 0;
        if (ksu_endgame_su_cmd("id", out, sizeof(out)) == 0 &&
            strstr(out, "u:r:ksu:s0")) {
            printf("[ksu] su usable: %s\n", out);
            g_su_ok = 1;
            break;
        }
        usleep(250000);
    }

    if (g_bad_dispatch) {
        printf("[-] BAD BOOT: KernelSU dispatcher out of the +-128MB branch range\n");
        printf("[-] the module landed too far from kernel text; RKP branch patch failed\n");
        printf("[-] su cannot come up on this boot: REBOOT the phone and run again\n");
        return -1;
    }

    if (!g_su_ok) {
        int st = ksu_endgame_grant_root();

        if (st == 0 && geteuid() == 0) {
            printf("[ksu] parent GRANT_ROOT ok\n");
        } else {
            /* The child may already have staged ksud (creating
             * /data/adb/ksu/bin/su) even when our own GRANT_ROOT probe
             * failed. Before giving up, run the stage ourselves if we
             * are root, then re-probe: stage_install is idempotent
             * (boot marker) and creates the su binary every su_cmd
             * probe depends on. Giving up here left devices with a
             * live module but no usable su ("su: not found"). */
            printf("[ksu] GRANT_ROOT probe rc=%d euid=%d; trying stage before giving up\n",
                   st, (int)geteuid());
            if (geteuid() == 0) {
                if (ksu_endgame_stage_install() != 0) {
                    printf("[-] stage install failed after GRANT_ROOT fallback\n");
                    (void)restore_feature_snapshot();
                    return -1;
                }
                out[0] = 0;
                if (ksu_endgame_su_cmd("id", out, sizeof(out)) == 0 &&
                    strstr(out, "uid=0")) {
                    printf("[ksu] su usable after stage: %s\n", out);
                    g_su_ok = 1;
                }
            }
            if (!g_su_ok && geteuid() != 0) {
                printf("[-] GRANT_ROOT failed and su is not usable\n");
                return -1;
            }
        }
    }

    /* Always install/configure ksud for this module, even when su already
     * works from an earlier KSU install. */
    if (ksu_endgame_stage_install() != 0) {
        printf("[-] stage install failed\n");
        (void)restore_feature_snapshot();
        return -1;
    }
    /* Stage may have just created /data/adb/ksu/bin/su; refresh the
     * usable flag so later stage_cmd calls go through su. */
    if (!g_su_ok) {
        out[0] = 0;
        if (ksu_endgame_su_cmd("id", out, sizeof(out)) == 0 &&
            strstr(out, "uid=0")) {
            printf("[ksu] su usable after stage: %s\n", out);
            g_su_ok = 1;
        }
    }

    for (int i = 0; i < 60 && !ok; i++) {
        out[0] = 0;
        if (ksu_endgame_su_cmd("id -u", out, sizeof(out)) == 0) {
            char *e;
            long v = strtol(out, &e, 10);

            if (e != out && v == 0)
                ok = 1;
        }
        if (!ok && ksu_su_path() == NULL) {
            /* su binary still missing: stage may have been skipped by
             * the boot marker while /data/adb was wiped. Re-run the
             * link creation through the root shell when possible. */
            if (geteuid() == 0) {
                (void)stage_cmd("mkdir -p /data/adb/ksu/bin && "
                                "ln -sf /data/adb/ksud /data/adb/ksu/bin/su && "
                                "chmod 755 /data/adb/ksud /data/adb/ksu/bin/su",
                                out, sizeof(out), 10000);
            }
        }
        if (!ok)
            usleep(250000);
    }
    if (!ok) {
        printf("[-] su root check failed\n");
        (void)restore_feature_snapshot();
        return -1;
    }
    printf("[ksu] su -c id -u = 0\n");
    (void)stage_cmd("echo 1 > /sys/fs/selinux/enforce", out, sizeof(out),
                    10000);
    printf("[ksu] selinux enforcing restored\n");
    restore_rc = finalize_feature_config();
    printf("[ksu] unknown-app su requests disabled; feature config rc=%d\n", restore_rc);
    printf("ROOT DONE\n");
    fflush(stdout);
    return 0;
}
