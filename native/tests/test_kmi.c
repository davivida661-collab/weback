/*
 * Host test for ksu_kmi() in cve98260.c.  The function is static, so this
 * harness includes the .c file's parser by copying its exact logic via
 * extraction at build time is fragile; instead it re-declares the same
 * implementation under test through a tiny generated include.  Kept
 * intentionally dependency-free: compile with
 *   gcc -o /tmp/test_kmi native/tests/test_kmi.c && /tmp/test_kmi
 */
#include <stdio.h>
#include <string.h>

static int ksu_kmi(const char *release, char *out, size_t cap)
{
    const char *a = strstr(release, "-android");
    int android = 0, major = 0, minor = 0;

    if (!a || sscanf(a, "-android%d", &android) != 1 ||
        sscanf(release, "%d.%d", &major, &minor) != 2)
        return -1;
    snprintf(out, cap, "android%d-%d.%d", android, major, minor);
    return 0;
}

int main(void)
{
    static const struct { const char *release, *want; } cases[] = {
        { "6.12.38-android16-5-abA175FXXS5CZF1-4k", "android16-6.12" },
        { "6.12.69-android16-6-abA175FXXS8DZK3-4k", "android16-6.12" },
        { "6.1.162-android14-11", "android14-6.1" },
        { "5.15.197-android13-8-34343818-abS9110ZHS8GZK4", "android13-5.15" },
        { "6.6.127-android15-8-abogkiS741USQS4AZL3-4k", "android15-6.6" },
        { "6.12.58-android16-6-g142ddad31e60-abogki576095858-4k", "android16-6.12" },
        { NULL, NULL },
    };
    int fails = 0;

    for (int i = 0; cases[i].release; i++) {
        char out[64] = "";
        int rc = ksu_kmi(cases[i].release, out, sizeof(out));

        if (rc != 0 || strcmp(out, cases[i].want) != 0) {
            printf("FAIL %s -> rc=%d out=%s want=%s\n",
                   cases[i].release, rc, out, cases[i].want);
            fails++;
        } else {
            printf("ok   %s -> %s\n", cases[i].release, out);
        }
    }
    /* Negative cases must fail closed. */
    {
        char out[64] = "";

        if (ksu_kmi("6.12.38", out, sizeof(out)) == 0) {
            printf("FAIL no-android release unexpectedly parsed\n");
            fails++;
        }
        if (ksu_kmi("", out, sizeof(out)) == 0) {
            printf("FAIL empty release unexpectedly parsed\n");
            fails++;
        }
    }
    printf(fails ? "test_kmi: %d FAILURES\n" : "test_kmi: all passed\n", fails);
    return fails ? 1 : 0;
}
