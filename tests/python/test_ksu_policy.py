"""Source-string assertions for the shared KernelSU endgame policy.

The endgame lives in native/ksu_endgame.c and is compiled into both the
98260 payloads (libmagicroot.so, magicroot) and the 99491 engine.  These
tests pin the su-request policy and the fail-closed ordering without needing
a device.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENDGAME = ROOT / "native" / "ksu_endgame.c"
ENDGAME_H = ROOT / "native" / "ksu_endgame.h"
ADAPTER = ROOT / "native" / "endgame99491.c"
CVE = ROOT / "native" / "cve98260.c"
LAUNCHER = ROOT / "native" / "launcher.c"
BUILD = ROOT / "native" / "build.sh"
RUN_SH = ROOT / "assets" / "run.sh"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


class KsuPolicyTest(unittest.TestCase):
    def test_feature_policy_table(self):
        src = read(ENDGAME)
        table = re.search(
            r"ksu_feature_policy\[\]\s*=\s*\{(.*?)\};", src, re.S
        )
        if table is None:
            self.fail("feature policy table missing")
        body = table.group(1)
        for name, value in (
            ("su_compat", "1"),
            ("su_request", "0"),
            ("sulog", "1"),
            ("shell_su_adb_only", "0"),
            ("zygisk", "1"),
            ("zygisk_next", "1"),
        ):
            self.assertIn(f'{{ "{name}", "{value}" }}', body)

    def test_policy_is_data_not_shell(self):
        src = read(ENDGAME)
        self.assertIn("ksu_feature_policy_count", src)
        self.assertIn("feature_policy_cmd", src)
        self.assertIn("/data/adb/ksud feature set %s %s", src)

    def test_hash_verified_before_patch(self):
        src = read(ENDGAME)
        mat = src[src.index("int ksu_endgame_materialize"):]
        verify = mat.index("ksu_endgame_verify_hash(cfg->module")
        patch = mat.index("ko_patch_cli(6, patch_av)")
        self.assertLess(verify, patch, "hash check must precede ko_patch")

    def test_hash_mismatch_fails_closed(self):
        src = read(ENDGAME)
        self.assertIn("module hash mismatch", src)
        self.assertIn("refusing to load", src)
        self.assertIn("if (ksu_endgame_verify_hash(cfg->module", src)

    def test_su_request_zero_persisted(self):
        src = read(ENDGAME)
        self.assertIn("feature set su_request 0", src)
        self.assertIn("feature save", src)
        self.assertIn("feature set shell_su_adb_only 0", src)

    def test_enforcing_restored(self):
        src = read(ENDGAME)
        self.assertIn("echo 1 > /sys/fs/selinux/enforce", src)

    def test_98260_uses_shared_endgame(self):
        src = read(CVE)
        self.assertIn('#include "ksu_endgame.h"', src)
        self.assertIn("ksu_endgame_finish()", src)
        self.assertIn("ksu_endgame_materialize(&cfg)", src)
        self.assertIn("ksu_endgame_grant_root()", src)
        self.assertIn("ksu_endgame_stage_install()", src)
        self.assertIn("ksu_endgame_su_cmd(", src)
        self.assertIn("ksu_endgame_module_live()", src)
        self.assertNotIn("root_stage.sh", src)

    def test_launcher_uses_shared_loader(self):
        src = read(LAUNCHER)
        self.assertIn('#include "ksu_endgame.h"', src)
        self.assertIn("ksu_endgame_load_fd(", src)

    def test_99491_adapter_uses_shared_endgame(self):
        src = read(ADAPTER)
        self.assertIn('#include "ksu_endgame.h"', src)
        self.assertIn("ksu_endgame_materialize(&cfg)", src)
        self.assertIn("ksu_endgame_load_module(", src)
        self.assertIn("ksu_endgame_grant_root()", src)
        self.assertIn("ksu_endgame_stage_install()", src)
        self.assertIn("ksu_endgame_finish()", src)
        self.assertNotIn("stage_cmd(", src)
        self.assertNotIn("restore_feature_snapshot(", src)

    def test_build_links_shared_endgame(self):
        src = read(BUILD)
        self.assertIn("ksu_endgame.c", src)
        self.assertIn('"$OBJ/ksu_endgame.o" "$OBJ/ko_patch.o"', src)
        self.assertIn('"$OBJ/endgame99491.o" "$OBJ/ksu_endgame.o"', src)

    def test_run_sh_has_no_root_stage(self):
        src = read(RUN_SH)
        self.assertNotIn("root_stage", src)
        self.assertIn("CVE_KSU_MODE=1", src)

    def test_run_sh_refuses_stale_module(self):
        # A module loaded by an older build (NOP signature patch) is live
        # but never crowns the manager. Reusing it silently reports DONE
        # while the Manager shows "Not installed". run.sh must fail loudly
        # unless the fixed build's stage marker exists this boot.
        src = read(RUN_SH)
        self.assertIn("weback-manager-sign-fixed", src)
        self.assertIn("FAIL=stale_module", src)
        self.assertIn("REBOOT", src)
        endgame = read(ENDGAME)
        self.assertIn("weback-manager-sign-fixed", endgame)

    def test_manager_sign_patch_returns_true(self):
        # ko_patch must replace `bl is_manager_apk` with `mov w0, #1`.
        # A NOP leaves w0 = aligned stack address (bit 0 = 0), so the
        # caller's tbz always fails and the manager is never crowned.
        src = read(ROOT / "native" / "ko_patch.c")
        self.assertIn("AARCH64_MOV_W0_1", src)
        self.assertIn("0x52800020", src)
        fn = src[src.index("static int patch_manager_sign"):]
        fn = fn[:fn.index("\n}\n")]
        self.assertIn("AARCH64_MOV_W0_1", fn)
        self.assertNotIn("AARCH64_NOP", fn)

    def test_stage_clears_stale_manager_boot_cache(self):
        # The Manager's Install screen runs `ksud boot-patch -b
        # cache/boot.img`; a stale/invalid file there prints
        # "invalid boot image". Our late-load never patches boot.img,
        # so stage must clear that cache to stop the scary error.
        src = read(ENDGAME)
        self.assertIn("cache/boot.img", src)
        self.assertIn("cache/download-boot.img", src)
        self.assertIn("rm -f /data/data/%s/cache/boot.img", src)

    def test_su_binary_probed_in_late_load_location(self):
        # Late-load installs su at /data/adb/ksu/bin/su; hardcoding
        # /system/bin/su made every probe exit 127 on devices without
        # a system su (Galaxy A17), even with the module live.
        src = read(ENDGAME)
        self.assertIn("ksu_su_path", src)
        self.assertIn("/data/adb/ksu/bin/su", src)
        self.assertIn("/data/adb/ksud", src)
        fn = src[src.index("int ksu_endgame_su_cmd"):]
        fn = fn[:fn.index("\n}\n")]
        self.assertIn("run_su_cmd", fn)
        self.assertNotIn('"/system/bin/su", (char *)"-c"', fn)
        # finish must stage before giving up on GRANT_ROOT failure.
        fin = src[src.index("int ksu_endgame_finish"):]
        self.assertIn("trying stage before giving up", fin)
        self.assertIn("su usable after stage", fin)

    def test_app_root_check_probes_absolute_su(self):
        src = read(ROOT / "app/src/main/java/dev/bots/weback/ui/WeBackApp.kt")
        self.assertIn("/data/adb/ksu/bin/su -c id", src)
        self.assertIn("/data/local/tmp/weback/assets/su -c id", src)
        # ksud only acts as su when argv[0] ends in "/su": invoking the
        # ksud binary with a "su" subcommand argument is not a root
        # shell. No probe may use the daemon binary that way.
        self.assertNotIn("ksud su -c", src)

    def test_stage_opens_adb_traversal_for_shell(self):
        # /data/adb is 0700 root: shell cannot traverse to
        # /data/adb/ksu/bin/su and probes die with 127
        # ("inaccessible or not found") although the file exists.
        src = read(ENDGAME)
        self.assertIn("chmod 0711 /data /data/adb", src)
        # stage also links su into the app assets dir (reachable path).
        self.assertIn("'%s/su'", src)
        run = read(RUN_SH)
        self.assertIn("probe_su", run)
        self.assertNotIn("ksud su -c", run)

    def test_header_declares_shared_api(self):
        src = read(ENDGAME_H)
        for fn in (
            "ksu_endgame_find_manager",
            "ksu_endgame_materialize",
            "ksu_endgame_load_module",
            "ksu_endgame_load_fd",
            "ksu_endgame_grant_root",
            "ksu_endgame_stage_install",
            "ksu_endgame_finish",
            "ksu_endgame_su_cmd",
            "ksu_endgame_module_live",
            "ksu_endgame_verify_hash",
            "ksu_endgame_lookup_hash",
        ):
            self.assertIn(fn, src)


if __name__ == "__main__":
    unittest.main()
