#!/system/bin/sh
# CVE-2026-98260 app entry, executed as shell (uid 2000) through Shizuku.
# The KernelSU endgame (manager discovery, module hash pin, ko_patch, load,
# GRANT_ROOT, ksud install, feature policy) lives in native/ksu_endgame.c and
# is shared with the 99491 path; this script only dispatches, guards PARKED,
# runs the launcher, and polls its log.
set -u
D=$(cd "$(dirname "$0")" && pwd)
# The exec'd CAP_SYS_MODULE child may not be the owner of this directory and
# may lack CAP_DAC_OVERRIDE; keep the work directory traversable for it.
chmod 755 "$D" 2>/dev/null || true

# Exploit dispatcher: 98260 (default) or 99491 (Wacom HID UAF).
if [ "${CVE_EXPLOIT_MODE:-98260}" = "99491" ]; then
    exec sh "$D/run_99491.sh" "$@"
fi

BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)
[ -n "$BOOT_ID" ] || BOOT_ID=unknown
PARKED="$D/PARKED"

# A parked launcher holds a stale timer zombie.  Reaping it panics the kernel,
# so a new run in the same boot must be refused.  After a real reboot the
# marker is stale and can be removed.
if [ -f "$PARKED" ]; then
    if [ "$(cat "$PARKED")" = "$BOOT_ID" ]; then
        echo "FAIL=parked_zombie (same boot has a held stale timer; reboot is required)"
        exit 1
    fi
    rm -f "$PARKED"
fi

SO="${1:-}"
if [ -f "$D/libmagicroot.so" ]; then
    SO="$D/libmagicroot.so"
fi
if [ -z "$SO" ] || [ ! -f "$SO" ]; then
    echo "FAIL=missing_native_lib"
    exit 1
fi
chmod 755 "$D/magicroot"
if [ ! -x "$D/magicroot" ]; then
    echo "FAIL=missing_launcher"
    exit 1
fi

export CVE_SO="$SO"
export CVE_KSU_MODE=1
echo "CVE-2026-98260 uid=$(id -u) selinux=$(getenforce) so=$SO"

# Late-load su lives under /data/adb (0700 by default, so shell cannot
# traverse to it until stage opens traversal) and may not be on PATH.
# Prefer the copy stage links into this assets dir; ksud only acts as
# su when argv[0] ends in "/su", so never probe "ksud su ...".
SU_BIN=""
for cand in "$D/su" "/data/adb/ksu/bin/su" "/system/bin/su" "/system/xbin/su"; do
    if [ -x "$cand" ]; then
        SU_BIN="$cand"
        break
    fi
done
probe_su() {
    if [ -n "$SU_BIN" ]; then
        "$SU_BIN" -c id 2>&1
    else
        su -c id 2>&1
    fi
}

# A module loaded by another path.  If its userspace is already installed,
# reuse it; if shell su is unavailable, try the GRANT_ROOT bootstrap once.
# It must have been loaded with allow_shell=1 for uid 2000 to pass the
# allowlist check.
#
# A live module keeps the manager appid and the signature bypass it was
# patched with. Reuse is safe ONLY when the module was loaded by this
# (fixed) build: ksu_endgame_stage_install writes
# /data/local/tmp/weback-manager-sign-fixed after a successful stage, and
# its is_manager_apk patch returns true (mov w0,#1) so track_throne crowns
# the manager. A module loaded by an older build (NOP patch: the caller's
# tbz on w0 always failed, manager never crowned, Manager shows "Not
# installed") has no marker this boot — never reuse it silently. It
# cannot be unloaded without a reboot, so fail loudly with the exact
# remedy instead of reporting DONE with a broken manager.
if grep -q '^kernelsu ' /proc/modules && [ ! -f /data/local/tmp/weback-manager-sign-fixed ]; then
    echo "FAIL=stale_module (kernelsu module live from an older build without the manager-sign fix;"
    echo " the Manager will show Not installed. REBOOT the phone and run this APK again)"
    exit 1
fi
if grep -q '^kernelsu ' /proc/modules; then
    echo "[ksu] module already live; probe existing userspace"
    if ! "$D/magicroot" --check; then
        echo "FAIL=precheck_refused (no exact kernel profile or environment check failed; see [precheck] lines above)"
        exit 1
    fi
    OUT=$(probe_su)
    rc=$?
    echo "$OUT"
    if [ "$rc" -eq 0 ] && echo "$OUT" | grep -q 'u:r:ksu:s0'; then
        echo DONE
        exit 0
    fi
    echo "[ksu] shell su unavailable; trying GRANT_ROOT bootstrap"
    if "$D/magicroot" ksugrant; then
        # ksugrant stages ksud and re-links su; refresh the candidate.
        for cand in "$D/su" "/data/adb/ksu/bin/su" "/system/bin/su" "/system/xbin/su"; do
            if [ -x "$cand" ]; then
                SU_BIN="$cand"
                break
            fi
        done
        OUT=$(probe_su)
        rc=$?
        echo "$OUT"
        if [ "$rc" -eq 0 ] && echo "$OUT" | grep -q 'u:r:ksu:s0'; then
            echo DONE
            exit 0
        fi
    fi
    echo "FAIL=su_unavailable (GRANT_ROOT bootstrap failed; module may lack"
    echo " allow_shell=1, or /data/adb/ksud is missing)"
    exit 1
fi

# Run the launcher in the background with stdout/stderr in a regular file.
# Do not use a pipeline: the shell would wait for the keeper even after the
# reader stops at KSU_CHAIN_OK, and a worker that parks on a held zombie would
# make the App job hang.  Poll the log instead; the launcher has its own
# session (lifecycle.h), so it survives run.sh exiting.
LOG="$D/run.log"
: > "$LOG"
"$D/magicroot" > "$LOG" 2>&1 &
launcher_pid=$!
ok=0
held=0
seen=0
while :; do
    total=$(wc -l < "$LOG")
    [ -n "$total" ] || total=0
    if [ "$total" -gt "$seen" ]; then
        tail -n +$((seen + 1)) "$LOG" | head -n $((total - seen))
        seen=$total
    fi
    if grep -q '^KSU_CHAIN_HELD$' "$LOG"; then
        held=1
    fi
    if grep -q '^KSU_CHAIN_OK$' "$LOG"; then
        ok=1
        break
    fi
    if grep -q '^KSU_CHAIN_FAIL$' "$LOG"; then
        ok=2
        break
    fi
    if ! kill -0 "$launcher_pid" 2>/dev/null; then
        # One final read after the launcher disappeared, then classify.
        total=$(wc -l < "$LOG")
        [ -n "$total" ] || total=0
        if [ "$total" -gt "$seen" ]; then
            tail -n +$((seen + 1)) "$LOG" | head -n $((total - seen))
            seen=$total
        fi
        break
    fi
    sleep 1
done

if [ "$held" = 1 ]; then
    printf '%s\n' "$BOOT_ID" > "$PARKED" || true
    echo "PARKED=1"
fi
# The keeper writes the same marker if the worker died before emitting a
# status line; surface it to the App even when the poll saw no HELD line.
if [ -f "$PARKED" ] && [ "$(cat "$PARKED")" = "$BOOT_ID" ]; then
    echo "PARKED=1"
fi
if [ "$ok" = 1 ]; then
    echo DONE
    exit 0
fi
if [ "$ok" = 2 ]; then
    echo "FAIL=ksu_chain"
    exit 1
fi
# The launcher died without KSU_CHAIN_OK/FAIL.  Surface the real cause
# (precheck refusal exits 2, dlopen failure 90, missing symbol 91/92)
# instead of masking it behind a generic reason.  The full precheck
# verdict is already in the log lines streamed above.
wait "$launcher_pid" 2>/dev/null
rc=$?
if grep -q 'cannot confirm the vulnerability' "$LOG" 2>/dev/null; then
    echo "FAIL=precheck_no_profile (no exact kernel profile for this release; see [precheck] lines above)"
elif [ "$rc" -eq 2 ]; then
    echo "FAIL=precheck_refused (launcher exited 2; see [precheck] verdict above)"
elif [ "$rc" -eq 90 ]; then
    echo "FAIL=dlopen_failed (see dlopen error above)"
elif grep -q 'base calibration failed' "$LOG" 2>/dev/null; then
    echo "FAIL=base_calibration (see [base] lines above)"
elif grep -q 'ksu materialize failed\|cannot derive KMI\|missing ko-syms\|missing module hash\|no manager and no bundled module' "$LOG" 2>/dev/null; then
    echo "FAIL=ksu_materialize (see [-] ksu lines above)"
elif grep -q 'evict_start failed\|evict_stall failed\|no bprm cred captured' "$LOG" 2>/dev/null; then
    echo "FAIL=evict (see evict lines above)"
elif [ "$rc" -eq 1 ]; then
    echo "FAIL=ksu_chain (launcher exited 1; see [-] lines above)"
else
    echo "FAIL=launcher_exited (rc=$rc; see log lines above)"
fi
exit 1
