# WeBack

![WeBack banner](docs/readme-banner.png)

A root access framework for Android devices by botsOne. WeBack is built to run multiple exploits,
CVEs, and proofs of concept (PoCs) against multiple devices, with a profile catalog, a
method registry, a test ledger, and a verified-claims policy.

WeBack is device agnostic: devices, builds, exploits, and methods are data (profiles and
methods JSON), not hardcoded in the app.

Current verified example: SM-S948U (S948USQS7BZL5, method 99491). Other Android devices
and methods are experimental and tracked in the test ledger; see [`docs/SCOPE.md`](docs/SCOPE.md).
Gradle 9.7.1 / AGP 9.3.2 / Kotlin 2.4.10. Pure JVM core (catalog, protocol, run policy,
precheck, journal), reusable framework module, Shizuku transport, manager detection,
device snapshot, and a Compose Material3 app. The full analysis and plan live in
[`docs/PLAN.md`](docs/PLAN.md); the test framework plan lives in
[`docs/TEST_PLAN.md`](docs/TEST_PLAN.md).

## How it works, end to end

WeBack is a pipeline, not a single exploit. Every run follows the same path:

```
Device snapshot -> Profile match -> Method selection -> Preflight -> Shizuku deploy
-> Exploit -> KernelSU endgame -> Outcome -> Verification -> Ledger
```

1. **Snapshot the device.** Read model, device, Android build, SDK, kernel release,
   kernel version, and fingerprint. The app never guesses.
2. **Match an exact profile.** Profiles live in `profiles.json`. A profile describes a
   device and lists its supported methods. No exact match, no run.
3. **Select a method.** Methods live in `methods.json` as `MethodSpec` entries: id, label,
   CVE, PoC, runner, required assets, public evidence, and notes. The planner picks the
   primary method and safe fallbacks.
4. **Preflight.** Check profile, manager, Shizuku grant, SELinux, tracefs, slabinfo, and
   `PARKED=1`. Any missing prerequisite disables the run button.
5. **Deploy through Shizuku.** A shell uid 2000 process stages the assets from the APK
   into `/data/local/tmp/weback`, then runs the selected runner.
6. **Run the exploit.** The runner executes the CVE PoC and the shared KernelSU endgame:
   load the matching module, grant root, install `ksud`, and restore SELinux enforcing.
7. **Classify the result.** `OutcomeClassifier` turns the log into `ROOTED`, `PARKED`,
   `FAILED`, or `UNKNOWN`. The UI shows a checklist for exploit finished, `su` usable,
   SELinux enforcing, and KernelSU module live.
8. **Verify root.** Run `su -c id` and confirm `uid=0(root)` and `u:r:ksu:s0`. Root is
   active for this boot only.
9. **Record the ledger.** Every run writes an outcome record. Only entries promoted after
   manual confirmation are claimed as verified.

Profiles, methods, assets, and ledger entries are data. The app is a client; the framework
is shared Kotlin/JVM code; the shell runners are the exploit adapters.

To add a phone, see [`docs/PORTING.md`](docs/PORTING.md): derive a profile and symbol table
with `tools/port/port.py`, pin the module, apply to the catalog, and verify on the device.
The architecture is described in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Designed as a community effort

WeBack is not a botsOne-only project. botsOne is the initial maintainer, but the design is
open on purpose: a device, exploit, CVE, PoC, profile, symbol table, or verified result
should be addable without rewriting the app.

- **The app is a client; the data repo is the shared source of truth.**
  <https://github.com/Bots/weback-data> holds profiles, methods, CVE notes, and PoC notes.
  The app loads bundled data, then refreshes from that repo.
- **Add a device without forking.** Add a profile and symbol table, run it, record the
  outcome. One device is a data entry, not a new app.
- **Add a method without a new APK.** Register a `MethodSpec`, add its runner/assets, and
  attach public evidence. The planner and UI pick it up.
- **Add a result without asking permission.** Run, verify, share the log, and submit a
  ledger entry. Claims stay honest because only verified entries are promoted.
- **Public evidence over private claims.** Every method has a CVE/PoC/evidence link; every
  verified claim has a log and a ledger record.
- **Contribute through pull requests.** Code, profiles, methods, docs, and test plans are
  all PRs. Issues and PRs on <https://github.com/Bots/weback> are the coordination point;
  the testing plan is in [`docs/TEST_PLAN.md`](docs/TEST_PLAN.md).
- **No gatekeeping by device or exploit.** The goal is a shared place where the next
  device, method, CVE, or PoC can land without rewriting the framework.

## What it does

WeBack is a framework, not a single-device app. It knows about devices through profiles,
about root paths through a method registry, and about results through a ledger.

Current registered methods:

- **CVE-2026-98260**: POSIX CPU timer use-after-free after a failed `execve()`. Generic
  kernel path, more likely to park a zombie or panic. Runner `run.sh`. Evidence:
  <https://github.com/woshigenm/CVE-2026-98260>.
- **CVE-2026-99491**: Wacom HID `input_dev` use-after-free. Wacom HID path, preferred when
  a profile lists it. Runner `run.sh`. Evidence:
  <https://github.com/gsmchen/CVE-2026-99491-SAMSUNG-S25-POC>.
- **CVE-2026-98260 (Defex-aware)**: Defex-aware uid0 path. Runner `run_a55.sh`.
  Evidence: <https://github.com/minhmc2007/CVE-2026-98260-My-A55>.
- **CVE-2026-99491 (compat)**: Wacom HID compat path for family profiles.
  Evidence: <https://github.com/gsmchen/CVE-2026-99491-SAMSUNG-S25-POC>.
- **CVE-2026-98260 (compat)**: POSIX timer compat path for family profiles. Evidence:
  <https://github.com/k-o-n-t-o-r/sm-s936b-cve-2026-98260>.

Both paths need an installed KernelSU-family manager (KernelSU, OneSU, or a fork) and a
shell uid 2000 process (Shizuku on an unrooted device). Root is not persistent across
reboot. One victim per boot.

## Current ideas

- **One framework, many devices.** Device profiles describe model, device, kernel release,
  kernel version, Android build, fingerprint, and supported methods. Add a device by adding
  a profile and symbol table, not by forking the app.
- **One framework, many exploits, CVEs, and PoCs.** Each method is a `MethodSpec` with an
  id, label, CVE, PoC, runner, required assets, and notes. Add a method by registering a
  spec and runner.
- **Proof over promises.** Local runs record `rooted`, `parked`, `failed`, or `unknown`.
  Only entries promoted after manual confirmation are claimed as verified. The app shows
  what matched, which method is selected, what the manager is, and what happened.
- **Safety is explicit.** One victim per boot. `PARKED=1` means stop; do not clean, kill,
  or rerun in the same boot. Root does not survive reboot. Fallback methods run on a fresh
  boot after a clean `FAIL`.
- **Transparent assets.** Staged assets and KernelSU modules are tracked with SHA-256
  manifests. Logs are readable and shareable. The exploit path and the moving parts should
  be visible, not a black box with root access.
- **Clean-room and reproducible.** Rebuilt with its own orchestration, catalog, protocol,
  and pinned assets. No untracked binaries in the APK.
- **AI-assisted research.** Agents can read kernel patches, trace CVE call paths, derive
  offsets, generate test harnesses, keep notes, and port profiles across builds. WeBack is
  designed to make that work reusable instead of trapped in one session.

## Rooting may make a comeback with AI

I think rooting may make a comeback now with AI. Rooting used to take months because the
research loop was expensive: read kernel code, guess, compile, test, repeat. AI agents
compress that loop. They can read patches and CVE descriptions, trace call paths, generate
harnesses, keep notes, and help port profiles across builds. The floor dropped out from
under the cost of experimenting.

WeBack is how I plan to assist rooting in every way: give it a shared framework where new
CVEs, PoCs, devices, and methods can be added, tested, and verified in public; keep logs
readable; keep assets traceable; make claims verifiable; make safety explicit; automate
profile porting; and let the community submit ledger entries. The goal is not one phone
or one exploit. The goal is a place where the next exploit, CVE, or PoC can land without
rewriting the app.

## Framework API

The `framework` module is pure Kotlin/JVM and independent of the Android app:

```kotlin
val plan = RootFramework.plan(profile.methods, profile.verifiedMethods)
val issues = RootFramework.preflight(target, plan.first().method)
val outcome = RootFramework.classify(log)
val promote = RootFramework.canPromote(records)
```

- `MethodRegistry`: known methods, CVEs, PoCs, runners, and requirements.
- `DeviceTarget`: device, kernel, profile, manager, Shizuku, and protection state.
- `TestPlanner`: primary method plus safe fallback ordering.
- `Preflight`: missing profile, manager, Shizuku, SELinux, tracefs, slabinfo checks.
- `OutcomeClassifier`: `ROOTED`, `PARKED`, `FAILED`, `UNKNOWN` from logs.
- `VerificationPolicy`: promote only when the latest run is rooted.
- `TestLedger` / `TestLedgerCodec`: JSON ledger for records.
- `GitHubSource`: raw URL builder for the git-backed data repository.

## Git-backed data

CVE notes, PoC notes, method metadata, and device profiles live in a git repository on
personal GitHub for now:

- Repository: <https://github.com/Bots/weback-data>
- Raw URL pattern: `https://raw.githubusercontent.com/Bots/weback-data/main/<path>`
- App default remote: `Bots/weback-data` branch `main`.
- App loads bundled assets first, then refreshes `methods.json` and `profiles.json` from
  GitHub when the network is available. The hero card shows the active data source
  (`bundled` or `github:Bots/weback-data`).

## Why this is leaner and safer

- One orchestration and one shared KernelSU endgame instead of two divergent ones; one
  line protocol, one `ko_patch`.
- One profile catalog (`profiles.json`) consumed by Kotlin and shell; exact match with
  model tie-break.
- Safety: SHA-256 manifest for staged assets, module pins for both paths, precheck before
  run, boot_id journal, refuse same-boot rerun after PARKED, never clean a parked
  launcher.
- Leaner: AndroidX Compose + Material3, Shizuku isolated behind a transport, R8
  minify/shrink, deduped syms, lazy staging.
- Reproducible: modules built from pinned source or tracked with SHA-256, no untracked
  binaries in the APK, consistent dependency resolution.
- Tested: JVM, framework, host C, Python, shell, and Compose UI tests on the emulator.
- Port tooling shipped in `tools/port`.

## App layout

Two tabs:

- **Root**: Hero, Action, Readiness, Result, Safety, Quick start.
- **Advanced**: Environment, Root details, Ledger, Device, Profile.

The root button lives in the Action card on the Root tab. All technical details stay
available on the Advanced tab, so nothing is lost.

## Quick start for a noob

1. Start Shizuku and grant WeBack permission.
2. Install a KernelSU-family manager (KernelSU, OneSU, or a fork).
3. Accept the novel tester notice.
4. Tap ROOT NOW or TEST ROOT NOW.
5. If PARKED=1, reboot before trying again.

The app shows a Next step card with the current action, so a new tester does not have to
read the full log or guess the order.

## Workflow checklist

The app presents the workflow as a checklist:

1. Device snapshot captured.
2. Exact profile match.
3. Shizuku grant.
4. Manager installed.
5. Method selected.
6. Liability accepted.
7. Root run complete.
8. Verification on this device.
9. Ledger entry recorded.
10. Preflight clear (no missing profile, manager, Shizuku, SELinux, tracefs, slabinfo,
    and no parked zombie).

The run button is disabled until the precautions pass.

## Precautions against bricking

- Exact profile match is required before a run. No profile, no run.
- Manager must be installed and Shizuku permission must be granted.
- Method must have public evidence (`verified` in the method catalog).
- Novel tester notice must be accepted.
- Preflight must be clear: profile, manager, Shizuku, SELinux, tracefs, slabinfo.
- `PARKED=1` disables another run in the same boot; reboot first.
- One victim per boot. Root is not persistent across reboot.

## Novel tester prompt

A liability modal appears before any run on every device, verified or not. The run button
stays disabled until the tester accepts it.

> **Novel tester notice**
>
> You are a novel tester. This software may brick your phone, bootloop, panic, or lose
> data. You are responsible for your device and data. By continuing you release all
> liability from the authors and maintainers. Dual-use research software: run only on
> devices you own or have permission to test. One victim per boot. Root is not persistent
> across reboot.

A second confirmation modal repeats the liability text immediately before the run and
requires "I accept and run now" before any system change.

## Safety and intended use

Dual-use security research tool, run locally on Android devices you own or have explicit
permission to test. Not an attack service, C2, or malware CDN. No warranty; exploits can
panic, bootloop, or lose data, so back up first. Profiles are matched by exact `uname -r`
(and model when a release is shared). A missed plant parks a zombie (`PARKED=1`); do not
clean, rerun, or reboot in the same boot.

No affiliation with Samsung, Google, KernelSU, or OneSU; trademarks belong to their owners.
No proprietary firmware images are redistributed; port tooling takes a user-supplied
`boot.img`. Bundled KernelSU modules stay GPL-3.0; see `docs/SAFETY.md` and
`THIRD_PARTY_NOTICES.md` for the full compliance notes.

## Layout

```
app/          Android app (Kotlin, Compose Material3)
core/         pure Kotlin/JVM catalog, protocol, state machine
framework/    reusable root test framework (methods, targets, planner, ledger, policy)
native/       C engines + shared KernelSU endgame + ko_patch
assets/       profiles.json, syms/, modules/, scripts/
tools/port/   profile/module derivation tooling
docs/         PLAN.md, ARCHITECTURE.md, PORTING.md, SCOPE.md, TEST_PLAN.md, SAFETY.md, SBOM.md
```

## License and credits

MIT (see `LICENSE`). Credits: woshigenm, gsmchen, jonrazta89, and the OneSU /
KernelSU projects. Bundled KernelSU modules remain GPL-3.0; see `THIRD_PARTY_NOTICES.md`
when assets are added.

> Fork configurado para o Galaxy A17 (SM-A175F) do Davi: dados em davivida661-collab/weback-data, perfil A175FXXS5CZF1.
