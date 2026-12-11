# KernLock — Phase 1 Audit (P13 security completion)

- **Audited commit (main):** `c33c81e` — “fix(ci): import test certificate into LocalMachine Root store and verify with signtool /pa /v”
- **Audit branch:** `p13-security-completion` (fixes in this branch are listed in §6; everything else below describes `main` as audited)
- **Audit date / platform:** 2026-12-11, Linux x86_64 VM, Rust 1.100.1, Node v24.22.1
- **Method:** direct source inspection of every crate, driver, extension, daemon, frontend, CI workflow, script and doc listed in §1; `cargo test --workspace`, `cargo clippy`, `cargo fmt --check`, frontend `tsc && vite build`, and the privileged fanotify script were actually executed — results in §5. No prior development report was trusted; claims below are tied to file evidence.
- **Honesty note:** a feature is only marked complete when code *and* a passing, actually-executed test or runtime check support it. “Implemented” in this file means “code exists in-tree”, not “verified”.

## 1. Scope inspected

| Area | Files |
|---|---|
| Linux engine | `crates/kernlock-platform/src/fanotify.rs` (821 lines), `linux.rs` (644), `lib.rs` |
| Core detection | `crates/kernlock-core/src/analyzer.rs`, `rules.rs`, `signatures.rs`, `intelligence.rs`, `models.rs`, `paths.rs`, `formats/{elf,pe,macho}.rs`, `rules/builtin_rules.yaml` |
| Daemon | `crates/kernlock-daemon/src/{main,engine,api,auth,scanner}.rs` (1163 + 585 + 466 + 98 + 225 lines) |
| Storage | `crates/kernlock-storage/src/lib.rs` (894), `crates/kernlock-quarantine/src/lib.rs` (2682) |
| Windows | `crates/kernlock-platform/src/windows.rs` (1100), `driver/windows/{kernlock_filter.c (509), kernlock_filter.h, kernlock_filter.inf, *.vcxproj, install.ps1, uninstall.ps1}` |
| macOS | `crates/kernlock-platform/src/macos.rs` (392), `extension/macos/{main.c (391), com.kernlock.security.dext/{Info.plist, kernlock.entitlements}, KernLockExtension.xcodeproj/project.pbxproj, README.md}` |
| Frontend | `apps/desktop/src/{App.tsx (1663), api.ts, types.ts}`, `src-tauri/src/main.rs`, `tauri.conf.json` |
| CI / packaging | `.github/workflows/ci.yml` (single workflow, 4 jobs), `scripts/{package-deb.sh, test-privileged-linux.sh}`, `packaging/systemd/kernlock.service`, `kernlock.service`, `docs/*.md` |

## 2. Classification key

- **COMPLETE AND VERIFIED** — implemented, and an actually-executed test/runtime check in §5 supports it.
- **IMPLEMENTED BUT NOT VERIFIED** — code exists, no executed runtime verification in this environment.
- **PARTIALLY IMPLEMENTED** — real code for part of the feature; a named gap remains.
- **NOT IMPLEMENTED** — no production code.
- **BLOCKED BY EXTERNAL REQUIREMENTS** — cannot be completed here (hardware, privileges, Apple/Microsoft approval, a real Windows/macOS host).

## 3. Findings by area

### 3.1 Linux security engine — highest priority

| Feature | Classification | Evidence |
|---|---|---|
| fanotify permission monitoring (`FAN_OPEN_PERM` / `FAN_OPEN_EXEC_PERM`, probe with fallback to `FAN_OPEN_PERM` only) | COMPLETE AND VERIFIED (unit/integration) | `fanotify.rs:158-201, 299-322`; `fanotify_tests.rs` 6 passed, incl. `test_fanotify_evaluate_error_fail_closed_in_strict_fail_open_in_protection`, `test_fanotify_response_retry_bounded`, `test_fanotify_health_state_transitions` |
| Real privileged execution blocking (kernel) | BLOCKED BY EXTERNAL REQUIREMENTS in this VM; IMPLEMENTED BUT NOT VERIFIED here | `fanotify_tests.rs:225-243`: with `KERNLOCK_REQUIRE_PRIVILEGED=1` the test **panics** when `fanotify_init` fails. In this VM (uid 0 but no `CAP_SYS_ADMIN` — container drops it) `fanotify_init` returns `EPERM`, so `scripts/test-privileged-linux.sh` exits 101. Without the env var the test prints `[SKIPPED]` and passes — it must not be read as runtime verification. CI on `ubuntu-latest` with sudo is the intended host. |
| Permission-event response handling, bounded retries, health transitions (Running/Degraded/Failed/Stopped), queue-overflow handling | IMPLEMENTED BUT NOT VERIFIED (runtime) | `fanotify.rs:459-640`; health is global (`GLOBAL_FANOTIFY_HEALTH`) and surfaced via `probe_capabilities` / protection state tests in `kernlock-daemon/tests/protection_state_tests.rs` (mock monitor — simulation only, see §3.5) |
| Threat detection: SHA-256, ELF/PE/Mach-O inspection, entropy, script/command analysis, YAML rules with reason + evidence | COMPLETE AND VERIFIED (unit) | `kernlock-core/src/{analyzer,formats/*,rules,signatures}.rs`; `analyzer_tests.rs`, `paths_tests.rs`, `intelligence_tests.rs` all passing (12 + 4 + 3 tests in core) |
| YARA integration | NOT IMPLEMENTED | No `yara` reference in any `.rs`/`.toml`; `docs/roadmap.md:46-48` lists optional `libyara`/`yara-x` as future work |
| Persistence checks (systemd/cron/XDG autostart/`ld.so.preload`/shell profiles, `/proc` deleted-binary, `/tmp` staging) | IMPLEMENTED BUT NOT VERIFIED (Linux only; Windows/macOS report `Unsupported`) | `linux.rs`; README states the Windows/macOS `Unsupported` position honestly |
| Execution policy Allow/Block/Quarantine/Manual review, Strict/Safe modes | PARTIALLY IMPLEMENTED | Policy evaluation exists in `engine.rs` (`evaluate_authorization_request`, Strict fail-closed paths) and `windows.rs`/`macos.rs` verdict helpers; no evidence of a “Safe mode” distinct from Audit/Protection/Strict in `models.rs` |
| Quarantine: protected vault, `O_NOFOLLOW`, 0600, hash/path/metadata/reason/timestamp in SQLite, rollback, anti-traversal/symlink, no-overwrite, integrity verify, audit logs, startup recovery | COMPLETE AND VERIFIED (unit/integration) | `kernlock-quarantine/src/lib.rs` (2682 lines), 35 quarantine tests passing. **Caveat:** tests 15/16 (0o000 staging-read failures) cannot observe a failure as uid 0 — they now skip explicitly as root (see §6); they still run in CI as non-root |
| Protection health reflects actual fanotify health, not daemon-running | IMPLEMENTED BUT NOT VERIFIED (runtime) | `fanotify.rs` global health + `protection_state_tests.rs`; a daemon running without monitoring is reported Degraded/Failed in the mock tests, but no live privileged run was possible here |

### 3.2 Windows security engine

| Feature | Classification | Evidence |
|---|---|---|
| Minifilter driver (`IRP_MJ_CREATE` exec + `ACQUIRE_FOR_SECTION_SYNCHRONIZATION` exec-section), FileId + volume identity, TOCTOU checks | IMPLEMENTED BUT NOT VERIFIED (no Windows host here) | `kernlock_filter.c:178-340, 409-425`; `windows.rs` `evaluate_request` rejects FileId==0 in Strict, mismatched FileId/volume in all modes — covered by `windows_tests.rs` (4 tests, all passing on Linux) |
| Strict Mode communication (`FilterConnectCommunicationPort` context) | **PARTIALLY IMPLEMENTED on main — critical bug, FIXED on this branch (§6)** | On main, Rust *did* send a versioned context in `start()`/`probe_status()`, but `probe_status()` connected with `StrictMode=0`; the driver `ConnectNotify` unconditionally applied it (`kernlock_filter.c:84-100` on main) and overwrote `g_ClientPort`, and `DisconnectNotify` then closed it — a health probe reset a live Strict-mode driver to fail-open and orphaned the production client. Invalid/NULL/short contexts also reset `g_StrictMode` to 0 |
| Fail-closed Strict Mode (missing client, timeout, invalid/short response, message-ID mismatch, unknown verdict, invalid protocol version, malformed identity) | IMPLEMENTED BUT NOT VERIFIED (driver logic present, no Windows runtime) | `kernlock_filter.c:178-340`: `STATUS_TIMEOUT` explicitly distinguished from `NT_SUCCESS` (comment at :300-303), short/mismatch/unknown-verdict paths deny in Strict mode; protocol-version rejection was **missing** on main (any non-v1 version silently reset Strict to 0) — fixed on this branch |
| Driver build / INF / Inf2Cat / test signing / signature verification | IMPLEMENTED BUT NOT VERIFIED (CI-only; not run here) | `.github/workflows/ci.yml` Windows job: MSBuild (SignMode=Off, InfVerif/ApiValidator/Inf2Cat disabled at build), then a separate Inf2Cat step that fails loudly if `inf2cat.exe` is absent, test-cert creation + `signtool /pa` verification, artifact upload of `.sys`/`.inf`/`.cat`. No `.sys`/`.cat` in repo (build artifacts only) |
| Altitude 325000 | PARTIALLY IMPLEMENTED — documented placeholder, not production | `kernlock_filter.h:10`, `.inf:60`, `windows.rs:24-38`, `driver/windows/README.md:13-15` all document it as a development placeholder requiring a Microsoft-assigned altitude; never claimed as production-ready |
| Real Windows runtime verification (install/load/comms/verdict/Strict/disconnect/unload, inert fixtures) | BLOCKED BY EXTERNAL REQUIREMENTS | No Windows host in this environment; no live-malware use anywhere (inert fixtures only, per policy). Reproducible procedure exists only as CI build steps + `install.ps1`/`uninstall.ps1`, not as a disposable-VM runbook |

### 3.3 macOS security engine

| Feature | Classification | Evidence |
|---|---|---|
| System Extension activation (`OSSystemExtensionRequest`) | NOT IMPLEMENTED | Only a Swift snippet in `extension/macos/README.md:74-82`; no `.swift`/`.m`/`.mm` file, no Rust/ObjC/Swift caller, no delegate, no deactivation, no host-app embedding at `KernLock.app/Contents/Library/SystemExtensions/`; `apps/desktop/src-tauri/src/main.rs` setup only spawns the daemon; `kernlock-daemon/src/main.rs:99-104` starts fanotify (Linux), Unix socket, watcher — no macOS/extension startup |
| Endpoint Security entitlement (source) | BLOCKED BY EXTERNAL REQUIREMENTS (grant absent) | Source present: `kernlock.entitlements:6` (`com.apple.developer.endpoint-security.client=true`), `project.pbxproj:173,193` `CODE_SIGN_ENTITLEMENTS`; but no `DEVELOPMENT_TEAM`, provisioning profile, or hardened-runtime flag; identities generic (`Apple Development` / `Developer ID Application`); CI re-signs ad-hoc (`ci.yml:312` `codesign --force --sign -`) and greps the entitlement back — proves the string is embedded, not that Apple granted/bound it |
| `CODE_SIGNING_REQUIRED=NO` | IMPLEMENTED BUT NOT VERIFIED (CI-only bypass) | Only occurrence: `ci.yml:273-274` for the `xcodebuild` step; absent from `project.pbxproj`. CI verifies an unsigned build, not the signed/notarized product described in the README |
| Native heartbeat `record_native_heartbeat()` | **PARTIALLY IMPLEMENTED on main — critical bug, FIXED on this branch (§6)** | Genuine C caller (`main.c:198-241`, 5 s timer) and daemon receiver (`engine.rs:704-716` → `macos.rs:342-351`) existed, but the daemon blindly trusted the JSON (defaults: missing client → `"endpoint_security"`, missing status → `"active"`, missing pid → `0`), peer-credential validation was Linux-only (`engine.rs:634-646`), and tests fabricated a heartbeat (`macos_tests.rs:100-114`, pid 12345). Any local process could forge `Active`. Expiry (>15 s → Failed) existed but only on `probe_status()` |
| ES startup / `es_new_client` / subscription / last event / disconnect / ES errors / shutdown | PARTIALLY IMPLEMENTED | C: `es_new_client` (`main.c:350`), `es_subscribe(AUTH_EXEC, AUTH_OPEN)` (`:381`), heartbeat + `dispatch_main()`. ES errors logged to stderr and `return 1` **without telling the daemon** (fixed on this branch). No last-ES-event tracking; no socket-close handling; no signal handler / `es_unsubscribe` / `es_delete_client` on the normal path; Tauri `shutdown_daemon` only `kill()`s the daemon, never the extension |
| Real ES event handling (exec/file, verdicts) | PARTIALLY IMPLEMENTED | C side real: `handle_auth_exec`/`handle_auth_open`, `es_respond_auth_result`, 50 ms deadline check, 250 ms daemon IPC timeout, malformed response → error. Daemon side real: `engine.rs:671-702` `eval_es` → static scan + rule match → block/allow, event+alert persisted on block; covered end-to-end over the socket in `unix_socket_tests.rs`. But the Rust verdict path `evaluate_auth_exec()` (`macos.rs:149-175`) has zero non-test callers; the C query sends only path/pid/ppid/is_exec, never cdhash/team_id/deadline/message_id; `NOTIFY_FORK`/`NOTIFY_EXIT` constants never subscribed; verdict parsing is substring matching, not JSON parsing (`main.c:149-160`) |
| `handle_auth_open` NULL process dereference | **BUG on main, FIXED on this branch (§6)** | `main.c:310` guarded `message->process` for the platform-binary fast path, then `:323-324` unconditionally dereferenced `message->process->audit_token`/`->ppid` — a NULL process crashed the root ES client |
| macOS process / persistence / directory scan | NOT IMPLEMENTED | `macos.rs:355-372` return `PlatformError::Unsupported` (“Phase 3”); `scan_path` handles a single file only and silently returns `[]` for a directory (Linux recurses) |
| Honest capability reporting | COMPLETE AND VERIFIED | `macos.rs:205-289`: `kernel_blocking_available`/`auto_quarantine_available` are `false` unless heartbeat-`Active`; otherwise falls back to Audit with a reason; `macos_tests.rs:13-42` asserts no blocking is claimed in any mode. Note `is_privileged` is hardcoded `false` (`macos.rs:279`) |
| CI build of the extension | IMPLEMENTED BUT NOT VERIFIED (re: real enforcement) | `ci.yml:258-322`: `clang` compiles `main.c` (`-Werror`), `xcodebuild` builds the dext, bundle/entitlement checks; never runs `es_new_client`, never activates, never exercises a real verdict |

### 3.4 Daemon, storage, frontend, CI, packaging

| Feature | Classification | Evidence |
|---|---|---|
| Daemon startup/shutdown/restart, Unix socket IPC, loopback HTTP API (`127.0.0.1`), Host/Origin validation, per-install Bearer token (0600) | COMPLETE AND VERIFIED (unit/integration) | `daemon/src/{main,engine,api,auth}.rs`; `api_integration_tests.rs` 5 passed incl. `api_rejects_unauthenticated_and_cross_origin_requests` and `test_daemon_crash_and_restart_policy_and_definition_preservation` |
| IPC peer-credential validation | PARTIALLY IMPLEMENTED | Linux-only (`engine.rs:634-646`, `peer_cred`, root-or-self UID); macOS has no equivalent — this is what made the macOS heartbeat forgeable (fixed in part on this branch by strict heartbeat validation) |
| Threat definitions: signed bundles, pinned trusted keys, transactional update, rollback on failure | IMPLEMENTED BUT NOT VERIFIED (runtime) | `engine.rs:70-260`, `intelligence.rs`; `definitions_api_tests.rs` passing |
| Scan engine: quick/full/custom/file, progress, cancellation, history, reports (Markdown/JSON export) | IMPLEMENTED BUT NOT VERIFIED (runtime) | `scanner.rs` (585), `api.rs` scan routes; `scanner_api_tests.rs` passing |
| Frontend/backend type sync, real protection status | PARTIALLY IMPLEMENTED | `types.ts`/`api.ts`/`App.tsx` largely wired to real APIs; **one simulated production path found and fixed on this branch (§6)**: `handleCheckUpdates` faked a cryptographic check. No other fake dashboard statistics were found in `App.tsx` beyond that function |
| CI: fmt, clippy, Rust tests, frontend build/TS, .deb build, privileged fanotify, Windows driver build+Inf2Cat+test-sign, macOS ext build | IMPLEMENTED BUT NOT VERIFIED (in this env; CI itself not run here) | `.github/workflows/ci.yml` — single workflow, 4 jobs (`linux-build-and-test`, `linux-privileged-acceptance`, `windows-build-and-test`, `macos-build-and-test`). InfVerif/ApiValidator are disabled at driver build time (`EnableInfVerif=false`, `EnableApiValidator=false`) while StampInf is preserved — documented in commit history, but it means the build step does not run those two validators |
| Packaging: Linux `.deb` + systemd service, install/uninstall | IMPLEMENTED BUT NOT VERIFIED (clean-env install not run here) | `scripts/package-deb.sh`, `packaging/systemd/kernlock.service`, `kernlock.service`; CI builds the `.deb` and uploads it, but does not install it on a clean image and verify service health |
| Windows installer / macOS packaging | PARTIALLY IMPLEMENTED | Windows: `install.ps1`/`uninstall.ps1` + driver package only, no MSI/installer; macOS: Xcode project builds a `.systemextension`, no host-app embedding or activation flow (see §3.3) |
| Documentation | PARTIALLY IMPLEMENTED | `README.md`, `docs/{architecture,permissions-and-limitations,platform_integration_matrix,roadmap,key_custody_and_rotation}.md` are broadly honest about limitations; the Windows/macOS guides describe intended flows, not verified ones |

## 4. TODO / FIXME / mock sweep (main)

- `grep -riE 'todo|fixme|mock|simulat|unimplemented|placeholder'` over `*.rs/*.ts/*.tsx/*.c/*.h`: the only production-path hit was `apps/desktop/src/App.tsx:307` (“Simulate cryptographic check…”, fixed §6). All other hits are in tests (mock monitors in `protection_state_tests.rs`, `FanotifyPermissionMonitor::new_mock` at `fanotify.rs:803`, simulated crash/restart in daemon tests, simulated TOCTOU races in quarantine tests) — test-only, correctly labelled, and not used as production evidence except where noted in §3.1/§3.3.
- `unwrap()`/`expect()` in production security paths: `engine.rs:86` (`trusted_keys.read().unwrap()`, fixed §6), `rules.rs:375` (`expect` on built-in YAML — justified: static bundled data, fails fast at startup if corrupt), `intelligence.rs:42` (timestamp fallback, `unwrap_or_else` guarded). No other production `unwrap()`/`expect()` in the audited crates.

## 5. Tests actually executed (this branch, Linux x86_64)

| Check | Result |
|---|---|
| `cargo test --workspace` | **97 passed, 0 failed** (25 test binaries, after the §9 addendum fixes). Breakdown includes core 14+4+3, daemon 5+4+6+1+1, platform fanotify 6 / macOS 3 / Windows 5 / capability 2, quarantine 37, storage 6. **Disclosure:** 2 quarantine tests (15/16) return early as uid 0 — their assertions did not execute here; they run in CI as non-root |
| `cargo test -p kernlock-platform --test macos_tests` + `-p kernlock-daemon --test unix_socket_tests` | 3 + 1 passed (after macOS heartbeat hardening) |
| `cargo test -p kernlock-platform --test windows_tests` | 5 passed, incl. new protocol-v2 layout/probe-isolation test |
| `cargo clippy --workspace --all-targets -- -D warnings` | Pass (exit 0). One warning only: unused `tracing` dependency in `kernlock-core/Cargo.toml:17` |
| `cargo fmt --all -- --check` | Pass |
| Frontend `npm ci && npm run build` (`tsc && vite build`) | Pass (1574 modules, `dist/index-D7tGO700.js` 195 kB) |
| Frontend `npm run test:sidecar` | Pass (sidecar architecture validator) |
| `scripts/test-privileged-linux.sh` (root, `KERNLOCK_REQUIRE_PRIVILEGED=1`) | **Exit 101 — BLOCKED, not passed.** `fanotify_init` fails `EPERM` in this container (no `CAP_SYS_ADMIN` despite uid 0). The test correctly panics under `REQUIRE_PRIVILEGED` instead of silently skipping. Real kernel execution blocking is therefore **NOT runtime-verified in this environment**; it needs a privileged Linux host / CI runner |
| Windows driver build / macOS extension build | **Not executed here** — no Windows host, no macOS host, no WDK/Xcode. CI jobs cover build-only verification |
| Clean-install `.deb` / Windows installer / macOS activation | **Not executed here** — see §3.4 |

## 6. Fixes implemented on `p13-security-completion`

| Commit | Fix |
|---|---|
| `ab643b1` — macOS heartbeat / ES client | Daemon heartbeat now requires explicit `client`/`status` and a live pid (`kill(pid,0)`); no defaults to `active`/pid 0. Socket-fallback warning logged. Extension `connect_daemon_socket()` tries primary, `$KERNLOCK_SOCKET_PATH`, then data-dir fallback (closes the split-path bug). Extension reports `es_new_client`/subscribe failures to the daemon (`not_entitled`/`not_permitted`/`failed`) instead of exiting silently. `handle_auth_open` NULL-process guard (was a root-client crash). Daemon-verified clean verdicts use `cache=false` so a modified file is re-checked |
| `e6cefcf` — Windows protocol v2 | `KERNLOCK_PORT_CONTEXT` v2 (16 bytes, C+Rust): `ConnectionKind` 0=production / 1=probe. Driver probe connections no longer touch `g_StrictMode`/`g_ClientPort` and are ignored on disconnect (marked by connection cookie). NULL/short/invalid-version/unknown-kind contexts are rejected with `STATUS_INVALID_PARAMETER` without resetting Strict mode (legacy v1 treated as production). Rust `probe_status()` sends kind=probe, `start()` sends kind=production. New layout/probe-isolation test |
| `47e8e28` — tests / daemon robustness | Quarantine tests 15/16 skip explicitly as uid 0 (permission bits do not deny root) instead of failing or weakening assertions. `engine.rs` poisoned-lock recovery instead of `unwrap()` panic at startup |
| `5ef122a` — frontend honesty | `handleCheckUpdates` no longer simulates a 1200 ms “Verified Ed25519 signature” check with hardcoded version/counts; it calls real `GET /api/definitions/status` (new `DefinitionStatus` type + `api.getDefinitionsStatus()`) and reports the daemon’s actual loaded version/counts/last-updated, with an error message on failure |

## 7. Remaining incomplete work / external blockers

1. **macOS System Extension activation** — NOT IMPLEMENTED. Needs a Swift/ObjC host implementation of `OSSystemExtensionRequest`, user-approval handling, host-app embedding, and a real macOS host to test.
2. **Apple Endpoint Security entitlement grant** — BLOCKED. Apple must formally grant `com.apple.developer.endpoint-security.client` to a Team ID; ad-hoc signing in CI proves nothing about the grant.
3. **Windows runtime verification** — BLOCKED. Needs a disposable Windows VM with test-signing: driver install/load, Filter Manager comms, verdict handling, Strict fail-closed, disconnect/timeout, inert-fixture blocking, unload/restart. Also needs a Microsoft-assigned altitude (325000 is a placeholder) and WHQL attestation signing for production.
4. **Linux privileged fanotify runtime verification in this environment** — BLOCKED (no `CAP_SYS_ADMIN` in this container). CI (`ubuntu-latest` + sudo) is the intended host; the script fails loudly (exit 101) rather than passing silently.
5. **YARA integration** — NOT IMPLEMENTED (roadmap only).
6. **macOS process/persistence/directory scanning** — NOT IMPLEMENTED (`Unsupported`, Phase 3).
7. **Rust verdict path for macOS (`evaluate_auth_exec`)** — dead code (zero non-test callers); the C client sends only path/pid/ppid/is_exec, never cdhash/team_id/deadline/message_id; verdict parsing is substring matching, not JSON.
8. **Packaging verification** — `.deb` clean-install/service-health, Windows installer, macOS host+extension packaging: not verified here.
9. **CI gaps** — InfVerif/ApiValidator disabled at driver build time; no clean-install job; privileged test depends on the runner having `CAP_SYS_ADMIN`.
10. **Minor** — unused `tracing` dependency in `kernlock-core` (clippy warning); `is_privileged` hardcoded `false` in macOS provider; no distinct “Safe mode”.

## 8. Release-readiness verdict

**Not ready for production.** Linux static detection, scanning, quarantine and the authenticated daemon are real and tested (97 unit/integration tests passing), and the three critical bugs above are fixed on this branch. But kernel-level pre-execution blocking is **not runtime-verified on any platform in this environment**: Linux needs a privileged host, Windows needs a real Windows VM + test-signing, macOS needs Apple entitlement approval + a real Mac + the activation lifecycle. The product must continue to report those platforms as not-protected / runtime-verification-unavailable until those checks pass.

## 9. Addendum — late-arriving audit findings (2026-12-11, after the first delivery)

Three parallel audit reports arrived after §1–§8 were written. Their findings were checked against the code before being recorded here; two were fixed on this branch, the rest are open and listed as such. One claim in the Linux report was stale: it said the Rust toolchain was broken (`rustc -vV: missing manifest`) and no tests could run — the toolchain was installed during this work (`rustup`, stable 1.100.1) and the full workspace suite was then executed (§5), so its “nothing verified by execution” limit no longer applies.

### 9.1 Fixed on this branch (addendum commits)

| Finding | Fix |
|---|---|
| **Policy update completely unvalidated** (daemon audit): `engine.rs update_policy()` only stamped `updated_at` and saved. Threshold 0 quarantines everything, >100 never auto-quarantines, scan cap 0/huge accepted, relative paths accepted — an authenticated API caller could silently neuter protection; frontend clamps are bypassable. Also `PolicyConfig::is_path_excluded` was a naive prefix match, so `/tmp` also excluded `/tmp-evil` (same bug duplicated in `analyzer.rs is_path_excluded`) | `PolicyConfig::validate()` in `models.rs` (threshold 1–100, scan cap 1–1024 MB, absolute watch/excluded paths, 64-char hex excluded hashes, non-empty excluded processes), enforced in `update_policy()`; `api.rs` returns 400 for `invalid policy` errors instead of 500. `is_path_excluded` now uses a component-boundary match (`/tmp` excludes `/tmp/x`, not `/tmp-evil`); `analyzer.rs` delegates to the single implementation. New tests: `exclusion_uses_component_boundary_not_prefix`, `policy_validate_rejects_neutering_values` |
| **Quarantine restore/delete trust DB-stored paths; restore parent TOCTOU** (Linux audit): `restore`/`delete` used `record.vault_path`/`original_path` verbatim from SQLite with no containment check (intake-only check at `lib.rs:220-226`); `create_dir_all(parent)` follows a symlinked parent created after quarantine, redirecting the restored malicious file | `contained_vault_path()` requires the canonical parent to equal the canonical vault dir (vault files are direct `{uuid}.locked` children) and is enforced in both `restore_file_with_injection` (with rollback) and `delete_permanently_with_injection` (before the CAS state change). `ensure_parent_has_no_symlink()` refuses any symlinked ancestor before `create_dir_all`. New tests: `restore_and_delete_refuse_vault_path_outside_vault`, `restore_refuses_symlinked_parent_directory` |
| **Windows installer silently succeeds with no driver** (Windows audit): `install.ps1` never checked `$sysFile` (only `.inf`), never checked `.cat`/signature, used `Invoke-Expression`, warned (never failed) on testsigning-off / `fltmc load` failure, and warned when the filter was absent — exit 0 with no driver loaded | `install.ps1` now fails (exit 1) on missing `.sys`/`.cat`, on `signtool verify /pa` failure for `.sys` and `.cat`, on INF-install failure, on `fltmc load` failure, and when `KernLockFilter` is absent from `fltmc filters`; `Invoke-Expression` replaced with a direct `rundll32` call with fixed args |
| **Bogus message-ID comparison in Rust Minifilter loop** (Windows audit): `windows.rs start()` compared the driver's own counter (`header.message_id`) with Filter Manager's outer `msg.message_id` — two namespaces that almost always differ — warned, and still replied | Comparison removed with an explanatory comment; integrity is enforced by the driver (reply inner MessageId vs request) and by `evaluate_request` echoing the inner ID |

### 9.2 Open — not fixed on this branch

| Finding | Status / evidence |
|---|---|
| **Linux separate-mount bypass**: `fanotify.rs init_with_target(None)` marks only `/` (`FAN_MARK_MOUNT`); `discover_mounts()` itself labels `/home`, `/boot`, USB mounts unmonitored. Binaries on a separate mount execute unblocked while protection reports `Active` | **NOT IMPLEMENTED.** Fix: enumerate `/proc/mounts` and mark each non-pseudo mount (or `FAN_MARK_FILESYSTEM` where supported), and downgrade `Active`→`Degraded` while any writable mount is unmarked. Needs a privileged host to verify |
| **Synchronous, uncached scan in the permission-event loop (DoS + bypass)**: `fanotify.rs start()` scans inline before replying; no dedup cache, timeout, or worker pool; a malformed event or `send_response` failure abandons the rest of the buffer's pending events without responding; scan errors and queue overflow fail open in Protection mode | **PARTIALLY IMPLEMENTED.** Needs: bounded cache keyed by (dev, ino, mtime, sha256), scan timeout, scanning off the event thread, and replying to every pending event (or failing closed) before exiting the loop |
| **No graceful shutdown / stale `Running` scans**: no `SIGTERM`/`SIGINT` handler, `axum::serve` without `with_graceful_shutdown`, Tauri `kill()`, systemd `KillMode=process`; nothing reconciles stale `Running` scan jobs on startup (quarantine is reconciled, scans are not) | **NOT IMPLEMENTED** |
| **No dedup / coalescing**: every open re-scans and re-hashes the whole file; watcher forwards every `Create`/`Modify` with no coalescing (`engine.rs:1079-1140`) | **NOT IMPLEMENTED** |
| **Windows port is unauthenticated**: no identity/authorization check in `KernLockPortConnectNotify`/`PortMessageNotify`; default `FLT_PORT_ALL_ACCESS` SD; any connected client can send `KernlockPolicyUpdateMsg{1,0}` to clear Strict and can reply `Allow` to every verdict | **NOT IMPLEMENTED.** Fix: restrict the port SD to SYSTEM/Admin + the daemon service SID and validate the connecting process/token. Windows-only; cannot be verified here |
| **Windows reparse-point/symlink handling**: no `FILE_FLAG_OPEN_REPARSE_POINT`, no reparse check; Rust follows symlinks on open; driver uses `FLT_FILE_NAME_NORMALIZED` | **NOT IMPLEMENTED** |
| **Windows post-scan TOCTOU**: after scanning, only file size is re-checked (`windows.rs:432-441`); a same-size swap after scan (before reply) is undetected; no FileId/volume/mtime/hash re-verification | **PARTIALLY IMPLEMENTED** |
| **Windows fail-open boot state**: `g_StrictMode` defaults to 0 with no persistent Strict config, so after driver load/reboot executions are allowed until the Strict daemon connects | **NOT IMPLEMENTED.** Fix: persist Strict intent (e.g. registry) so the driver starts fail-closed |
| **Storage silent corruption substitution**: corrupt UUID → fresh `Uuid::new_v4()`, corrupt timestamp → `Utc::now()` (`storage/lib.rs:281,284,353-357,…`) instead of erroring, breaking event↔alert linkage | **NOT IMPLEMENTED** |
| **DB migrations/integrity**: `CREATE TABLE IF NOT EXISTS` for 8 tables, WAL + foreign keys, but no `user_version`, migration framework, `integrity_check`, backup, or vacuum | **NOT IMPLEMENTED** |
| **Logging/rotation**: daemon logs to stdout only (systemd journal); Tauri `daemon.log` is unbounded append, and the normal sidecar path discards daemon stdout/stderr | **PARTIALLY IMPLEMENTED** |
| **Stale docs**: `docs/permissions-and-limitations.md` claims fanotify pre-execution blocking is “not yet implemented (Phase 2)”, contradicting `fanotify.rs` (probe/init/`FAN_OPEN_PERM\|FAN_OPEN_EXEC_PERM` + response loop); `docs/key_custody_and_rotation.md:36` documents `POST /api/v1/definitions/update`, real route is `/api/definitions/update` | **NOT IMPLEMENTED** (docs fix) |
| **Other Linux gaps**: only `FAN_OPEN_PERM\|FAN_OPEN_EXEC_PERM` (no `FAN_ACCESS`/`FAN_MODIFY`/`FAN_CLOSE_WRITE` — writes are never blocked, only later open/exec); queue overflow sets `Degraded` but never recovers to `Running` without restart; `stop()` closes the fd while the loop thread may still be in `poll`/`read` (fd reuse); no signal handler; `linux.rs scan_recursive` uses `fs::read()` (whole file) with unbounded recursion; `scanner.rs` bypasses `max_scan_file_size_mb`; watcher `mpsc::channel(256)` + `blocking_send` can stall; persistence checks miss `/usr/lib/systemd/system`, timers, user crontabs, `at`, `.bash_profile`, and hardcode `enabled:true`; ELF is 64-bit W+X only; hash signatures include a dead 40-char CRLF-EICAR entry and an `"abc"` canary; service unit lacks `NoNewPrivileges`/`ProtectSystem`/`PrivateTmp` hardening and runs as root with `CAP_DAC_OVERRIDE`/`CAP_DAC_READ_SEARCH` | **PARTIALLY IMPLEMENTED / NOT IMPLEMENTED** as noted per item |
| **Other daemon/frontend gaps**: missing Host/Origin headers pass the middleware check (Bearer still required); no rate-limit or body-size limit; definitions tab hardcodes `Status: Active` (`App.tsx:1270`); TS/Rust type drift (`SecurityEvent.metadata`, `FileScanResult.confidence`, `RuleMatch.category`, `DetectionRuleDef.target/category`); packaged `rules/builtin_rules.yaml` is never read (rules are compile-time `include_str!`); version `0.1.0` hardcoded in 5 places; duplicate `kernlock.service` at repo root and in `packaging/systemd/` | **PARTIALLY IMPLEMENTED / NOT IMPLEMENTED** as noted per item |

