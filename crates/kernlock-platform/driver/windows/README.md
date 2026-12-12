# KernLock Security — Windows Filesystem Minifilter Driver

This directory contains the Windows Filesystem Minifilter Driver source code, build definition, and installation scripts for KernLock.

> **Verification status: runtime BLOCKED in the development environment.**
> There is no Windows host where this code is developed. CI builds the
> driver with the WDK, runs Inf2Cat and test-signs it; that proves it
> compiles and packages, **not** that it loads or enforces anything.
> Runtime behaviour must be verified on a disposable Windows VM using
> the runbook in §7 before any protection claim is made.

---

## 1. Microsoft Minifilter Altitude Allocation Requirements

- The **FSFilter Anti-Virus** group is altitude range **320000 – 329999**.
- KernLock's development driver specifies altitude **`325000`** in `kernlock_filter.inf` and `kernlock_filter.h`.
- **CRITICAL**: `325000` is a development placeholder. Production must
  request an assigned altitude from Microsoft (`fsfilt@microsoft.com` /
  Hardware Dev Center). An unallocated altitude risks collisions and
  installation failures.

## 2. Driver Signing Requirements

1. **Development**: `bcdedit /set testsigning on`, reboot, test-sign
   with a local test certificate (`signtool.exe`).
2. **Production**: WHQL attestation signing via Microsoft Partner
   Center with an EV code-signing certificate. Self-signed drivers are
   rejected by kernel code-integrity policy.

## 3. Communication Protocol (v3)

Port `\KernLockFilterPort`, Filter Manager communication port
(`FltCreateCommunicationPort` / `FilterConnectCommunicationPort`).
Shared packed structures are defined in `kernlock_filter.h` and mirrored
in `crates/kernlock-platform/src/windows.rs`; sizes are asserted by the
Rust tests (context 16, policy update 24, request 2140, response 296).

- **Connection context v2**: version, StrictMode (0/1), connection kind
  (0 = production, 1 = health probe), Reserved = 0, exact size. Legacy
  v1 contexts are rejected.
- **Policy update**: protocol version 3, message type 1, StrictMode
  0/1, and a sequence that must strictly increase within one
  authenticated production connection. Replayed updates (e.g. an old
  "clear Strict") are rejected.
- **Execution request**: version 3, message type 2, monotonic
  sequence == message id, driver-issued nonzero nonce, process/thread
  ids, desired access, FileId, volume serial, file attributes
  (including `FILE_ATTRIBUTE_REPARSE_POINT`), reparse tag, file size,
  last-write time, and the normalized NT path.
- **Verdict reply**: must echo message id, sequence and nonce exactly,
  carry version 3, a verdict in {Allow, Block, Audit} and a consistent
  NtStatus. Invalid, stale, replayed or mismatched replies **deny in
  every mode**. The nonce is a freshness binding, not a secret;
  authenticity comes from the authenticated connection (§4).

The daemon converts the NT device path to a Win32-openable path
(`\\?\GLOBALROOT\Device\...`), opens reparse points with
`FILE_FLAG_OPEN_REPARSE_POINT` (never silently following them), and
refuses to vouch for reparse points in Strict/Protection modes. Before
allowing, it re-verifies FileId, volume, size, mtime and SHA-256
(post-scan re-hash vs the hash computed during scanning), so a
same-size swap during the scan is denied in Strict and Protection
modes. This doubles read I/O for large files inside the driver's
500 ms verdict timeout; a timeout denies in Strict mode and fails
open in Protection mode (documented residual, §6).

## 4. Authentication Design

Threat addressed: previously, any process that could connect to the
port could claim the production slot, clear Strict mode with a policy
update, and reply Allow to every verdict. (The default Filter Manager
security descriptor already limited connection to SYSTEM and
Administrators, so this was an *administrator/SYSTEM-tier* gap, not an
unprivileged one — still unacceptable for a security product, because
any elevated process, not just the daemon, controlled enforcement.)

Layers, all enforced in `kernlock_filter.c`:

1. **Port DACL** (explicit, built in DriverEntry): `FLT_PORT_ALL_ACCESS`
   for SYSTEM, the Administrators group, and the optional configured
   daemon service SID only. Everyone else is denied by the object
   manager at connect time. If DACL construction fails, DriverEntry
   fails — there is no fallback to a wider descriptor.
2. **ConnectNotify process validation**: the connecting process's
   *primary token* (thread impersonation ignored) must have user SID
   SYSTEM or the configured daemon service SID, or carry the enabled,
   non-deny-only Administrators group. No PID-only check.
3. **Daemon image pinning** (if `DaemonImagePath` is configured): the
   connecting process image (`SeLocateProcessImageName`) must match.
   An NT device path (`\Device\HarddiskVolumeN\...`) pins exactly; a
   Win32 path (`C:\...`) is matched as the suffix after the drive
   letter and does **not** pin the volume — prefer the NT path.
4. **Single production client**: a second production connection is
   rejected without disturbing the live client (the daemon's reconnect
   loop retries). Probe connections are authenticated the same way but
   can never change Strict mode, replace the production client, or send
   policy updates (connection-cookie check in `PortMessageNotify`).
5. **Message validation**: §3. Policy updates only from the
   authenticated production cookie, with replay protection.

Configuration, under
`HKLM\SYSTEM\CurrentControlSet\Services\KernLockFilter\Parameters`
(writable only by SYSTEM/Administrators by default — keep it that way;
anyone who can write it can reconfigure authentication):

| Value | Type | Meaning |
|---|---|---|
| `StrictMode` | REG_DWORD 0/1 | Persisted Strict mode (below). INF default 1. |
| `DaemonImagePath` | REG_SZ | Optional daemon image pin (layer 3). |
| `DaemonServiceSid` | REG_SZ | Optional string SID (`S-1-...`) of the daemon service account; added to the DACL and accepted at connect. Malformed values fail DriverEntry rather than being ignored. |

`install.ps1` writes these before loading the driver
(`-StrictMode`, `-DaemonImagePath`, `-DaemonServiceSid`), validates
them, reads them back, and exits nonzero on any failure. Without
`-DaemonImagePath` it warns that any SYSTEM/Administrator process can
connect as the daemon.

### Persistent Strict mode / boot behaviour

`StrictMode` is loaded in DriverEntry **before** filtering starts, so
once the driver loads it is fail-closed immediately if Strict was
persisted — executions are denied until the authenticated daemon
connects and (if policy says so) clears it. Policy updates from the
authenticated daemon persist the new value; a clear that cannot be
persisted does not take effect, and an enable that cannot be persisted
still takes effect in memory and reports the error. Disconnect and
unload deliberately retain Strict mode and its persisted value.

Limit: the service is demand-start (`StartType = 3`), so after a
reboot nothing is enforced until something loads the driver
(`fltmc load KernLockFilter`, normally by the daemon service at
startup). Early-boot (boot-start) loading is **not** implemented or
verified; do not claim pre-daemon boot protection beyond "fail-closed
from driver load".

## 5. Building the Driver

Visual Studio 2022 + Windows 11 SDK/WDK, then:

```cmd
msbuild kernlock_filter.vcxproj /p:Configuration=Release /p:Platform=x64
```

CI (`.github/workflows/ci.yml`, Windows job) additionally runs the Rust
Windows tests and clippy for the Windows target, Inf2Cat (fails if the
tool or catalog is missing), and test-signing with `signtool verify
/pa` (fails on nonzero exit). None of that is runtime verification.

## 6. Known Limits

- **No Windows runtime verification** (see banner). Altitude is a
  placeholder; production needs an assigned altitude + WHQL signing.
- **No daemon code-signing check**: image pinning is by path, not
  Authenticode signature or PPL/ELAM. An administrator who can replace
  the daemon binary at the pinned path, write the Parameters key, or
  unload the driver can defeat enforcement; the design raises the bar
  from "any elevated process" to "must control the daemon's identity",
  it does not make the driver tamper-proof against administrators.
- **Protection mode fails open** on verdict timeout/communication
  error (Strict denies). Invalid replies deny in all modes.
- **Pre-create identity may be unavailable**: in `IRP_MJ_CREATE`
  pre-op the file object may not be fully opened, so FileId/size/mtime
  queries can return zeros. The daemon denies zero identity in Strict
  mode and verifies what is present in Protection mode.
- **Reparse points are blocked** in Strict/Protection modes rather
  than followed; legitimate symlink-based executables will be denied
  until target revalidation is implemented and verified.
- **500 ms verdict budget** includes scan + post-scan re-hash; very
  large files may time out (deny in Strict).
- Demand-start only (§4); no early-boot protection claim.

## 7. Runtime Verification Runbook (disposable Windows VM)

**BLOCKED in the development environment — not yet executed.** Use a
disposable VM snapshot, test-signing on, inert fixtures only (never
live malware). Record pass/fail per step; do not ship on partial pass.

1. **Install/load**: build + Inf2Cat + test-sign (CI artifacts),
   `.\install.ps1 -DaemonImagePath <daemon.exe path> -DaemonServiceSid <sid if used>`;
   confirm exit 0, `fltmc filters` lists KernLockFilter at 325000, and
   Parameters values match what was passed. Repeat with a bogus
   `-DaemonServiceSid` and a missing `-DaemonImagePath` file: installer
   must exit nonzero and not load the driver.
2. **Unauthorized client rejection**:
   - Standard (non-admin) user attempts `FilterConnectCommunicationPort`:
     must be denied by the DACL.
   - Elevated process that is *not* the pinned daemon image attempts a
     production connect and a policy update clearing Strict: connect
     must be rejected, Strict unchanged.
   - Second production connect while the daemon is connected: rejected,
     daemon unaffected. Probe connect + policy update from the probe:
     policy update rejected, Strict unchanged.
   - Replayed policy update (resend an old sequence): rejected.
3. **Comms/verdicts**: daemon connected in Protection mode; run a clean
   inert executable (allowed) and an inert fixture matching a test rule
   (e.g. a text file containing the rule's test string, renamed and
   executed) — must be blocked with ACCESS_DENIED and logged.
4. **Strict persistence**: enable Strict via daemon policy; stop the
   daemon; execution of a clean inert executable must be denied
   (disconnect fail-closed). Reboot; `fltmc load KernLockFilter`
   *without* starting the daemon; execution must still be denied
   (persisted Strict). Start the daemon in Protection mode; execution
   allowed again and `StrictMode` registry value now 0.
5. **Timeout**: daemon connected but not replying (suspend it) in
   Strict mode: execution denied after ~500 ms, no hang. In Protection
   mode: allowed after timeout (documented fail-open).
6. **Reparse/TOCTOU**: execute through a symlink/junction to a clean
   binary in Strict and Protection modes: blocked. (Same-size swap
   during scan is covered by Rust unit tests of the comparison logic;
   a live race test is optional and must use inert files.)
7. **Unload/reload**: `fltmc unload KernLockFilter`, confirm clean
   unload (no bugcheck), executions no longer intercepted; reload and
   confirm persisted mode still applies. `.\uninstall.ps1` removes the
   service; configuration retained unless `-RemoveConfig`.
8. **Stability**: Driver Verifier (standard settings) on
   `kernlock_filter.sys` through steps 1–7; no verifier bugchecks,
   no pool leaks reported on unload.

## 8. Installation and Testing

Run PowerShell as Administrator:

```powershell
.\install.ps1 -DaemonImagePath "C:\Program Files\KernLock\kernlock-daemon.exe"
.\uninstall.ps1            # configuration retained
.\uninstall.ps1 -RemoveConfig
```
