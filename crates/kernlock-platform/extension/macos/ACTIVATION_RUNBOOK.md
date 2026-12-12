# KernLock macOS — System Extension Activation Runbook (real Mac)

> **Current status: BLOCKED.** No Apple Endpoint Security entitlement
> grant, no real Team ID signing, and no macOS host are available in
> the development/CI environment. Everything below that needs a real
> Mac, a granted entitlement, or user/MDM approval is **unverified**
> until executed and observed there. CI only: compiles `main.c`
> (`-Werror`), builds the `.systemextension` with ad-hoc signing,
> type-checks the Swift activation host (`swiftc -typecheck`), and
> checks plist/bundle-id consistency. **CI never activates the
> extension and never proves enforcement.** KernLock must keep
> reporting macOS protection as Unavailable/Degraded until a validated
> ES heartbeat (protocol v1, `subscription_state=subscribed`) arrives.

## 0. Prerequisites (all BLOCKED until done)

1. **Apple Developer Program** membership with a Team ID
   (`REPLACE_WITH_TEAM_ID` placeholders in `scripts/package-macos.sh`
   and `KernLockExtension.xcodeproj`).
2. **Endpoint Security entitlement grant** for
   `com.apple.developer.endpoint-security.client`, requested at
   https://developer.apple.com/contact/request/endpoint-security/
   Apple reviews the use case and binds the capability to the Team
   ID / App ID. Without the grant, `es_new_client` returns
   `ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED` (the extension reports
   `not_entitled` to the daemon and exits) no matter how it is signed.
3. **System-extension install entitlement**
   `com.apple.developer.system-extension.install` on the host app
   (template: `host/KernLockHost.entitlements`), via provisioning
   profile for the host App ID. The dext bundle ID is
   `com.kernlock.security.dext`; the host app ID is currently
   `io.kernlock.desktop` (Tauri config) — confirm both are registered
   under the same team before requesting capabilities.
4. **Developer ID Application** certificate for the team (distribution
   outside the Mac App Store; system extensions + ES are not a
   Mac App Store configuration for this product shape).
5. A **real Mac** (Apple silicon or Intel) running a supported macOS
   (deployment target 11.0), with admin access. A VM is acceptable
   only if it can approve system extensions and grant FDA; SIP/AMFI
   relaxations used for debugging invalidate enforcement conclusions
   and must be recorded if used.

## 1. Build, embed, sign, notarize

```bash
cd crates/kernlock-platform/extension/macos
scripts/package-macos.sh --check   # plist/bundle consistency, signs nothing

export KERNLOCK_TEAM_ID=<TEAM_ID>
export KERNLOCK_SIGN_IDENTITY="Developer ID Application: <Org> (<TEAM_ID>)"
export KERNLOCK_HOST_APP=/path/to/KernLock.app   # Tauri bundle output
xcrun notarytool store-credentials kernlock-notary \
  --apple-id <apple-id> --team-id "$KERNLOCK_TEAM_ID"
export KERNLOCK_NOTARY_PROFILE=kernlock-notary
scripts/package-macos.sh
```

The script refuses placeholder values, builds the dext, signs it
first (hardened runtime + ES entitlements + timestamp), embeds it at
`KernLock.app/Contents/Library/SystemExtensions/com.kernlock.security.dext.systemextension`,
signs the host app (hardened runtime + host entitlements), verifies,
notarizes, and staples. Signing order is inside-out; never sign with
`--deep`.

**Known gap (BLOCKED):** the Swift activation host
(`host/SystemExtensionManager.swift`) is not yet linked into the
Tauri binary. Linking it (Swift static library + C bridge, or an
Xcode host target) and wiring an "Enable protection" UI action to
`activate()`/`deactivate()` must be done and verified on a Mac. The
Tauri command `get_system_extension_status` currently only reports
whether the bundle is embedded (`activation_state:
"unknown_not_queried"`); it never fabricates activation.

## 2. Install and activate on the target Mac

1. Copy the notarized `KernLock.app` to `/Applications` (system
   extensions must be activated from the installed location).
2. Launch KernLock and trigger activation (once the host is linked).
   Expected delegate outcomes, in order of possibility:
   - `needsUserApproval` → System Settings → Privacy & Security →
     allow the KernLock system extension. Protection is **not**
     active yet.
   - `willCompleteAfterReboot` → reboot, then re-check.
   - `activationCompleted` → request finished; **not** proof of ES
     enforcement. Continue to step 3.
   - `failed(...)` → record the exact error; do not retry-loop.
     Common causes: missing entitlement, host/dext team mismatch,
     extension not embedded, notarization/staple missing.
   - Enterprise alternative: MDM `com.apple.system-extension.install`
     profile pre-approving team + `com.kernlock.security.dext`.
3. Grant **Full Disk Access** to the extension/host as prompted
   (System Settings → Privacy & Security → Full Disk Access), or via
   MDM TCC profile. Without FDA the client reports `not_permitted`.

## 3. Verify enforcement (the only Active evidence)

1. Start the daemon; confirm the socket it bound
   (`/var/run/kernlock/kernlock.sock` or the logged fallback).
2. Check daemon status: protection may read **Active** only when the
   heartbeat shows `status=active`, `subscription_state=subscribed`,
   current `protocol_version`, extension version, and a fresh
   last-event age. `Degraded` with a reason (unsubscribed, stale
   last event >1h, old protocol) means **not enforcing**.
3. `systemextensionsctl list` shows the extension enabled/activated.
4. Functional test in Protection mode: place a known test payload
   (e.g. an EICAR-style test file / rule-matching binary) and attempt
   execution; expect a block, an event + alert in the daemon, and
   `last_event_age_secs` resetting. Repeat in Strict mode with the
   daemon stopped (expect deny) and Protection mode with the daemon
   stopped (expect allow/fail-open) to confirm fallback semantics.
5. Lifecycle: deactivate via the host (`deactivate()`), confirm the
   daemon leaves Active within one heartbeat interval + expiry
   (≤15s), then re-activate and confirm recovery. Kill the extension
   process and confirm heartbeat expiry flips status to Failed.
   Upgrade test: install a host with a higher dext bundle version
   (replacement accepted) and a lower one (replacement declined).

Record macOS version, hardware, team ID, entitlement grant evidence,
and the exact status transitions for every run. A run that cannot
show step 3.2–3.4 is not a verification.

## 4. Troubleshooting map (daemon status → cause)

| Daemon report | Meaning | First check |
|---|---|---|
| `NotInstalled` | No heartbeat ever received | Extension activated? Daemon socket path split? |
| `Degraded` / `starting` | Client started, not yet subscribed | Wait; then check `es_new_client` result in extension log |
| `AwaitingApproval` | User/MDM approval pending | Privacy & Security settings / MDM profile |
| `not_entitled` | ES entitlement not granted/bound | Apple grant, provisioning profile, signing team |
| `not_permitted` | FDA missing or not root | Full Disk Access grant |
| `Degraded` unsubscribed/stale | Alive but not proven enforcing | Subscription failure, stale last event, old client version |
| `Failed` | Crash, shutdown, heartbeat expiry >15s | `log show` for the extension, crash reports |

## 5. Explicitly BLOCKED / unverified

- Apple ES entitlement grant and Team ID signing (external approval).
- Swift host linkage into the Tauri app + activation UI.
- Activation, approval, FDA, reboot completion, replacement, and
  deactivation flows on a real Mac.
- Real AUTH_EXEC/AUTH_OPEN enforcement, deadline behaviour under load,
  and daemon-down fallback on macOS.
- Notarization of a real build and Gatekeeper assessment.
- macOS process/persistence/directory scanning (still `Unsupported`).
