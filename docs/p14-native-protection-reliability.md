# P14 — Native Protection Reliability

Stacked on unmerged P13 PR #1 (remote HEAD 11ef585). This branch/PR diff vs
main therefore includes P13 + P14 until PR #1 merges. Do not merge automatically.

## Implemented in code
- Linux: mountinfo hot-plug/unmount/remount monitoring with duplicate-mark
  prevention and Degraded-never-Active coverage; bounded worker pool,
  identity+ctime verdict cache with in-flight coalescing, per-scan deadline,
  exactly-once permission responses, malformed/overflow handling,
  Protection/Strict fail-closed on scan error/timeout/overflow, graceful
  stop without fd-reuse race, overflow resync recovery. Privileged CI
  acceptance now exercises production multi-mount + hot-plug lifecycle.
- Windows: authenticated Minifilter port (explicit DACL SYSTEM/Admin/optional
  daemon service SID, token + optional image-path validation, single
  production client, probes cannot change policy), persistent StrictMode
  loaded in DriverEntry, protocol v3 replay/freshness validation, reparse
  refusal, full FileId/volume/size/mtime/SHA-256 TOCTOU check.
- macOS: Swift OSSystemExtensionRequest activation/deactivation host,
  packaging/signing/notarization script with placeholder refusal, plist
  consistency CI, ES subscription/last-event heartbeat v1 with Degraded
  downgrade of unproven Active, strict JSON verdict parsing, cleanup.
- Reliability: DB schema v2 migrations + integrity/FK checks, corrupt-row
  errors (no substitution), stale Running/Queued scan reconciliation,
  graceful SIGTERM/SIGINT shutdown, bounded rotating daemon log.

## Evidence labels
- Unit/simulation: Rust workspace tests (see PR body for exact count).
- CI runtime (pending this PR's runs): Linux privileged fanotify job only,
  for the paths its tests exercise. Windows/macOS CI = build/automated
  tests only, not driver/extension runtime.
- BLOCKED: Windows driver load/auth runtime + Microsoft signing/altitude;
  macOS Apple ES entitlement, Team-ID signing/notarization, activation and
  live ES enforcement; privileged fanotify in the dev container (EPERM).

Not production-ready. Native enforcement is not independently verified on
Windows or macOS, and Linux multi-mount runtime evidence depends on this
PR's privileged CI job passing.
