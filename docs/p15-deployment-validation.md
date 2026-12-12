# P15 — Deployment Validation, Native Integration & Release Readiness

Status: **NOT production-ready.** Green CI is not production readiness.

## PR ancestry and safe merge sequence (verified 2026-12-11)

- `main` @ `c33c81e2f485e94ca0f2767347ad3ba308d8f1d5` — untouched.
- PR #1 `p13-security-completion` @ `11ef585d04df368b4d3af43334f970ca21347377`,
  base `main`, 7 commits, 21 files, CI run 48762862523, 4/4 success, open/unmerged, mergeable clean.
- PR #2 `p14-native-protection-reliability` @ `e86cbc386e6f13432f3082c49f402cfde05b1917`,
  base `main` (not the P13 branch), 32 commits = PR #1's exact 7 remote SHAs
  followed by 25 P14 snapshot commits, CI run 48780011681, 4/4 success,
  open/unmerged, mergeable clean. Its displayed diff vs `main` is P13+P14.
- P15 `p15-deployment-validation` is based on local P14 HEAD `124ecc0`
  (content-equivalent to remote `e86cbc3` except the workflow file and three
  orphaned probe files, below). A P15 PR against `main` therefore shows
  P13+P14+P15 until earlier PRs merge; that is stated in its body.

Safe sequence (maintainer decision; nothing here merges automatically):

1. Merge PR #1 with a **merge commit** (not squash/rebase). This keeps
   `d6cf5af…11ef585` as ancestors of `main`, so PR #2's diff shrinks to the
   25 P14 commits. Squash/rebase would orphan those commits in PR #2.
2. Apply the P14 workflow patch (below), delete the three orphaned remote
   probe files (`Directory.Build.rsp`, `ci-diagnostics.ps1`, `ci-probe.ps1`
   in the Windows driver directory — snapshot push cannot propagate
   deletions), require a fresh green run including the new steps, then merge
   PR #2 with a merge commit.
3. Rebase/retarget P15 onto the resulting `main`, re-check diff and CI, then
   merge P15. Never merge a later PR before its predecessors: it would land
   unreviewed stacked work in one lump and strand the earlier PR.

## CI workflow version actually executed

Remote `.github/workflows/ci.yml` blob `e72f381…` is identical on `main`,
P13 and P14. PR #2 CI run 48780011681 therefore executed the **pre-P14
(main) workflow**, not the local P14 workflow (blob `c87bf9a…`, patch
`kernlock-p14-ci-workflow.patch`, +53/−2, applies cleanly to main's file).

Checks that have **never run in remote CI**: Windows cfg clippy; fail-loud
exit-code checks for InfVerif/Inf2Cat/signtool sign+verify; macOS Swift
activation-host typecheck; macOS plist lint/consistency; macOS built-bundle
consistency. The Linux privileged step change was rename/comments only, so
the multi-mount/hot-plug privileged evidence from that run is real: the old
step invoked the updated `scripts/test-privileged-linux.sh` from the PR head.

Root cause: the Muse GitHub App lacks the repository
**Workflows: Read and write** permission; pushing a workflow file returns
`403 Resource not accessible by integration`. This must not be bypassed.
Unblock options for the maintainer: (a) approve that permission increase for
the Muse GitHub App installation, then the workflow file can be pushed and
CI re-run; or (b) apply the patch with maintainer credentials
(`git checkout p14-native-protection-reliability && git apply
kernlock-p14-ci-workflow.patch && git commit && git push`), or edit the file
in the GitHub web UI on that branch. Require a fresh green run with the new
steps before merging PR #2 — first execution may legitimately fail.

P15 follows the same rule: no workflow-file changes are pushed without that
permission. P15 CI evidence comes from scripts/tests the existing workflow
already invokes (workspace tests, privileged script, Windows/macOS jobs).

## Evidence labels used in P15

- VERIFIED — NATIVE RUNTIME: exercised on the real native mechanism
  (currently only Linux fanotify paths in the privileged CI job, scope stated).
- VERIFIED — AUTOMATED TEST / VERIFIED — BUILD ONLY: unit/integration tests
  or compilation/packaging; not native enforcement.
- IMPLEMENTED — NOT RUNTIME VERIFIED: code exists, native host not exercised.
- BLOCKED — EXTERNAL REQUIREMENT: Windows VM/WHQL signing/assigned altitude
  (325000 remains a development placeholder; test signing is not production
  Microsoft signing), Apple Endpoint Security entitlement/Team ID/notarization,
  reboot/early-boot and real-USB testing.
- NOT IMPLEMENTED: YARA, macOS process/persistence scanning, secure app
  auto-update, production signed release artifacts.

## Remaining blockers (summary)

Linux installed-system behaviour is validated only as far as the privileged
CI script exercises it (see that script's evidence markers); true reboot,
early-boot coverage and real USB hot-plug need a VM/hardware. Windows driver
load/auth/Strict-persistence and macOS activation/ES enforcement need a
disposable Windows VM and an entitled Mac respectively. See
`docs/threat-model.md`, `docs/troubleshooting.md`,
`docs/permissions-and-limitations.md`.

## P15 final review (merge readiness)

Local ancestry re-verified: merge-base of every branch with `main` is
`c33c81e`; P13 is 7 commits ahead, P14 32 (=7+25), P15 46 (=32+14)
before final-review commits; merge-base(P13,P14)=P13 HEAD and
merge-base(P14,P15)=P14 HEAD locally, matching the remote stacked PRs.
Nothing was merged, rebased, force-pushed, or closed.

Final-review changes on `p15-deployment-validation`:

- systemd: `CAP_SYS_PTRACE` removed (no ptrace use; telemetry degrades
  gracefully), non-mount-namespace hardening added. Full analysis in
  `docs/systemd-privilege-model.md`. Private mount isolation must not
  return without installed-system proof of host enforcement.
- Installed-system acceptance strengthened: daemon mount namespace must
  equal PID 1's, CapEff asserts `CAP_SYS_ADMIN` present /
  `CAP_SYS_PTRACE` absent, provider-health mount coverage via API
  (never Active with unmonitored mounts), blocked fixture must be
  permission-denied with KernLock threat-history + journal attribution,
  upgrade reinstall, kill-9 must yield a new MainPID and restored
  blocking, stopped daemon must not answer as Active, masked unit is
  respected on install (postinst no longer fails/starts a masked unit),
  cleanup trap unmasks/purges/removes fixtures even on failure.
  Reboot, early-boot, real USB, and genuine older-release upgrade are
  still **not** verified (no VM) and are not claimed.
- Product claims corrected in README, desktop About tab, and `.deb`
  description (early-stage, not a complete antivirus, Windows/macOS
  build-only, YARA not implemented), guarded by
  `crates/kernlock-core/tests/claims_tests.rs` in workspace tests.
