# KernLock Threat Model

KernLock is early-stage and not production-ready. This document states trust
boundaries so protection claims can be checked against them.

## Assets
Host execution integrity; quarantine vault contents; policy; SQLite state;
API token; definition-signing trust anchors; driver/extension policy state.

## Trust boundaries
- Root Linux daemon / Windows driver + daemon service / macOS system
  extension (root) are fully trusted; compromise of any is total. The daemon
  also parses loopback HTTP and a Unix socket — parser bugs there are
  privilege-escalation surface, mitigated by loopback-only bind, Host/Origin
  checks, bearer token (0600), peer-credential checks, input validation.
- Desktop UI / interactive user is untrusted for enforcement decisions: it
  may request policy changes only through the authenticated API, and policy
  validation rejects values that would silently neuter protection.
- Files being scanned, mount topology, and other local processes are
  attacker-controlled: path replacement, rename/symlink/hardlink aliasing,
  concurrent writes, mount/unmount races, queue flooding, and slow/huge
  files must not turn into allow decisions or host denial of service.
  Permission events are answered exactly once; scan error/timeout/overflow
  deny in Protection/Strict and allow-with-recorded-degradation in Audit.
- Definition bundles are untrusted until Ed25519 signature, pinned key, and
  anti-rollback checks pass. Production signing keys never live in the repo
  or CI logs. Windows test signing is not Microsoft WHQL signing; altitude
  325000 is a development placeholder. macOS ad-hoc signing proves only that
  an entitlement string embeds, not an Apple grant.

## Out of scope / known limits
Kernel-level attackers, Secure Boot/ELAM tamper resistance, memfd/anonymous
exec paths not on a marked mount, interpreter-read scripts without shebang
or known extension on open-perm, payloads beyond content-inspection limits,
early-boot execution before the daemon starts, and other mount namespaces
(containers) whose mounts are invisible to the daemon. YARA is not
implemented. See docs/permissions-and-limitations.md.
