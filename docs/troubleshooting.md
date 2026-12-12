# Troubleshooting & Uninstall Safety

## Daemon active but not Protected
Service-active only means the process is up. Check `GET /api/status` /
`GET /api/diagnostics` (authenticated): protection_state, provider health,
mount coverage, and state_reason are authoritative. Common causes: fresh
install still in Audit mode (observes/logs, allows), missing CAP_SYS_ADMIN,
unmarked mounts (Degraded), Windows driver not loaded or daemon not the
authorized production client, macOS extension not activated/entitled
(heartbeat absent or stale). Never treat a compiled binary or running daemon
as Protected.

## Linux package
Install: `sudo dpkg -i kernlock_*.deb` then `systemctl status kernlock`.
Logs: `journalctl -u kernlock` and `/var/lib/kernlock/kernlock.log` (rotating).
Remove keeps `/var/lib/kernlock` (DB, quarantine vault, API token) by Debian
convention; purge deletes it. **Before purge, restore or export quarantined
files you still need — purge destroys the vault.** Diagnostics bundles redact
tokens and, by default, user paths; review before sharing.

## Windows / macOS
Driver/extension not loading is expected without test-signing (Windows,
disposable VM only) or Apple entitlement + approval (macOS). Do not disable
production code-signing enforcement to make KernLock load. Altitude 325000
is a placeholder. See driver README VM runbook and macOS activation runbook.
