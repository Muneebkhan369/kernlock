# systemd privilege model — threat analysis

Status: **NOT production-ready.** This document records why the daemon
runs as root, what each capability is for, what was removed, and what a
least-privilege split would require. It does not claim the current
model is minimal.

## The mount-namespace constraint (hard)

P15 installed-system CI proved that `ProtectSystem=full` (a private
mount namespace) makes fanotify marks cover only the daemon's
namespace: the daemon reported mounts marked while host execution of
the inert EICAR fixture was **not blocked**. Therefore the unit must
stay in the host mount namespace: `PrivateMounts=false`, and no
directive that creates a mount namespace may be added without
re-proving host enforcement in the privileged installed-system test.
Forbidden until so proven: `ProtectSystem=`, `ProtectHome=`,
`PrivateTmp=`, `PrivateDevices=`, `ReadWritePaths=`/`ReadOnlyPaths=`/
`InaccessiblePaths=` (bind mounts), `DynamicUser=`, `RootDirectory=`,
and the less obvious `ProtectKernelTunables=`/`ProtectControlGroups=`/
`ProtectKernelLogs=` (bind-mounts `/dev/kmsg`), which also imply a
mount namespace. Final-review CI proved this: with those directives
the daemon ran in `mnt:[4026532296]` vs host `mnt:[4026531832]` and
the namespace assertion failed the job, as designed.
The acceptance test asserts the daemon's `/proc/<MainPID>/ns/mnt`
equals the host namespace and that a blocked fixture is denied with
KernLock journal/API evidence.

## Capability audit

| Capability | Code path | Verdict |
|---|---|---|
| `CAP_SYS_ADMIN` | `fanotify_init(FAN_CLASS_CONTENT)` + mount marks (`fanotify.rs`) | Required |
| `CAP_DAC_OVERRIDE` | Quarantine/restore of other users' files | Required while single-process |
| `CAP_DAC_READ_SEARCH` | Scanning under unreadable directories | Required while single-process |
| `CAP_FOWNER` | `chmod` quarantined other-owned files to 0600 | Required (P15: quarantine failed EPERM without it) |
| `CAP_CHOWN` | Restoring original ownership on restore | Required while restore preserves owner |
| `CAP_SYS_PTRACE` | No `ptrace`/`process_vm_*` use anywhere; only `/proc/<pid>/exe` telemetry | **Removed.** Non-dumpable processes may report an unreadable exe link; that degrades telemetry, never enforcement |
| `CAP_KILL`, `CAP_NET_ADMIN`, etc. | No use | Not granted |

The daemon is root, so the capability **bounding set** is the real
confinement: even a compromised daemon cannot regain dropped
capabilities. Ambient = bounding set so the set survives exec exactly.

## Hardening applied (no mount namespace)

`ProtectHostname`, `ProtectClock`, `LockPersonality`,
`RestrictRealtime`, `RestrictSUIDSGID`, `MemoryDenyWriteExecute`,
`SystemCallArchitectures=native`,
`RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` (loopback API),
`UMask=0077`, `LimitCORE=0`. `NoNewPrivileges` remains false because
the root daemon must retain its ambient set across exec; confinement
is the bounding set plus the loopback API's bearer-token auth.
`ProtectProc`/`ProcSubset` are not used: process/persistence scanning
and `/proc/self/mountinfo` need the full `/proc`.

Writable paths cannot be limited with systemd mount directives (see
above). Mitigation today: state dir `/var/lib/kernlock` is 0700,
config is a conffile, and the API is loopback+token. AppArmor/SELinux
confinement is compatible in principle (MAC does not need a private
mount namespace) but no profile is shipped or tested yet — shipping an
untested profile that breaks fanotify/quarantine on user systems would
be worse than none. **NOT IMPLEMENTED.**

## Threats and residual risk

- **Daemon compromise = root-equivalent within the bounding set.**
  `CAP_SYS_ADMIN` alone is effectively host-root (mount, namespace
  operations). The bounding set limits *other* damage but does not
  make compromise safe. This is the central residual risk.
- **Local unprivileged attacker** cannot talk to the fanotify fd;
  the API is loopback with a 0600 bearer token and Host/Origin checks.
  Policy weakening via API requires the token; config import requires
  explicit downgrade confirmation.
- **Scanner parsing untrusted files as root** is the largest attack
  surface. Parsers must stay memory-safe (Rust), size/deadline bounded
  (P15), and never execute scanned content.
- **Recovery:** `Restart=always` + kill-9 recovery is CI-verified;
  protection must not report Active during recovery (asserted in the
  installed-system test). Masked units are respected by maintainer
  scripts and never force-enabled.

## Future split (design, not implemented)

A narrowly scoped privileged **fanotify broker** (only
`CAP_SYS_ADMIN`, no network, no file parsing) owning the fanotify fd
and permission responses, with an unprivileged scanner/API process
over a Unix socket with peer-credential (`SO_PEERCRED`) checks,
length-capped messages, and verdict deadlines that fail closed in
Protection/Strict if the scanner dies. This removes DAC/FOWNER/CHOWN
from the parser process and `CAP_SYS_ADMIN` from everything except the
broker. It is a significant refactor with its own IPC attack surface
and must be runtime-verified in privileged CI before replacing the
single-process model. **NOT IMPLEMENTED.**
