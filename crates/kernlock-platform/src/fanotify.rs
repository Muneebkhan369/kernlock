//! Linux fanotify permission-event monitoring (pre-execution blocking).
//!
//! # Failure policy (fail-closed where enforcement is promised)
//!
//! A permission event that cannot be evaluated must never silently allow
//! execution in an enforcing mode:
//!
//! | Situation | Audit | Protection | Strict |
//! |---|---|---|---|
//! | Scan error / unreadable file | allow, record degradation | **deny** | **deny** |
//! | Scan timeout | allow, record degradation | **deny** | **deny** |
//! | Worker queue full (overflow) | allow, record degradation | **deny** | **deny** |
//! | Worker panic | allow, record degradation | **deny** | **deny** |
//! | Malformed event with a pending fd | allow, record degradation | **deny** | **deny** |
//! | Shutdown with events pending | allow | **deny** | **deny** |
//! | Kernel queue overflow (`FAN_Q_OVERFLOW`) | Degraded until resync | Degraded until resync | Degraded until resync |
//! | Selected mount unmarked | Degraded, never Active | Degraded, never Active | Degraded, never Active |
//!
//! Audit mode is observe-only by definition, so it allows — but every
//! failure above is recorded as a visible degradation reason instead of
//! passing silently. Protection and Strict deny: an attacker who can
//! crash, stall, or flood the scanner must not thereby gain execution.
//! (Previously Protection failed open on scan errors; that was a bypass.)
//!
//! Every permission event read from the kernel receives exactly one
//! response (allow or deny per the table) and its event fd is closed
//! exactly once, including on malformed neighbouring events, response
//! write failures, worker panics/timeouts, queue overflow, and shutdown.
//!
//! Mount coverage is dynamic: `/proc/self/mountinfo` is watched while the
//! monitor runs, mounts added after startup (hot-plugged USB, new tmpfs)
//! are marked, removed mounts are untracked, and health is `Degraded`
//! (never `Running`/`Active`) while any selected mount is unmarked.
//! Health recovers to `Running` when coverage is restored and after a
//! kernel-queue-overflow resync re-verifies every mark; dropped events
//! from an overflow cannot be retroactively blocked, so the overflow is
//! counted and logged even after recovery.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};
use tracing::info;

use kernlock_core::{SecurityMode, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum FanotifyMonitorHealth {
    Uninitialized,
    Initialized,
    Running,
    Degraded,
    Failed,
    Stopped,
}

#[cfg(target_os = "linux")]
use {
    chrono::Utc,
    kernlock_core::{
        AlertStatus, EventCategory, PolicyConfig, RuleEngine, SecurityEvent, ThreatAlert,
    },
    std::fs,
    std::path::PathBuf,
    tracing::{error, warn},
    uuid::Uuid,
};

#[cfg(target_os = "linux")]
pub const FAN_OPEN_EXEC_PERM: u64 = 0x0004_0000;
#[cfg(target_os = "linux")]
pub const FAN_EVENT_ON_CHILD: u64 = 0x0800_0000;

#[derive(Debug, Clone)]
pub struct FanotifyProbeDetails {
    pub supported: bool,
    pub exec_blocking_available: bool,
    pub details: String,
    /// Selected mounts that were successfully marked in the probe.
    pub monitored_mounts: Vec<String>,
    /// Selected mounts that could NOT be marked: binaries there execute
    /// without fanotify permission checks. Non-empty means coverage is
    /// incomplete and protection must not report full `Active`.
    pub unmonitored_mounts: Vec<String>,
    /// Pseudo/system mounts deliberately not marked (see
    /// [`parse_mount_selection`]).
    pub excluded_mounts: Vec<String>,
}

/// One mount from `/proc/mounts` or `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub source: String,
    pub mountpoint: String,
    pub fstype: String,
    pub options: String,
    /// Kernel mount ID (mountinfo only; `None` from `/proc/mounts`).
    pub mount_id: Option<u64>,
    /// `major:minor` device of the mounted filesystem (mountinfo only).
    pub dev: Option<String>,
    /// Root of the mount within its filesystem (mountinfo only); this is
    /// what distinguishes bind mounts of different subtrees.
    pub root: Option<String>,
}

/// Stable identity of one mount instance for mark tracking / diffing.
///
/// Keyed by mountpoint + device + fstype + bind root: a remount or a
/// different filesystem stacked on the same mountpoint is a *different*
/// identity (the old mark does not cover it), while the same mount seen
/// again on the next mountinfo poll is the *same* identity (no duplicate
/// mark). The kernel mount ID is deliberately not part of the identity:
/// it changes across mount-namespace propagation for the same mount.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MountIdentity {
    pub mountpoint: String,
    pub dev: Option<String>,
    pub fstype: String,
    pub root: Option<String>,
    pub source: String,
}

impl MountEntry {
    pub fn describe(&self) -> String {
        format!("{} ({})", self.mountpoint, self.fstype)
    }

    pub fn identity(&self) -> MountIdentity {
        MountIdentity {
            mountpoint: self.mountpoint.clone(),
            dev: self.dev.clone(),
            fstype: self.fstype.clone(),
            root: self.root.clone(),
            // Source only disambiguates when mountinfo device/root are
            // unavailable (parsed from /proc/mounts).
            source: if self.dev.is_some() {
                String::new()
            } else {
                self.source.clone()
            },
        }
    }
}

/// Result of selecting which mounts fanotify must mark.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MountSelection {
    /// Real filesystems to mark with `FAN_MARK_MOUNT`, root first.
    pub selected: Vec<MountEntry>,
    /// Pseudo/system mounts deliberately not marked.
    pub excluded: Vec<MountEntry>,
}

/// Filesystem types that never hold user executables and must not be marked:
/// kernel pseudo-filesystems whose permission events would be noise (and
/// marking some of them fails outright).
fn is_pseudo_fstype(fstype: &str) -> bool {
    matches!(
        fstype,
        "proc"
            | "sysfs"
            | "devtmpfs"
            | "devpts"
            | "cgroup"
            | "cgroup2"
            | "securityfs"
            | "selinuxfs"
            | "smackfs"
            | "debugfs"
            | "tracefs"
            | "configfs"
            | "fusectl"
            | "mqueue"
            | "hugetlbfs"
            | "autofs"
            | "binfmt_misc"
            | "rpc_pipefs"
            | "nsfs"
            | "bpf"
            | "pstore"
            | "efivarfs"
            | "resctrl"
            | "binder"
            | "ashmem"
            | "pipefs"
            | "sockfs"
            | "anon_inodefs"
            | "inotifyfs"
            | "fanotifyfs"
            | "eventpollfs"
            | "futexfs"
            | "acfs"
    )
}

fn is_under(path: &str, parent: &str) -> bool {
    path == parent
        || path
            .strip_prefix(parent)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// tmpfs/ramfs locations that are system runtime state, not places users
/// drop executables: `/run` itself and its service submounts (credentials,
/// locks, systemd state). Marking them would put permission checks in the
/// path of IPC/runtime opens for no exec coverage. Two `/run` subtrees are
/// deliberately NOT excluded: `/run/user/<uid>` (user-writable
/// XDG_RUNTIME_DIR, a real drop-and-exec location) and `/run/media/...`
/// (udisks removable-media mounts). All other tmpfs mounts — `/tmp`,
/// `/var/tmp`, `/dev/shm`, tmpfs `/home`, custom tmpfs data mounts — ARE
/// selected: they are common malware staging locations.
fn is_system_runtime_tmpfs(mountpoint: &str) -> bool {
    if mountpoint == "/var/lock" {
        return true;
    }
    for runtime_root in ["/run", "/var/run"] {
        if is_under(mountpoint, runtime_root) {
            let user_runtime = is_under(mountpoint, &format!("{runtime_root}/user"));
            let removable_media = is_under(mountpoint, &format!("{runtime_root}/media"));
            return !user_runtime && !removable_media;
        }
    }
    false
}

fn mount_is_selected(entry: &MountEntry) -> bool {
    let mp = entry.mountpoint.as_str();
    // Root is always attempted: failure to mark `/` is a hard init error.
    if mp == "/" {
        return true;
    }
    if is_pseudo_fstype(&entry.fstype) {
        return false;
    }
    // Kernel pseudo trees, whatever is stacked on them. `/dev/shm` is the
    // one `/dev` exception: world-writable tmpfs, classic staging dir.
    if is_under(mp, "/proc") || is_under(mp, "/sys") {
        return false;
    }
    if is_under(mp, "/dev") && !is_under(mp, "/dev/shm") {
        return false;
    }
    if matches!(entry.fstype.as_str(), "tmpfs" | "ramfs") && is_system_runtime_tmpfs(mp) {
        return false;
    }
    // Everything else is a real filesystem that can hold executables:
    // separate /home, /boot, /var, USB/removable (/media, /run/media),
    // network mounts, FUSE, overlay, read-only system mounts, tmpfs
    // staging dirs. `noexec` mounts are still selected: the dynamic
    // loader can execute an ELF from a noexec mount by opening it, which
    // FAN_OPEN_PERM catches.
    true
}

/// Decode the octal escapes `/proc/mounts` uses for special characters in
/// source/mountpoint fields (space `\040`, tab `\011`, newline `\012`,
/// backslash `\134`).
fn unescape_mount_field(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let value =
                (bytes[i + 1] - b'0') * 64 + (bytes[i + 2] - b'0') * 8 + (bytes[i + 3] - b'0');
            out.push(value);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Split parsed entries into selected/excluded. Stacked mounts on one
/// mountpoint keep only the topmost (last) entry, because marking the
/// path marks the topmost mount; bind mounts (same filesystem, several
/// mountpoints) are all kept because `FAN_MARK_MOUNT` marks are
/// per-mount.
fn select_mount_entries(entries: Vec<MountEntry>) -> MountSelection {
    let mut deduped: Vec<MountEntry> = Vec::new();
    for entry in entries {
        deduped.retain(|e| e.mountpoint != entry.mountpoint);
        deduped.push(entry);
    }
    let mut selection = MountSelection::default();
    for entry in deduped {
        if mount_is_selected(&entry) {
            selection.selected.push(entry);
        } else {
            selection.excluded.push(entry);
        }
    }
    // Root first so init fails fast on the mount that must succeed, then a
    // deterministic order for the rest.
    selection.selected.sort_by(|a, b| {
        (a.mountpoint != "/")
            .cmp(&(b.mountpoint != "/"))
            .then(a.mountpoint.cmp(&b.mountpoint))
    });
    selection
        .excluded
        .sort_by(|a, b| a.mountpoint.cmp(&b.mountpoint));
    selection
}

/// Pure `/proc/mounts` parser + mount selection, split out for unit tests.
pub fn parse_mount_selection(content: &str) -> MountSelection {
    let mut entries: Vec<MountEntry> = Vec::new();
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        entries.push(MountEntry {
            source: unescape_mount_field(parts[0]),
            mountpoint: unescape_mount_field(parts[1]),
            fstype: parts[2].to_string(),
            options: parts.get(3).copied().unwrap_or_default().to_string(),
            mount_id: None,
            dev: None,
            root: None,
        });
    }
    select_mount_entries(entries)
}

/// Pure `/proc/self/mountinfo` parser.
///
/// Format per line (proc(5)):
/// `mountID parentID major:minor root mountpoint options [optional...] - fstype source superoptions`
/// The optional fields are variable-length and terminated by a literal
/// `-` field; root/mountpoint/source carry octal escapes. Malformed
/// lines are skipped, never fatal: one odd line must not lose coverage
/// tracking for every other mount.
pub fn parse_mountinfo(content: &str) -> Vec<MountEntry> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        // Minimum: 6 fixed + "-" + fstype + source = 9 fields.
        if parts.len() < 9 {
            continue;
        }
        let Some(sep) = parts.iter().position(|f| *f == "-") else {
            continue;
        };
        if sep < 6 || parts.len() < sep + 3 {
            continue;
        }
        entries.push(MountEntry {
            mount_id: parts[0].parse::<u64>().ok(),
            dev: Some(parts[2].to_string()),
            root: Some(unescape_mount_field(parts[3])),
            mountpoint: unescape_mount_field(parts[4]),
            options: parts[5].to_string(),
            fstype: parts[sep + 1].to_string(),
            source: unescape_mount_field(parts[sep + 2]),
        });
    }
    entries
}

/// Mount selection from `/proc/self/mountinfo` content; same selection
/// rules as [`parse_mount_selection`], with mount identity fields filled.
pub fn parse_mountinfo_selection(content: &str) -> MountSelection {
    select_mount_entries(parse_mountinfo(content))
}

/// Difference between two selected-mount sets, by [`MountIdentity`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MountDiff {
    /// Selected now, not selected before: must be marked.
    pub added: Vec<MountEntry>,
    /// Selected before, not selected now: unmark/untrack. Includes the
    /// old identity when a different filesystem is remounted/stacked on
    /// the same mountpoint (which also appears in `added`).
    pub removed: Vec<MountEntry>,
    /// Selected in both with the same identity: mark already in place,
    /// do not mark again.
    pub unchanged: Vec<MountEntry>,
}

pub fn diff_selected_mounts(old: &[MountEntry], new: &[MountEntry]) -> MountDiff {
    let old_ids: HashMap<MountIdentity, &MountEntry> =
        old.iter().map(|e| (e.identity(), e)).collect();
    let new_ids: HashSet<MountIdentity> = new.iter().map(|e| e.identity()).collect();
    let mut diff = MountDiff::default();
    for entry in new {
        if old_ids.contains_key(&entry.identity()) {
            diff.unchanged.push(entry.clone());
        } else {
            diff.added.push(entry.clone());
        }
    }
    for entry in old {
        if !new_ids.contains(&entry.identity()) {
            diff.removed.push(entry.clone());
        }
    }
    diff
}

/// What to answer a permission event that could not be evaluated, and
/// whether the failure must be recorded as a visible degradation.
/// See the module-level failure-policy table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureDecision {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventFailure {
    ScanError,
    ScanTimeout,
    QueueOverflow,
    WorkerPanic,
    MalformedEvent,
    Shutdown,
}

pub fn failure_decision(mode: SecurityMode, _failure: EventFailure) -> FailureDecision {
    match mode {
        // Observe-only: allow, but callers must record the degradation.
        SecurityMode::Audit => FailureDecision::Allow,
        // Enforcing modes fail closed: crashing/stalling/flooding the
        // scanner must not become an execution bypass.
        SecurityMode::Protection | SecurityMode::Strict => FailureDecision::Deny,
    }
}

/// One parsed item from a fanotify event buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedEvent {
    Permission {
        fd: i32,
        pid: i32,
        mask: u64,
    },
    /// `FAN_Q_OVERFLOW`: the kernel dropped events.
    QueueOverflow,
    /// Notification event without a pending fd (fd < 0, not overflow).
    Notification {
        mask: u64,
    },
    /// Malformed/truncated metadata. `pending_fd` is set only when the
    /// header itself is complete and trustworthy (valid version, event
    /// claims to extend past the buffer): that fd may be a real pending
    /// permission event and must still be answered per failure policy.
    /// For garbage headers the fd field is untrusted and must not be
    /// answered or closed (it could name an unrelated descriptor).
    Malformed {
        reason: String,
        pending_fd: Option<i32>,
    },
}

/// `sizeof(struct fanotify_event_metadata)`.
pub const FANOTIFY_METADATA_LEN: usize = 24;
/// `FANOTIFY_METADATA_VERSION`.
pub const FANOTIFY_METADATA_VERSION: u8 = 3;
/// `FAN_Q_OVERFLOW`.
pub const FAN_Q_OVERFLOW_MASK: u64 = 0x0000_4000;

/// Parse a raw fanotify read buffer. Pure and platform-independent so
/// malformed-buffer handling is unit-testable without the kernel.
///
/// A malformed event never abandons the rest of the buffer: parsing
/// resynchronises at the next metadata-sized boundary and subsequent
/// well-formed events are still returned (and must be answered).
pub fn parse_event_buffer(buf: &[u8]) -> Vec<ParsedEvent> {
    let mut events = Vec::new();
    let mut offset = 0usize;
    while offset + FANOTIFY_METADATA_LEN <= buf.len() {
        let h = &buf[offset..offset + FANOTIFY_METADATA_LEN];
        let event_len = u32::from_le_bytes([h[0], h[1], h[2], h[3]]) as usize;
        let vers = h[4];
        let metadata_len = u16::from_le_bytes([h[6], h[7]]) as usize;
        let mask = u64::from_le_bytes([h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]]);
        let fd = i32::from_le_bytes([h[16], h[17], h[18], h[19]]);
        let pid = i32::from_le_bytes([h[20], h[21], h[22], h[23]]);
        let remaining = buf.len() - offset;

        if vers != FANOTIFY_METADATA_VERSION || metadata_len < FANOTIFY_METADATA_LEN {
            events.push(ParsedEvent::Malformed {
                reason: format!(
                    "bad fanotify metadata version {vers} / metadata_len {metadata_len}"
                ),
                pending_fd: None,
            });
            offset += FANOTIFY_METADATA_LEN;
            continue;
        }
        if event_len < FANOTIFY_METADATA_LEN {
            events.push(ParsedEvent::Malformed {
                reason: format!("fanotify event_len {event_len} smaller than metadata header"),
                pending_fd: None,
            });
            offset += FANOTIFY_METADATA_LEN;
            continue;
        }
        if event_len > remaining {
            events.push(ParsedEvent::Malformed {
                reason: format!(
                    "fanotify event_len {event_len} exceeds remaining buffer {remaining} (truncated event)"
                ),
                pending_fd: if fd >= 0 { Some(fd) } else { None },
            });
            offset = buf.len();
            break;
        }
        if mask & FAN_Q_OVERFLOW_MASK != 0 {
            events.push(ParsedEvent::QueueOverflow);
        } else if fd >= 0 {
            events.push(ParsedEvent::Permission { fd, pid, mask });
        } else {
            events.push(ParsedEvent::Notification { mask });
        }
        offset += event_len;
    }
    if offset < buf.len() && !buf[offset..].iter().all(|b| *b == 0) {
        events.push(ParsedEvent::Malformed {
            reason: format!(
                "{} trailing byte(s) too short for fanotify metadata",
                buf.len() - offset
            ),
            pending_fd: None,
        });
    }
    events
}

/// Human-readable degraded reason for selected-but-unmarked mounts.
pub fn unmonitored_mounts_reason(unmonitored: &[String]) -> Option<String> {
    if unmonitored.is_empty() {
        None
    } else {
        Some(format!(
            "fanotify could not mark {} selected mount(s); binaries there execute unblocked: {}",
            unmonitored.len(),
            unmonitored.join(", ")
        ))
    }
}

/// Identity of the exact file object a verdict was computed for.
///
/// Keyed by device + inode + size + mtime + **ctime** + path. Same-path
/// replacement is a different inode (cache miss, rescan); in-place
/// modification updates ctime even if an attacker resets mtime/size
/// with `utimens`, because ctime cannot be set from userspace. The path
/// is included because scan rules evaluate the path (path rules, format
/// by extension), so the same inode reached via a different path is
/// rescanned. The SHA-256 from the scan is stored in the verdict and
/// re-checked against current policy exclusions on every hit.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileIdentityKey {
    pub dev: u64,
    pub ino: u64,
    pub size: i64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
    pub path: String,
}

/// Policy-independent scan outcome safe to cache. The block/allow
/// decision is re-derived from the *current* policy on every use
/// (threshold, excluded hashes), so a policy change takes effect
/// immediately even for cached files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanVerdict {
    pub risk_score: u32,
    pub is_suspicious: bool,
    pub sha256: String,
    pub threat_name: Option<String>,
    pub severity: Severity,
    pub summary: String,
    pub rule_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheOutcome {
    /// Verdict from cache or from a coalesced in-flight scan.
    Verdict(ScanVerdict),
    /// This caller scanned (or tried to) itself.
    Scanned(ScanVerdict),
    /// Waited past the deadline for an in-flight scan of the same file.
    Timeout,
    /// Scan failed/panicked; nothing was cached.
    ScanFailed(String),
}

struct VerdictCacheInner {
    entries: HashMap<FileIdentityKey, (ScanVerdict, Instant)>,
    order: VecDeque<FileIdentityKey>,
    inflight: HashSet<FileIdentityKey>,
}

/// Bounded verdict cache with in-flight dedup: concurrent opens of the
/// same file object coalesce onto one scan; every waiter still gets its
/// own outcome (and answers its own permission event). Bounded by
/// capacity (oldest-first eviction) and TTL.
pub struct VerdictCache {
    inner: Mutex<VerdictCacheInner>,
    ready: Condvar,
    capacity: usize,
    ttl: Duration,
}

impl VerdictCache {
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            inner: Mutex::new(VerdictCacheInner {
                entries: HashMap::new(),
                order: VecDeque::new(),
                inflight: HashSet::new(),
            }),
            ready: Condvar::new(),
            capacity: capacity.max(1),
            ttl,
        }
    }

    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.entries.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn fresh_locked(
        &self,
        inner: &mut VerdictCacheInner,
        key: &FileIdentityKey,
    ) -> Option<ScanVerdict> {
        match inner.entries.get(key) {
            Some((verdict, at)) if at.elapsed() < self.ttl => Some(verdict.clone()),
            Some(_) => {
                inner.entries.remove(key);
                None
            }
            None => None,
        }
    }

    /// Return a verdict for `key`, scanning via `scan` on a miss.
    /// `scan` returns `(verdict, cacheable)`; non-cacheable verdicts
    /// (e.g. policy-excluded results, whose cleanliness depends on the
    /// policy at scan time) are returned but never stored. Scan errors
    /// and panics are never cached and never leave the key stuck
    /// in-flight. Waiting for a coalesced scan is bounded by `deadline`.
    pub fn get_or_scan<F>(&self, key: &FileIdentityKey, deadline: Instant, scan: F) -> CacheOutcome
    where
        F: FnOnce() -> Result<(ScanVerdict, bool), String>,
    {
        let mut scan = Some(scan);
        loop {
            let mut inner = match self.inner.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if let Some(verdict) = self.fresh_locked(&mut inner, key) {
                return CacheOutcome::Verdict(verdict);
            }
            if inner.inflight.contains(key) {
                let now = Instant::now();
                if now >= deadline {
                    return CacheOutcome::Timeout;
                }
                let wait = (deadline - now).min(Duration::from_millis(50));
                let (guard, _) = match self.ready.wait_timeout(inner, wait) {
                    Ok(pair) => pair,
                    Err(poisoned) => poisoned.into_inner(),
                };
                drop(guard);
                continue;
            }
            // Become the scanning owner for this key.
            inner.inflight.insert(key.clone());
            drop(inner);

            let Some(scan_fn) = scan.take() else {
                self.finish_inflight(key, None);
                return CacheOutcome::ScanFailed("scan closure already consumed".to_string());
            };
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(scan_fn));
            return match result {
                Ok(Ok((verdict, cacheable))) => {
                    self.finish_inflight(
                        key,
                        if cacheable {
                            Some(verdict.clone())
                        } else {
                            None
                        },
                    );
                    CacheOutcome::Scanned(verdict)
                }
                Ok(Err(e)) => {
                    self.finish_inflight(key, None);
                    CacheOutcome::ScanFailed(e)
                }
                Err(_) => {
                    self.finish_inflight(key, None);
                    CacheOutcome::ScanFailed("scan panicked".to_string())
                }
            };
        }
    }

    fn finish_inflight(&self, key: &FileIdentityKey, verdict: Option<ScanVerdict>) {
        {
            let mut inner = match self.inner.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            inner.inflight.remove(key);
            if let Some(verdict) = verdict {
                if !inner.entries.contains_key(key) {
                    inner.order.push_back(key.clone());
                }
                inner.entries.insert(key.clone(), (verdict, Instant::now()));
                while inner.entries.len() > self.capacity {
                    match inner.order.pop_front() {
                        Some(oldest) => {
                            inner.entries.remove(&oldest);
                        }
                        None => break,
                    }
                }
            }
        }
        self.ready.notify_all();
    }
}

/// Tunables for the permission-event monitor. Defaults bound every
/// resource the event path can consume: worker threads, queued events,
/// per-scan time, and cached verdicts.
#[derive(Debug, Clone)]
pub struct FanotifyMonitorConfig {
    pub worker_threads: usize,
    pub queue_capacity: usize,
    pub scan_timeout: Duration,
    pub cache_capacity: usize,
    pub cache_ttl: Duration,
    /// Fallback mountinfo reconcile interval (mountinfo `POLLPRI`
    /// wakeups are handled immediately; this bounds staleness if a
    /// wakeup is ever missed).
    pub mount_poll_interval: Duration,
}

impl Default for FanotifyMonitorConfig {
    fn default() -> Self {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .clamp(2, 8);
        Self {
            worker_threads: workers,
            queue_capacity: 256,
            scan_timeout: Duration::from_secs(10),
            cache_capacity: 1024,
            cache_ttl: Duration::from_secs(60),
            mount_poll_interval: Duration::from_secs(2),
        }
    }
}

#[cfg(target_os = "linux")]
static GLOBAL_FANOTIFY_HEALTH: std::sync::RwLock<FanotifyMonitorHealth> =
    std::sync::RwLock::new(FanotifyMonitorHealth::Uninitialized);
#[cfg(target_os = "linux")]
static GLOBAL_FANOTIFY_REASON: std::sync::RwLock<Option<String>> = std::sync::RwLock::new(None);

/// Mutable monitor state shared between the owning handle, the reader
/// thread, and worker threads. Health is *derived* from coverage and
/// degradation flags by [`MonitorShared::refresh`], never set to
/// `Running` while a selected mount is unmarked.
struct MonitorShared {
    health: FanotifyMonitorHealth,
    reason: Option<String>,
    monitored_mounts: Vec<String>,
    unmonitored_mounts: Vec<String>,
    excluded_mounts: Vec<String>,
    /// Selected mounts with a live fanotify mark, by identity.
    marked: HashMap<MountIdentity, MountEntry>,
    /// Selected mounts that could not be marked, with the error.
    unmarked: HashMap<MountIdentity, (MountEntry, String)>,
    exec_supported: bool,
    whole_system: bool,
    explicit_target: Option<String>,
    overflow_pending_resync: bool,
    overflow_count: u64,
    transient_degraded: Option<String>,
    terminal: Option<FanotifyMonitorHealth>,
    started_once: bool,
    stopped: bool,
}

impl MonitorShared {
    fn new() -> Self {
        Self {
            health: FanotifyMonitorHealth::Uninitialized,
            reason: None,
            monitored_mounts: Vec::new(),
            unmonitored_mounts: Vec::new(),
            excluded_mounts: Vec::new(),
            marked: HashMap::new(),
            unmarked: HashMap::new(),
            exec_supported: true,
            whole_system: false,
            explicit_target: None,
            overflow_pending_resync: false,
            overflow_count: 0,
            transient_degraded: None,
            terminal: None,
            started_once: false,
            stopped: false,
        }
    }

    fn degraded_reasons(&self) -> Vec<String> {
        let mut reasons = Vec::new();
        if !self.exec_supported {
            reasons.push(
                "FAN_OPEN_EXEC_PERM unsupported; FAN_OPEN_PERM only, execution blocking unavailable"
                    .to_string(),
            );
        }
        if let Some(reason) = unmonitored_mounts_reason(&self.unmonitored_mounts) {
            reasons.push(reason);
        }
        if self.overflow_pending_resync {
            reasons.push(
                "kernel event queue overflowed; events were dropped, resync pending".to_string(),
            );
        }
        if let Some(reason) = &self.transient_degraded {
            reasons.push(reason.clone());
        }
        reasons
    }

    /// Recompute health from state. `Degraded` whenever coverage is
    /// incomplete or a failure was recorded; `Running` only when the
    /// loop is running with full coverage.
    fn refresh(&mut self, running: bool) {
        if let Some(terminal) = self.terminal {
            self.health = terminal;
            return;
        }
        let reasons = self.degraded_reasons();
        if !reasons.is_empty() {
            self.health = FanotifyMonitorHealth::Degraded;
            self.reason = Some(reasons.join("; "));
        } else if running {
            self.health = FanotifyMonitorHealth::Running;
            self.reason = None;
        } else if self.started_once || self.whole_system || !self.monitored_mounts.is_empty() {
            self.health = FanotifyMonitorHealth::Initialized;
            self.reason = None;
        }
    }

    fn sync_mount_lists(&mut self) {
        if !self.whole_system {
            return;
        }
        let mut monitored: Vec<String> = self.marked.values().map(|e| e.describe()).collect();
        monitored.sort();
        // Root first for readability, matching selection order.
        monitored.sort_by(|a, b| {
            (!a.starts_with("/ ("))
                .cmp(&(!b.starts_with("/ (")))
                .then(a.cmp(b))
        });
        self.monitored_mounts = monitored;
        let mut unmonitored: Vec<String> = self
            .unmarked
            .values()
            .map(|(entry, err)| format!("{}: {}", entry.describe(), err))
            .collect();
        unmonitored.sort();
        self.unmonitored_mounts = unmonitored;
    }
}

/// One permission event awaiting exactly one response. The `claimed`
/// flag is the single-winner arbitration between the worker that
/// scanned it, the deadline expirer, queue-overflow handling, and
/// shutdown: whoever claims it writes the response and closes the
/// event fd; everyone else discards their result.
#[cfg(target_os = "linux")]
struct PendingEvent {
    event_fd: i32,
    deadline: Instant,
    mode: SecurityMode,
    claimed: AtomicBool,
}

#[cfg(target_os = "linux")]
struct LinuxInner {
    fd: i32,
    fd_closed: AtomicBool,
    /// Serializes response writes against each other and against
    /// closing the fanotify fd, so no thread ever writes to a closed
    /// (and possibly reused) descriptor.
    response_lock: Mutex<()>,
    wake_r: i32,
    wake_w: i32,
    wake_closed: AtomicBool,
    reader: Mutex<Option<std::thread::JoinHandle<()>>>,
    reader_id: Mutex<Option<std::thread::ThreadId>>,
    pending: Mutex<HashMap<u64, Arc<PendingEvent>>>,
    next_id: std::sync::atomic::AtomicU64,
    cache: VerdictCache,
    config: FanotifyMonitorConfig,
}

#[cfg(target_os = "linux")]
impl LinuxInner {
    fn close_fanotify_fd(&self) {
        if self.fd_closed.swap(true, Ordering::SeqCst) {
            return;
        }
        // Hold the response lock so a worker mid-response finishes its
        // write before the fd disappears; later responders see
        // fd_closed and skip the write entirely.
        let _guard = self.response_lock.lock().unwrap_or_else(|e| e.into_inner());
        unsafe { libc::close(self.fd) };
    }

    fn close_wake_pipe(&self) {
        if self.wake_closed.swap(true, Ordering::SeqCst) {
            return;
        }
        unsafe {
            libc::close(self.wake_r);
            libc::close(self.wake_w);
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for LinuxInner {
    fn drop(&mut self) {
        self.close_fanotify_fd();
        self.close_wake_pipe();
    }
}

/// Handle to the fanotify permission monitor. The owning handle stops
/// the monitor on drop; clones (held by reader/worker threads) do not.
pub struct FanotifyPermissionMonitor {
    shared: Arc<RwLock<MonitorShared>>,
    is_running: Arc<AtomicBool>,
    owner: bool,
    #[cfg(target_os = "linux")]
    inner: Option<Arc<LinuxInner>>,
}

impl Clone for FanotifyPermissionMonitor {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
            is_running: self.is_running.clone(),
            owner: false,
            #[cfg(target_os = "linux")]
            inner: self.inner.clone(),
        }
    }
}

#[cfg(target_os = "linux")]
struct MarkOutcome {
    monitored: Vec<String>,
    unmonitored: Vec<String>,
    exec_supported: bool,
}

#[cfg(target_os = "linux")]
enum MarkEntryOutcome {
    Marked,
    /// Marked FAN_OPEN_PERM only: execution on this mount is not
    /// blocked, so it counts as unmonitored for coverage.
    OpenOnly(String),
    Failed(String),
}

#[cfg(target_os = "linux")]
struct ScanJob {
    id: u64,
    /// Dup of the event fd owned by the worker; closed after scanning.
    dup_fd: i32,
    pid: i32,
    mask: u64,
    policy: PolicyConfig,
    pending: Arc<PendingEvent>,
}

#[cfg(target_os = "linux")]
struct EvalOutcome {
    decision: u32,
    threat: Option<(SecurityEvent, ThreatAlert)>,
    failure: Option<EventFailure>,
}

impl FanotifyPermissionMonitor {
    pub fn is_supported() -> bool {
        Self::probe_support().supported
    }

    pub fn is_exec_blocking_available() -> bool {
        Self::probe_support().exec_blocking_available
    }

    fn shared_read(&self) -> std::sync::RwLockReadGuard<'_, MonitorShared> {
        self.shared.read().unwrap_or_else(|e| e.into_inner())
    }

    fn shared_write(&self) -> std::sync::RwLockWriteGuard<'_, MonitorShared> {
        self.shared.write().unwrap_or_else(|e| e.into_inner())
    }

    pub fn health(&self) -> FanotifyMonitorHealth {
        self.shared_read().health
    }

    pub fn health_reason(&self) -> Option<String> {
        self.shared_read().reason.clone()
    }

    fn mirror_global(health: FanotifyMonitorHealth, reason: Option<String>) {
        #[cfg(target_os = "linux")]
        {
            if let Ok(mut gh) = GLOBAL_FANOTIFY_HEALTH.write() {
                *gh = health;
            }
            if let Ok(mut gr) = GLOBAL_FANOTIFY_REASON.write() {
                *gr = reason;
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (health, reason);
        }
    }

    pub fn set_health(&self, health: FanotifyMonitorHealth, reason: Option<String>) {
        {
            let mut shared = self.shared_write();
            shared.health = health;
            shared.reason = reason.clone();
            if matches!(
                health,
                FanotifyMonitorHealth::Failed | FanotifyMonitorHealth::Stopped
            ) {
                shared.terminal = Some(health);
            }
        }
        Self::mirror_global(health, reason);
    }

    /// Re-derive health from coverage/degradation state and mirror it.
    fn refresh_health(&self) {
        let (health, reason) = {
            let mut shared = self.shared_write();
            shared.refresh(self.is_running.load(Ordering::SeqCst));
            (shared.health, shared.reason.clone())
        };
        Self::mirror_global(health, reason);
    }

    fn set_transient_degraded(&self, reason: String) {
        {
            let mut shared = self.shared_write();
            shared.transient_degraded = Some(reason);
        }
        self.refresh_health();
    }

    fn clear_transient_degraded(&self) {
        let had = {
            let mut shared = self.shared_write();
            shared.transient_degraded.take().is_some()
        };
        if had {
            self.refresh_health();
        }
    }

    pub fn global_health() -> (FanotifyMonitorHealth, Option<String>) {
        #[cfg(target_os = "linux")]
        {
            let h = GLOBAL_FANOTIFY_HEALTH
                .read()
                .map(|g| *g)
                .unwrap_or(FanotifyMonitorHealth::Uninitialized);
            let r = GLOBAL_FANOTIFY_REASON
                .read()
                .map(|g| g.clone())
                .unwrap_or_default();
            (h, r)
        }
        #[cfg(not(target_os = "linux"))]
        {
            (FanotifyMonitorHealth::Uninitialized, None)
        }
    }

    pub fn probe_support() -> FanotifyProbeDetails {
        // Cached: probing marks every mount on a throwaway group, so
        // permission events queue unread during the probe. Status polls
        // must not repeatedly stall host exec/open. 30s TTL; live monitor
        // coverage (not this probe) is authoritative while running.
        #[cfg(target_os = "linux")]
        {
            use std::sync::OnceLock;
            static CACHE: OnceLock<Mutex<Option<(Instant, FanotifyProbeDetails)>>> =
                OnceLock::new();
            let cache = CACHE.get_or_init(|| Mutex::new(None));
            if let Ok(guard) = cache.lock() {
                if let Some((at, details)) = guard.as_ref() {
                    if at.elapsed() < Duration::from_secs(30) {
                        return details.clone();
                    }
                }
            }
            let fresh = Self::probe_support_uncached();
            if let Ok(mut guard) = cache.lock() {
                *guard = Some((Instant::now(), fresh.clone()));
            }
            return fresh;
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self::probe_support_uncached()
        }
    }

    fn probe_support_uncached() -> FanotifyProbeDetails {
        #[cfg(target_os = "linux")]
        {
            let selection = Self::discover_mount_selection();
            let excluded: Vec<String> = selection.excluded.iter().map(|e| e.describe()).collect();
            let selected_described: Vec<String> =
                selection.selected.iter().map(|e| e.describe()).collect();

            let fd = unsafe {
                libc::fanotify_init(
                    libc::FAN_CLASS_CONTENT | libc::FAN_CLOEXEC,
                    libc::O_RDONLY as u32,
                )
            };

            if fd < 0 {
                return FanotifyProbeDetails {
                    supported: false,
                    exec_blocking_available: false,
                    details: format!("fanotify_init failed: {}", std::io::Error::last_os_error()),
                    monitored_mounts: Vec::new(),
                    // Nothing could be marked, so every selected mount is
                    // unmonitored; do not claim coverage we do not have.
                    unmonitored_mounts: selected_described,
                    excluded_mounts: excluded,
                };
            }

            // Mark every selected mount on this throwaway group, then close
            // it immediately. NOTE: while the probe group exists, permission
            // events on marked mounts queue to a fd nobody reads, so an
            // open/exec in that brief window waits until the close below.
            // That is why nothing (logging, formatting) happens between the
            // marks and the close. The real monitor marks the same set on
            // its long-lived group in init_with_target(None).
            let outcome = Self::mark_selected_mounts(fd, &selection.selected);
            unsafe { libc::close(fd) };

            match outcome {
                Ok(outcome) => {
                    let details = if !outcome.exec_supported {
                        "Kernel supports FAN_OPEN_PERM but lacks FAN_OPEN_EXEC_PERM execution blocking (kernel < 5.0)".to_string()
                    } else if outcome.unmonitored.is_empty() {
                        format!(
                            "fanotify initialized and all {} selected mount(s) marked with FAN_OPEN_EXEC_PERM",
                            outcome.monitored.len()
                        )
                    } else {
                        format!(
                            "fanotify marked {} of {} selected mount(s) with FAN_OPEN_EXEC_PERM; {}",
                            outcome.monitored.len(),
                            outcome.monitored.len() + outcome.unmonitored.len(),
                            unmonitored_mounts_reason(&outcome.unmonitored)
                                .unwrap_or_default()
                        )
                    };
                    FanotifyProbeDetails {
                        supported: true,
                        exec_blocking_available: outcome.exec_supported,
                        details,
                        monitored_mounts: outcome.monitored,
                        unmonitored_mounts: outcome.unmonitored,
                        excluded_mounts: excluded,
                    }
                }
                Err(e) => FanotifyProbeDetails {
                    supported: false,
                    exec_blocking_available: false,
                    details: e,
                    monitored_mounts: Vec::new(),
                    unmonitored_mounts: selected_described,
                    excluded_mounts: excluded,
                },
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            FanotifyProbeDetails {
                supported: false,
                exec_blocking_available: false,
                details: "fanotify is only supported on Linux kernels".to_string(),
                monitored_mounts: Vec::new(),
                unmonitored_mounts: Vec::new(),
                excluded_mounts: Vec::new(),
            }
        }
    }

    /// Post-process a raw selection: single-file bind mounts (e.g.
    /// Docker's `/etc/hosts`) move to `excluded` — no binary executes
    /// from a file mount — and root is always present in `selected` so
    /// init attempts it even if the mount table was incomplete.
    #[cfg(target_os = "linux")]
    fn finalize_selection(mut selection: MountSelection) -> MountSelection {
        let mut still_selected = Vec::new();
        for entry in selection.selected.drain(..) {
            match fs::metadata(&entry.mountpoint) {
                Ok(meta) if !meta.is_dir() => selection.excluded.push(entry),
                _ => still_selected.push(entry),
            }
        }
        selection.selected = still_selected;

        if !selection.selected.iter().any(|e| e.mountpoint == "/") {
            selection.excluded.retain(|e| e.mountpoint != "/");
            selection.selected.insert(
                0,
                MountEntry {
                    source: "rootfs".to_string(),
                    mountpoint: "/".to_string(),
                    fstype: "rootfs".to_string(),
                    options: String::new(),
                    mount_id: None,
                    dev: None,
                    root: None,
                },
            );
        }
        selection
            .excluded
            .sort_by(|a, b| a.mountpoint.cmp(&b.mountpoint));
        selection
    }

    /// Read the current mount table and select mounts to mark.
    /// mountinfo is preferred (device/root identity for mark tracking
    /// and hot-plug diffing); `/proc/mounts` is the fallback. Err only
    /// when neither is readable, so reconcile can keep previous
    /// coverage state instead of fabricating an empty one.
    #[cfg(target_os = "linux")]
    pub fn discover_mount_selection_result() -> Result<MountSelection, String> {
        match fs::read_to_string("/proc/self/mountinfo") {
            Ok(content) => Ok(Self::finalize_selection(parse_mountinfo_selection(
                &content,
            ))),
            Err(mountinfo_err) => match fs::read_to_string("/proc/mounts") {
                Ok(content) => Ok(Self::finalize_selection(parse_mount_selection(&content))),
                Err(mounts_err) => Err(format!(
                    "cannot read /proc/self/mountinfo ({mountinfo_err}) or /proc/mounts ({mounts_err})"
                )),
            },
        }
    }

    #[cfg(target_os = "linux")]
    pub fn discover_mount_selection() -> MountSelection {
        Self::discover_mount_selection_result()
            .unwrap_or_else(|_| Self::finalize_selection(MountSelection::default()))
    }

    #[cfg(not(target_os = "linux"))]
    pub fn discover_mount_selection() -> MountSelection {
        MountSelection::default()
    }

    #[cfg(target_os = "linux")]
    fn mark_mount(fd: i32, mountpoint: &str, mask: u64) -> std::io::Result<()> {
        let c_path = std::ffi::CString::new(mountpoint)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        let res = unsafe {
            libc::fanotify_mark(
                fd,
                libc::FAN_MARK_ADD | libc::FAN_MARK_MOUNT,
                mask,
                libc::AT_FDCWD,
                c_path.as_ptr(),
            )
        };
        if res < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Mark one mount. `EINVAL` on the exec mask means the
    /// kernel/filesystem lacks `FAN_OPEN_EXEC_PERM`: fall back to
    /// open-perm only and report `OpenOnly` (execution there is not
    /// blocked, so coverage counts it unmonitored).
    #[cfg(target_os = "linux")]
    fn mark_entry(fd: i32, entry: &MountEntry, exec_supported: bool) -> MarkEntryOutcome {
        let mask = if exec_supported {
            libc::FAN_OPEN_PERM | FAN_OPEN_EXEC_PERM
        } else {
            libc::FAN_OPEN_PERM
        };
        match Self::mark_mount(fd, &entry.mountpoint, mask) {
            Ok(()) => {
                if exec_supported {
                    MarkEntryOutcome::Marked
                } else {
                    MarkEntryOutcome::OpenOnly(
                        "FAN_OPEN_EXEC_PERM unsupported; marked FAN_OPEN_PERM only, execution there is not blocked"
                            .to_string(),
                    )
                }
            }
            Err(err) if err.raw_os_error() == Some(libc::EINVAL) && exec_supported => {
                match Self::mark_mount(fd, &entry.mountpoint, libc::FAN_OPEN_PERM) {
                    Ok(()) => MarkEntryOutcome::OpenOnly(format!(
                        "FAN_OPEN_EXEC_PERM unsupported on this mount ({err}); marked FAN_OPEN_PERM only, execution there is not blocked"
                    )),
                    Err(fallback_err) => {
                        MarkEntryOutcome::Failed(format!("fanotify_mark failed: {fallback_err}"))
                    }
                }
            }
            Err(err) => MarkEntryOutcome::Failed(format!("fanotify_mark failed: {err}")),
        }
    }

    /// Mark every selected mount on `fd` (probe path). Failure to mark
    /// `/` is a hard error; failure on any other mount is recorded in
    /// `unmonitored` and marking continues.
    #[cfg(target_os = "linux")]
    fn mark_selected_mounts(fd: i32, selected: &[MountEntry]) -> Result<MarkOutcome, String> {
        let mut outcome = MarkOutcome {
            monitored: Vec::new(),
            unmonitored: Vec::new(),
            exec_supported: true,
        };
        for entry in selected {
            let is_root = entry.mountpoint == "/";
            match Self::mark_entry(fd, entry, outcome.exec_supported) {
                MarkEntryOutcome::Marked => outcome.monitored.push(entry.describe()),
                MarkEntryOutcome::OpenOnly(reason) => {
                    if is_root {
                        outcome.exec_supported = false;
                        outcome.monitored.push(entry.describe());
                    } else {
                        outcome
                            .unmonitored
                            .push(format!("{}: {}", entry.describe(), reason));
                    }
                }
                MarkEntryOutcome::Failed(reason) => {
                    if is_root {
                        return Err(reason);
                    }
                    outcome
                        .unmonitored
                        .push(format!("{}: {}", entry.describe(), reason));
                }
            }
        }
        Ok(outcome)
    }

    /// Reconcile live marks with a freshly-read mount selection:
    /// mark added mounts, retry previously-unmarked mounts, untrack
    /// (and best-effort unmark) removed mounts, never duplicate-mark
    /// an unchanged mount. Health is refreshed from the result, so
    /// coverage loss degrades and coverage restoration recovers.
    ///
    /// When a different filesystem is remounted/stacked on a
    /// mountpoint, the old identity is removed and the new one added;
    /// the old mount is *not* unmarked by path, because the path now
    /// resolves to the new mount and unmarking would strip its mark.
    #[cfg(target_os = "linux")]
    fn apply_selection(&self, selection: MountSelection) -> Result<(), String> {
        if !self.shared_read().whole_system {
            return Err(
                "mount selection reconcile only applies to whole-system monitors".to_string(),
            );
        }
        let Some(inner) = &self.inner else {
            return Err("fanotify monitor has no kernel fd".to_string());
        };
        if inner.fd_closed.load(Ordering::SeqCst) {
            return Err("fanotify fd is closed".to_string());
        }
        let fd = inner.fd;

        let (previously_tracked, exec_supported) = {
            let shared = self.shared_read();
            let mut tracked: Vec<MountEntry> = shared.marked.values().cloned().collect();
            tracked.extend(shared.unmarked.values().map(|(e, _)| e.clone()));
            (tracked, shared.exec_supported)
        };
        let diff = diff_selected_mounts(&previously_tracked, &selection.selected);

        for removed in &diff.removed {
            // Never unmark a removed mount by path: after unmount the
            // path resolves to the parent mount, so FAN_MARK_REMOVE
            // would strip the parent's mark (e.g. unmounting /mnt/b
            // unmarking /). The kernel drops a mount's fanotify marks
            // when it is unmounted; if the mount still exists but
            // became ineligible, its mark simply keeps answering
            // events, which is extra coverage, not a gap. Untracking
            // is the correct and only action here.
            info!(
                "fanotify mount removed from coverage tracking: {}",
                removed.describe()
            );
        }

        // Mark added mounts and retry unchanged-but-unmarked ones.
        let mut exec_supported = exec_supported;
        let to_mark: Vec<MountEntry> = {
            let shared = self.shared_read();
            selection
                .selected
                .iter()
                .filter(|entry| !shared.marked.contains_key(&entry.identity()))
                .cloned()
                .collect()
        };
        let mut results: Vec<(MountEntry, MarkEntryOutcome)> = Vec::new();
        for entry in to_mark {
            let outcome = Self::mark_entry(fd, &entry, exec_supported);
            if entry.mountpoint == "/" && matches!(outcome, MarkEntryOutcome::OpenOnly(_)) {
                exec_supported = false;
            }
            results.push((entry, outcome));
        }

        {
            let mut shared = self.shared_write();
            shared.exec_supported = exec_supported;
            for removed in &diff.removed {
                shared.marked.remove(&removed.identity());
                shared.unmarked.remove(&removed.identity());
            }
            for (entry, outcome) in results {
                match outcome {
                    MarkEntryOutcome::Marked => {
                        info!("fanotify marked mount {}", entry.describe());
                        shared.unmarked.remove(&entry.identity());
                        shared.marked.insert(entry.identity(), entry);
                    }
                    MarkEntryOutcome::OpenOnly(reason) if entry.mountpoint == "/" => {
                        // Root open-only: exec blocking unavailable
                        // globally; degraded via exec_supported.
                        shared.unmarked.remove(&entry.identity());
                        shared.marked.insert(entry.identity(), entry);
                        let _ = reason;
                    }
                    MarkEntryOutcome::OpenOnly(reason) | MarkEntryOutcome::Failed(reason) => {
                        warn!(
                            "fanotify could not mark mount {}: {}",
                            entry.describe(),
                            reason
                        );
                        shared.marked.remove(&entry.identity());
                        shared.unmarked.insert(entry.identity(), (entry, reason));
                    }
                }
            }
            shared.excluded_mounts = selection.excluded.iter().map(|e| e.describe()).collect();
            shared.sync_mount_lists();
        }
        self.refresh_health();
        Ok(())
    }

    /// Re-read the mount table and reconcile marks. Used by the reader
    /// loop on mountinfo wakeups, on the fallback poll interval, and
    /// for overflow resync.
    #[cfg(target_os = "linux")]
    fn reconcile_mounts(&self) -> Result<(), String> {
        let selection = Self::discover_mount_selection_result()?;
        self.apply_selection(selection)
    }

    /// Re-apply the explicit-target inode mark after queue overflow.
    #[cfg(target_os = "linux")]
    fn resync_explicit_target(&self) -> Result<(), String> {
        let Some(inner) = &self.inner else {
            return Err("fanotify monitor has no kernel fd".to_string());
        };
        let (target, exec_supported) = {
            let shared = self.shared_read();
            (shared.explicit_target.clone(), shared.exec_supported)
        };
        let Some(target) = target else {
            return Err("no explicit target recorded".to_string());
        };
        let c_path = std::ffi::CString::new(target.as_str()).map_err(|e| e.to_string())?;
        let mask = if exec_supported {
            libc::FAN_OPEN_PERM | FAN_OPEN_EXEC_PERM | FAN_EVENT_ON_CHILD
        } else {
            libc::FAN_OPEN_PERM | FAN_EVENT_ON_CHILD
        };
        let res = unsafe {
            libc::fanotify_mark(
                inner.fd,
                libc::FAN_MARK_ADD,
                mask,
                libc::AT_FDCWD,
                c_path.as_ptr(),
            )
        };
        if res < 0 {
            Err(format!(
                "fanotify_mark re-apply failed: {}",
                std::io::Error::last_os_error()
            ))
        } else {
            Ok(())
        }
    }

    #[cfg(target_os = "linux")]
    pub fn init() -> Result<Self, String> {
        Self::init_with_target(None)
    }

    #[cfg(target_os = "linux")]
    pub fn init_with_target(target: Option<&Path>) -> Result<Self, String> {
        Self::init_with_target_and_config(target, FanotifyMonitorConfig::default())
    }

    #[cfg(target_os = "linux")]
    pub fn init_with_target_and_config(
        target: Option<&Path>,
        config: FanotifyMonitorConfig,
    ) -> Result<Self, String> {
        let fd = unsafe {
            libc::fanotify_init(
                libc::FAN_CLASS_CONTENT | libc::FAN_NONBLOCK | libc::FAN_CLOEXEC,
                (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as u32,
            )
        };
        if fd < 0 {
            return Err(format!(
                "fanotify_init failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut wake_fds = [0i32; 2];
        if unsafe { libc::pipe2(wake_fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(format!("fanotify wake pipe creation failed: {err}"));
        }

        let inner = Arc::new(LinuxInner {
            fd,
            fd_closed: AtomicBool::new(false),
            response_lock: Mutex::new(()),
            wake_r: wake_fds[0],
            wake_w: wake_fds[1],
            wake_closed: AtomicBool::new(false),
            reader: Mutex::new(None),
            reader_id: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
            next_id: std::sync::atomic::AtomicU64::new(1),
            cache: VerdictCache::new(config.cache_capacity, config.cache_ttl),
            config,
        });
        let monitor = Self {
            shared: Arc::new(RwLock::new(MonitorShared::new())),
            is_running: Arc::new(AtomicBool::new(false)),
            owner: true,
            inner: Some(inner),
        };

        match target {
            Some(target_path) => {
                // Explicit-target init (tests, scoped monitoring): one
                // inode mark on the target, no mount watching.
                let mut exec_supported = true;
                let mask = libc::FAN_OPEN_PERM | FAN_OPEN_EXEC_PERM | FAN_EVENT_ON_CHILD;
                let target_path_str = target_path.to_string_lossy().to_string();
                let target_c = match std::ffi::CString::new(target_path_str.as_str()) {
                    Ok(c) => c,
                    Err(e) => return Err(e.to_string()),
                };
                let res = unsafe {
                    libc::fanotify_mark(
                        fd,
                        libc::FAN_MARK_ADD,
                        mask,
                        libc::AT_FDCWD,
                        target_c.as_ptr(),
                    )
                };
                if res < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINVAL) {
                        exec_supported = false;
                        let fallback = unsafe {
                            libc::fanotify_mark(
                                fd,
                                libc::FAN_MARK_ADD,
                                libc::FAN_OPEN_PERM | FAN_EVENT_ON_CHILD,
                                libc::AT_FDCWD,
                                target_c.as_ptr(),
                            )
                        };
                        if fallback < 0 {
                            return Err(format!(
                                "fanotify_mark failed: {}",
                                std::io::Error::last_os_error()
                            ));
                        }
                    } else {
                        return Err(format!("fanotify_mark failed: {err}"));
                    }
                }
                {
                    let mut shared = monitor.shared_write();
                    shared.exec_supported = exec_supported;
                    shared.explicit_target = Some(target_path_str.clone());
                    shared.monitored_mounts = vec![target_path_str];
                }
            }
            None => {
                // Whole-system init: mark every selected mount.
                // Mounts appearing later are picked up by mountinfo
                // watching in the reader loop.
                {
                    let mut shared = monitor.shared_write();
                    shared.whole_system = true;
                }
                let selection = Self::discover_mount_selection_result()?;
                monitor.apply_selection(selection)?;
                // Failure to mark `/` remains a hard init error.
                let root_unmarked = {
                    let shared = monitor.shared_read();
                    shared
                        .unmarked
                        .values()
                        .find(|(e, _)| e.mountpoint == "/")
                        .map(|(_, err)| err.clone())
                };
                if let Some(err) = root_unmarked {
                    return Err(err);
                }
            }
        }

        monitor.refresh_health();
        let (monitored, unmonitored, exec_supported) = {
            let shared = monitor.shared_read();
            (
                shared.monitored_mounts.len(),
                shared.unmonitored_mounts.len(),
                shared.exec_supported,
            )
        };
        info!(
            "Fanotify kernel execution blocking monitor initialized (fd: {}, exec_blocking: {}, monitored_mounts: {}, unmonitored_mounts: {})",
            fd, exec_supported, monitored, unmonitored
        );
        if let Some(reason) = monitor.health_reason() {
            warn!("Fanotify coverage degraded: {}", reason);
        }
        Ok(monitor)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn init_with_target(_target: Option<&Path>) -> Result<Self, String> {
        Err("fanotify is only supported on Linux kernels with CAP_SYS_ADMIN".to_string())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn init() -> Result<Self, String> {
        Err("fanotify is only supported on Linux kernels with CAP_SYS_ADMIN".to_string())
    }

    pub fn is_running(&self) -> bool {
        self.is_running.load(Ordering::SeqCst)
    }

    pub fn is_exec_blocking_supported(&self) -> bool {
        self.shared_read().exec_supported
    }

    pub fn monitored_mounts(&self) -> Vec<String> {
        self.shared_read().monitored_mounts.clone()
    }

    pub fn unmonitored_mounts(&self) -> Vec<String> {
        self.shared_read().unmonitored_mounts.clone()
    }

    pub fn excluded_mounts(&self) -> Vec<String> {
        self.shared_read().excluded_mounts.clone()
    }

    /// Number of kernel queue overflows seen since init. Non-zero
    /// means some permission events were dropped by the kernel and
    /// could not be blocked retroactively, even after resync.
    pub fn overflow_count(&self) -> u64 {
        self.shared_read().overflow_count
    }

    #[cfg(target_os = "linux")]
    pub fn send_response_with_retry(
        fanotify_fd: i32,
        event_fd: i32,
        decision: u32,
    ) -> Result<(), std::io::Error> {
        let response = libc::fanotify_response {
            fd: event_fd,
            response: decision,
        };
        let mut retries = 0;
        const MAX_RETRIES: usize = 5;
        let expected_len = std::mem::size_of::<libc::fanotify_response>() as isize;
        while retries < MAX_RETRIES {
            let res = unsafe {
                libc::write(
                    fanotify_fd,
                    &response as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::fanotify_response>(),
                )
            };
            if res == expected_len {
                return Ok(());
            }
            if res >= 0 {
                retries += 1;
                std::thread::sleep(Duration::from_millis(2 * (retries as u64)));
                continue;
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if err.raw_os_error() == Some(libc::EAGAIN) {
                retries += 1;
                std::thread::sleep(Duration::from_millis(2 * (retries as u64)));
                continue;
            }
            return Err(err);
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("Exceeded {MAX_RETRIES} retries writing fanotify permission response"),
        ))
    }

    /// Claim a pending event and answer it exactly once. Returns
    /// `(won_claim, write_ok)`. The event fd is closed by the winner
    /// even if the write fails (nothing more can be done for that
    /// event; the failure is recorded as degradation by the caller,
    /// and other pending events are unaffected).
    #[cfg(target_os = "linux")]
    fn respond_pending(inner: &LinuxInner, pending: &PendingEvent, decision: u32) -> (bool, bool) {
        if pending
            .claimed
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return (false, true);
        }
        let write_ok = {
            let _guard = inner
                .response_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if inner.fd_closed.load(Ordering::SeqCst) {
                false
            } else {
                match Self::send_response_with_retry(inner.fd, pending.event_fd, decision) {
                    Ok(()) => true,
                    Err(e) => {
                        error!(
                            "failed to write fanotify permission response for event fd {} (decision {}): {}",
                            pending.event_fd, decision, e
                        );
                        false
                    }
                }
            }
        };
        unsafe { libc::close(pending.event_fd) };
        (true, write_ok)
    }

    /// Answer pending events that exceeded their scan deadline (or all
    /// of them on shutdown/fatal error) per the failure policy.
    #[cfg(target_os = "linux")]
    fn expire_pending(&self, inner: &LinuxInner, force_all: bool, failure: EventFailure) {
        let now = Instant::now();
        let expired: Vec<(u64, Arc<PendingEvent>)> = {
            let mut pending = inner.pending.lock().unwrap_or_else(|e| e.into_inner());
            let ids: Vec<u64> = pending
                .iter()
                .filter(|(_, p)| force_all || p.deadline <= now)
                .map(|(id, _)| *id)
                .collect();
            ids.into_iter()
                .filter_map(|id| pending.remove(&id).map(|p| (id, p)))
                .collect()
        };
        for (_, event) in expired {
            let decision = match failure_decision(event.mode, failure) {
                FailureDecision::Deny => libc::FAN_DENY,
                FailureDecision::Allow => libc::FAN_ALLOW,
            };
            let (won, write_ok) = Self::respond_pending(inner, &event, decision);
            if won {
                warn!(
                    "fanotify permission event answered by {:?} policy (mode {:?}, decision {})",
                    failure, event.mode, decision
                );
                if failure != EventFailure::Shutdown {
                    self.set_transient_degraded(format!(
                        "permission event(s) answered by {failure:?} failure policy in {:?} mode",
                        event.mode
                    ));
                }
                if !write_ok && failure != EventFailure::Shutdown {
                    self.set_transient_degraded(
                        "failed to write fanotify permission response".to_string(),
                    );
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub fn start<F>(
        &self,
        vault_dir: PathBuf,
        get_policy: Arc<dyn Fn() -> PolicyConfig + Send + Sync + 'static>,
        rules: Arc<RuleEngine>,
        on_threat: F,
    ) where
        F: Fn(SecurityEvent, ThreatAlert) + Send + Sync + 'static,
    {
        let Some(inner) = self.inner.clone() else {
            self.set_health(
                FanotifyMonitorHealth::Failed,
                Some("fanotify monitor has no kernel fd (mock or unsupported)".to_string()),
            );
            return;
        };
        {
            let mut shared = self.shared_write();
            if shared.stopped || inner.fd_closed.load(Ordering::SeqCst) {
                drop(shared);
                self.set_health(
                    FanotifyMonitorHealth::Failed,
                    Some(
                        "fanotify monitor was stopped; create a new monitor instance to restart"
                            .to_string(),
                    ),
                );
                return;
            }
            if shared.started_once {
                return; // already running (or reader exited fatally)
            }
            shared.started_once = true;
        }
        if self.is_running.swap(true, Ordering::SeqCst) {
            return;
        }
        // Partial coverage stays Degraded while the loop runs; refresh
        // derives Running only with full coverage.
        self.refresh_health();

        let monitor = self.clone();
        let on_threat: Arc<dyn Fn(SecurityEvent, ThreatAlert) + Send + Sync> = Arc::new(on_threat);
        let spawned = std::thread::Builder::new()
            .name("kernlock-fanotify-reader".to_string())
            .spawn(move || {
                Self::run_reader(monitor, inner, vault_dir, get_policy, rules, on_threat);
            });
        match spawned {
            Ok(handle) => {
                let id = handle.thread().id();
                if let Some(inner) = &self.inner {
                    *inner.reader.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
                    *inner.reader_id.lock().unwrap_or_else(|e| e.into_inner()) = Some(id);
                }
            }
            Err(e) => {
                self.is_running.store(false, Ordering::SeqCst);
                self.set_health(
                    FanotifyMonitorHealth::Failed,
                    Some(format!("failed to spawn fanotify reader thread: {e}")),
                );
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn start<F>(
        &self,
        _vault_dir: std::path::PathBuf,
        _get_policy: Arc<dyn Fn() -> kernlock_core::PolicyConfig + Send + Sync + 'static>,
        _rules: Arc<kernlock_core::RuleEngine>,
        _on_threat: F,
    ) where
        F: Fn(kernlock_core::SecurityEvent, kernlock_core::ThreatAlert) + Send + Sync + 'static,
    {
        self.set_health(
            FanotifyMonitorHealth::Failed,
            Some("fanotify is only supported on Linux kernels".to_string()),
        );
    }

    /// Reader thread: polls the fanotify fd, the shutdown wake pipe,
    /// and `/proc/self/mountinfo` (whole-system mode); dispatches
    /// permission events to a bounded worker pool; expires scan
    /// deadlines; reconciles mount coverage; resyncs after queue
    /// overflow. Scanning never happens on this thread, so a slow scan
    /// cannot stall event intake or mount watching.
    #[cfg(target_os = "linux")]
    fn run_reader(
        monitor: FanotifyPermissionMonitor,
        inner: Arc<LinuxInner>,
        vault_dir: PathBuf,
        get_policy: Arc<dyn Fn() -> PolicyConfig + Send + Sync + 'static>,
        rules: Arc<RuleEngine>,
        on_threat: Arc<dyn Fn(SecurityEvent, ThreatAlert) + Send + Sync>,
    ) {
        info!("fanotify kernel permission event loop started");
        let self_pid = std::process::id() as i32;
        let whole_system = monitor.shared_read().whole_system;

        // Bounded worker pool + bounded queue.
        let (job_tx, job_rx) =
            std::sync::mpsc::sync_channel::<ScanJob>(inner.config.queue_capacity.max(1));
        let job_rx = Arc::new(Mutex::new(job_rx));
        let mut worker_handles = Vec::new();
        for i in 0..inner.config.worker_threads.max(1) {
            let worker_monitor = monitor.clone();
            let worker_inner = inner.clone();
            let worker_rx = job_rx.clone();
            let worker_vault = vault_dir.clone();
            let worker_rules = rules.clone();
            let worker_on_threat = on_threat.clone();
            match std::thread::Builder::new()
                .name(format!("kernlock-fanotify-worker-{i}"))
                .spawn(move || {
                    Self::run_worker(
                        worker_monitor,
                        worker_inner,
                        worker_rx,
                        worker_vault,
                        worker_rules,
                        worker_on_threat,
                        self_pid,
                    );
                }) {
                Ok(handle) => worker_handles.push(handle),
                Err(e) => {
                    error!("failed to spawn fanotify worker thread: {e}");
                    monitor.set_transient_degraded(format!(
                        "failed to spawn fanotify worker thread: {e}"
                    ));
                }
            }
        }
        if worker_handles.is_empty() {
            monitor.set_health(
                FanotifyMonitorHealth::Failed,
                Some("no fanotify worker threads could be spawned".to_string()),
            );
            monitor.is_running.store(false, Ordering::SeqCst);
            return;
        }

        // Mountinfo watch fd (whole-system mode only). Polling it with
        // POLLPRI wakes us on mount changes; the periodic reconcile
        // below bounds staleness if a wakeup is missed.
        let mountinfo_fd: i32 = if whole_system {
            // Static path with no interior NUL; on the impossible
            // error, fall back to periodic reconcile only (fd -1).
            let fd = match std::ffi::CString::new("/proc/self/mountinfo") {
                Ok(c_path) => unsafe {
                    libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC)
                },
                Err(_) => -1,
            };
            if fd < 0 {
                warn!(
                    "cannot open /proc/self/mountinfo for watching ({}); falling back to periodic mount reconcile",
                    std::io::Error::last_os_error()
                );
            }
            fd
        } else {
            -1
        };

        let mut buf = vec![0u8; 64 * 1024];
        let mut last_reconcile = Instant::now();
        let mut fatal: Option<String> = None;

        while monitor.is_running.load(Ordering::SeqCst) && fatal.is_none() {
            let mut pfds = [
                libc::pollfd {
                    fd: inner.fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: inner.wake_r,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: mountinfo_fd,
                    events: libc::POLLPRI,
                    revents: 0,
                },
            ];
            let poll_res = unsafe { libc::poll(pfds.as_mut_ptr(), 3, 100) };
            if poll_res < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                fatal = Some(format!("fatal fanotify poll error: {err}"));
                break;
            }

            // Deadline expiry runs every cycle regardless of events.
            monitor.expire_pending(&inner, false, EventFailure::ScanTimeout);

            if poll_res > 0 && pfds[1].revents & libc::POLLIN != 0 {
                // Shutdown wakeup.
                let mut drain = [0u8; 64];
                unsafe {
                    libc::read(
                        inner.wake_r,
                        drain.as_mut_ptr() as *mut libc::c_void,
                        drain.len(),
                    );
                }
                if !monitor.is_running.load(Ordering::SeqCst) {
                    break;
                }
            }

            let mount_changed = poll_res > 0
                && mountinfo_fd >= 0
                && pfds[2].revents & (libc::POLLPRI | libc::POLLERR) != 0;
            // Rate-limit mountinfo-triggered reconciles so a spurious
            // persistent POLLPRI cannot spin the reader; a real change
            // is still picked up within the fallback interval.
            let reconcile_due = whole_system
                && ((mount_changed && last_reconcile.elapsed() >= Duration::from_millis(200))
                    || last_reconcile.elapsed() >= inner.config.mount_poll_interval);
            let overflow_resync_due = monitor.shared_read().overflow_pending_resync;
            if overflow_resync_due && !whole_system {
                // Explicit-target monitor: resync re-applies the inode
                // mark (idempotent) instead of reconciling mounts.
                match monitor.resync_explicit_target() {
                    Ok(()) => {
                        let count = {
                            let mut shared = monitor.shared_write();
                            shared.overflow_pending_resync = false;
                            shared.overflow_count
                        };
                        info!(
                            "fanotify queue-overflow resync complete (total overflows: {count}); target mark re-verified"
                        );
                        monitor.refresh_health();
                    }
                    Err(e) => {
                        warn!("fanotify explicit-target resync failed: {e}");
                        monitor
                            .set_transient_degraded(format!("queue-overflow resync failed: {e}"));
                    }
                }
            }
            if reconcile_due || (overflow_resync_due && whole_system) {
                last_reconcile = Instant::now();
                if mountinfo_fd >= 0 {
                    // Drain + rewind to clear the POLLPRI signal.
                    let mut drain = [0u8; 4096];
                    loop {
                        let n = unsafe {
                            libc::read(
                                mountinfo_fd,
                                drain.as_mut_ptr() as *mut libc::c_void,
                                drain.len(),
                            )
                        };
                        if n <= 0 {
                            break;
                        }
                    }
                    unsafe { libc::lseek(mountinfo_fd, 0, libc::SEEK_SET) };
                }
                match monitor.reconcile_mounts() {
                    Ok(()) => {
                        if overflow_resync_due {
                            // Marks re-verified: overflow degradation
                            // recovers without a restart. Dropped
                            // events stay counted/logged.
                            let count = {
                                let mut shared = monitor.shared_write();
                                shared.overflow_pending_resync = false;
                                shared.overflow_count
                            };
                            info!(
                                "fanotify queue-overflow resync complete (total overflows: {count}); coverage re-verified"
                            );
                            monitor.refresh_health();
                        }
                    }
                    Err(e) => {
                        warn!("fanotify mount reconcile failed: {e}");
                        monitor.set_transient_degraded(format!(
                            "mount coverage reconcile failed: {e}"
                        ));
                    }
                }
            }

            if poll_res == 0 {
                continue;
            }
            if pfds[0].revents & (libc::POLLERR | libc::POLLNVAL | libc::POLLHUP) != 0 {
                fatal = Some(format!(
                    "fanotify fd poll error flags: {:#x}",
                    pfds[0].revents
                ));
                break;
            }
            if pfds[0].revents & libc::POLLIN == 0 {
                continue;
            }

            let n =
                unsafe { libc::read(inner.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EAGAIN)
                    || err.raw_os_error() == Some(libc::EINTR)
                {
                    continue;
                }
                fatal = Some(format!("fatal fanotify event read error: {err}"));
                break;
            }
            if n == 0 {
                fatal = Some("fanotify fd closed (EOF on read)".to_string());
                break;
            }

            let events = parse_event_buffer(&buf[..n as usize]);
            for event in events {
                match event {
                    ParsedEvent::QueueOverflow => {
                        let count = {
                            let mut shared = monitor.shared_write();
                            shared.overflow_count += 1;
                            shared.overflow_pending_resync = true;
                            shared.overflow_count
                        };
                        warn!(
                            "fanotify kernel event queue overflowed (total {count}): some events were dropped; Degraded until resync"
                        );
                        monitor.refresh_health();
                    }
                    ParsedEvent::Notification { .. } => {}
                    ParsedEvent::Malformed { reason, pending_fd } => {
                        warn!("malformed fanotify event: {reason}");
                        monitor
                            .set_transient_degraded(format!("malformed fanotify event: {reason}"));
                        if let Some(event_fd) = pending_fd {
                            let policy = get_policy();
                            let pending = PendingEvent {
                                event_fd,
                                deadline: Instant::now(),
                                mode: policy.mode,
                                claimed: AtomicBool::new(false),
                            };
                            let decision =
                                match failure_decision(policy.mode, EventFailure::MalformedEvent) {
                                    FailureDecision::Deny => libc::FAN_DENY,
                                    FailureDecision::Allow => libc::FAN_ALLOW,
                                };
                            Self::respond_pending(&inner, &pending, decision);
                        }
                        // Continue with the rest of the buffer: a
                        // malformed event never abandons its neighbours.
                    }
                    ParsedEvent::Permission {
                        fd: event_fd,
                        pid,
                        mask,
                    } => {
                        if pid == self_pid {
                            // Never block (or queue-delay) the daemon
                            // itself.
                            let pending = PendingEvent {
                                event_fd,
                                deadline: Instant::now(),
                                mode: SecurityMode::Audit,
                                claimed: AtomicBool::new(false),
                            };
                            Self::respond_pending(&inner, &pending, libc::FAN_ALLOW);
                            continue;
                        }
                        let policy = get_policy();
                        let id = inner.next_id.fetch_add(1, Ordering::SeqCst);
                        let pending = Arc::new(PendingEvent {
                            event_fd,
                            deadline: Instant::now() + inner.config.scan_timeout,
                            mode: policy.mode,
                            claimed: AtomicBool::new(false),
                        });
                        {
                            let mut registry =
                                inner.pending.lock().unwrap_or_else(|e| e.into_inner());
                            registry.insert(id, pending.clone());
                        }
                        // Workers scan a dup of the event fd, so the
                        // original can be answered/closed by the
                        // deadline expirer without invalidating an
                        // in-flight scan or risking fd reuse.
                        let dup_fd = unsafe { libc::dup(event_fd) };
                        if dup_fd < 0 {
                            warn!(
                                "failed to dup fanotify event fd {event_fd}: {}",
                                std::io::Error::last_os_error()
                            );
                            monitor.expire_one(&inner, id, &pending, EventFailure::ScanError);
                            continue;
                        }
                        let job = ScanJob {
                            id,
                            dup_fd,
                            pid,
                            mask,
                            policy,
                            pending: pending.clone(),
                        };
                        match job_tx.try_send(job) {
                            Ok(()) => {}
                            Err(std::sync::mpsc::TrySendError::Full(job)) => {
                                unsafe { libc::close(job.dup_fd) };
                                warn!(
                                    "fanotify worker queue full; answering event by queue-overflow policy"
                                );
                                monitor.expire_one(
                                    &inner,
                                    id,
                                    &pending,
                                    EventFailure::QueueOverflow,
                                );
                            }
                            Err(std::sync::mpsc::TrySendError::Disconnected(job)) => {
                                unsafe { libc::close(job.dup_fd) };
                                monitor.expire_one(&inner, id, &pending, EventFailure::WorkerPanic);
                                fatal = Some("fanotify worker pool disconnected".to_string());
                            }
                        }
                    }
                }
            }
        }

        // Shutdown / fatal exit: every still-pending event gets a
        // policy answer, never an abandonment.
        let failure = if fatal.is_some() {
            EventFailure::WorkerPanic
        } else {
            EventFailure::Shutdown
        };
        monitor.expire_pending(&inner, true, failure);
        drop(job_tx);
        // Workers finish (or discard, if already answered) queued jobs
        // and exit when the channel drains. Join them on a reaper
        // thread so a stuck scan cannot block shutdown; their results
        // are discarded via the claim flag and response writes are
        // guarded against fd close.
        if !worker_handles.is_empty() {
            let _ = std::thread::Builder::new()
                .name("kernlock-fanotify-reaper".to_string())
                .spawn(move || {
                    for handle in worker_handles {
                        let _ = handle.join();
                    }
                });
        }
        if mountinfo_fd >= 0 {
            unsafe { libc::close(mountinfo_fd) };
        }
        monitor.is_running.store(false, Ordering::SeqCst);
        if let Some(reason) = fatal {
            error!("fanotify event loop terminating: {reason}");
            // A stop() racing a fatal error keeps Stopped if stop
            // already claimed the terminal state.
            if !monitor.shared_read().stopped {
                monitor.set_health(FanotifyMonitorHealth::Failed, Some(reason));
            }
        }
        info!("fanotify kernel permission event loop terminated");
    }

    /// Remove one pending event from the registry and answer it per
    /// the failure policy.
    #[cfg(target_os = "linux")]
    fn expire_one(
        &self,
        inner: &LinuxInner,
        id: u64,
        pending: &Arc<PendingEvent>,
        failure: EventFailure,
    ) {
        {
            let mut registry = inner.pending.lock().unwrap_or_else(|e| e.into_inner());
            registry.remove(&id);
        }
        let decision = match failure_decision(pending.mode, failure) {
            FailureDecision::Deny => libc::FAN_DENY,
            FailureDecision::Allow => libc::FAN_ALLOW,
        };
        let (won, write_ok) = Self::respond_pending(inner, pending, decision);
        if won {
            self.set_transient_degraded(format!(
                "permission event answered by {failure:?} failure policy in {:?} mode",
                pending.mode
            ));
            if !write_ok {
                self.set_transient_degraded(
                    "failed to write fanotify permission response".to_string(),
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn run_worker(
        monitor: FanotifyPermissionMonitor,
        inner: Arc<LinuxInner>,
        job_rx: Arc<Mutex<std::sync::mpsc::Receiver<ScanJob>>>,
        vault_dir: PathBuf,
        rules: Arc<RuleEngine>,
        on_threat: Arc<dyn Fn(SecurityEvent, ThreatAlert) + Send + Sync>,
        self_pid: i32,
    ) {
        loop {
            let job = {
                let rx = job_rx.lock().unwrap_or_else(|e| e.into_inner());
                rx.recv()
            };
            let Ok(job) = job else {
                break; // channel closed and drained
            };
            if job.pending.claimed.load(Ordering::SeqCst) {
                // Already answered by deadline/shutdown policy.
                unsafe { libc::close(job.dup_fd) };
                continue;
            }
            let deadline = job.pending.deadline;
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                Self::evaluate_internal(
                    job.dup_fd,
                    job.pid,
                    self_pid,
                    job.mask,
                    &vault_dir,
                    &job.policy,
                    &rules,
                    Some(&inner.cache),
                    deadline,
                )
            }));
            unsafe { libc::close(job.dup_fd) };
            let (mut decision, threat, failure) = match outcome {
                Ok(outcome) => (outcome.decision, outcome.threat, outcome.failure),
                Err(_) => {
                    error!("fanotify scan worker panicked; answering by failure policy");
                    let decision =
                        match failure_decision(job.policy.mode, EventFailure::WorkerPanic) {
                            FailureDecision::Deny => libc::FAN_DENY,
                            FailureDecision::Allow => libc::FAN_ALLOW,
                        };
                    (decision, None, Some(EventFailure::WorkerPanic))
                }
            };
            // A scan that finished after its deadline must not allow
            // in an enforcing mode even if the expirer has not ticked.
            let mut failure = failure;
            if failure.is_none()
                && Instant::now() > deadline
                && decision == libc::FAN_ALLOW
                && job.policy.mode != SecurityMode::Audit
            {
                decision = libc::FAN_DENY;
                failure = Some(EventFailure::ScanTimeout);
            }
            {
                let mut registry = inner.pending.lock().unwrap_or_else(|e| e.into_inner());
                registry.remove(&job.id);
            }
            let (won, write_ok) = Self::respond_pending(&inner, &job.pending, decision);
            if won {
                if let Some(failure) = failure {
                    monitor.set_transient_degraded(format!(
                        "permission event answered by {failure:?} failure policy in {:?} mode",
                        job.policy.mode
                    ));
                } else {
                    monitor.clear_transient_degraded();
                }
                if !write_ok {
                    monitor.set_transient_degraded(
                        "failed to write fanotify permission response".to_string(),
                    );
                }
                if let Some((event, alert)) = threat {
                    // Callback only for the response that actually
                    // took effect.
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        on_threat(event, alert);
                    }));
                }
            }
        }
    }

    /// System paths whose opens are always allowed without scanning.
    /// Component-wise (`Path::starts_with`), so `/run-evil` is not
    /// allowlisted by the `/run` rule.
    #[cfg(target_os = "linux")]
    fn is_allowlisted_system_path(path: &Path) -> bool {
        path.starts_with("/proc")
            || path.starts_with("/sys")
            || (path.starts_with("/dev") && !path.starts_with("/dev/shm"))
            || (path.starts_with("/run")
                && !path.starts_with("/run/user")
                && !path.starts_with("/run/media"))
    }

    #[cfg(target_os = "linux")]
    fn file_identity_key(event_fd: i32, path: &str) -> Option<FileIdentityKey> {
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(event_fd, &mut stat) } < 0 {
            return None;
        }
        if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
            return None;
        }
        Some(FileIdentityKey {
            dev: stat.st_dev,
            ino: stat.st_ino,
            size: stat.st_size,
            mtime_sec: stat.st_mtime,
            mtime_nsec: stat.st_mtime_nsec,
            ctime_sec: stat.st_ctime,
            ctime_nsec: stat.st_ctime_nsec,
            path: path.to_string(),
        })
    }

    /// Certain detections that deny regardless of aggregate score:
    /// exact-hash and byte-pattern signature matches. Heuristic-only
    /// matches (entropy, format anomalies, path rules) deny only when
    /// the aggregate risk reaches the policy threshold — otherwise a
    /// high-entropy system library would be denied on open/exec under
    /// whole-system marking, breaking the host.
    #[cfg(target_os = "linux")]
    fn verdict_denies(risk_score: u32, rule_ids: &[String], threshold: u32) -> bool {
        risk_score >= threshold
            || rule_ids.iter().any(|id| {
                id.starts_with("KL-HASH-")
                    || id.starts_with("KL-BUNDLE-HASH-")
                    || id.starts_with("KL-SIG-")
            })
    }

    /// Whether an open-perm (non-exec) event warrants a full scan.
    /// Whole-system FAN_OPEN_PERM fires for every file open on the
    /// host; scanning every data file end-to-end floods the bounded
    /// worker queue and denies legitimate opens on timeout/overflow.
    /// Exec-perm events always scan. Open-perm scans executable
    /// content: exec bit set, ELF/MZ/Mach-O/shebang magic, or a
    /// script/executable extension. Data files are covered by the
    /// watcher/daemon scanning, not by blocking their open.
    #[cfg(target_os = "linux")]
    fn open_perm_warrants_scan(event_fd: i32, mode: libc::mode_t, path: &Path) -> bool {
        if mode & 0o111 != 0 {
            return true;
        }
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            let ext = ext.to_ascii_lowercase();
            if matches!(
                ext.as_str(),
                "sh" | "bash"
                    | "zsh"
                    | "py"
                    | "pl"
                    | "rb"
                    | "js"
                    | "ps1"
                    | "bat"
                    | "cmd"
                    | "exe"
                    | "dll"
                    | "so"
                    | "elf"
                    | "bin"
                    | "com"
                    | "scr"
                    | "jar"
                    | "php"
            ) {
                return true;
            }
        }
        let mut magic = [0u8; 4];
        let n = unsafe {
            libc::pread(
                event_fd,
                magic.as_mut_ptr() as *mut libc::c_void,
                magic.len(),
                0,
            )
        };
        if n < 2 {
            // Unreadable/short: scan anyway (fail toward inspection).
            return true;
        }
        let m = &magic[..n as usize];
        m.starts_with(b"\x7fELF")
            || m.starts_with(b"MZ")
            || m.starts_with(b"#!")
            || m == [0xfe, 0xed, 0xfa, 0xce]
            || m == [0xce, 0xfa, 0xed, 0xfe]
            || m == [0xfe, 0xed, 0xfa, 0xcf]
            || m == [0xcf, 0xfa, 0xed, 0xfe]
            || m == [0xca, 0xfe, 0xba, 0xbe]
    }

    /// Evaluate one permission event. The threat callback payload is
    /// returned, not fired, so the caller fires it only if its
    /// response actually wins the claim race.
    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    fn evaluate_internal(
        event_fd: i32,
        event_pid: i32,
        self_pid: i32,
        event_mask: u64,
        vault_dir: &Path,
        policy: &PolicyConfig,
        rules: &RuleEngine,
        cache: Option<&VerdictCache>,
        deadline: Instant,
    ) -> EvalOutcome {
        let allow = EvalOutcome {
            decision: libc::FAN_ALLOW,
            threat: None,
            failure: None,
        };
        // 1. Self-exclusion: never block the KernLock daemon itself.
        if event_pid == self_pid {
            return allow;
        }
        let is_exec = (event_mask & FAN_OPEN_EXEC_PERM) != 0;
        let fd_path = format!("/proc/self/fd/{event_fd}");
        let real_path =
            fs::read_link(&fd_path).unwrap_or_else(|_| PathBuf::from(format!("<fd:{event_fd}>")));
        let path_str = real_path.to_string_lossy().to_string();

        // 2. Internal / pseudo-filesystems and the quarantine vault.
        // /run/user and /run/media are NOT skipped (user-writable exec
        // locations on marked mounts).
        if real_path.starts_with(vault_dir) || Self::is_allowlisted_system_path(&real_path) {
            return allow;
        }
        // 3. Policy path exclusions.
        if policy.is_path_excluded(&real_path) {
            return allow;
        }
        // 4. Audit mode observes: it still scans and records threats
        // below, but the final decision is always allow. (Previously it
        // returned before scanning, so kernel events were neither
        // observed nor logged despite the UI claiming otherwise.)

        // 4b. File type: directories, FIFOs, sockets and devices
        // cannot be executed and scanning them errors (EISDIR/ESPIPE),
        // which under whole-system marking denied every directory
        // open on the host. Allow non-regular opens; an exec-perm
        // event carrying a non-regular file is anomalous, so deny.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(event_fd, &mut stat) } < 0 {
            let failure = EventFailure::ScanError;
            return EvalOutcome {
                decision: match failure_decision(policy.mode, failure) {
                    FailureDecision::Deny => libc::FAN_DENY,
                    FailureDecision::Allow => libc::FAN_ALLOW,
                },
                threat: None,
                failure: Some(failure),
            };
        }
        if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
            if is_exec {
                return EvalOutcome {
                    decision: libc::FAN_DENY,
                    threat: None,
                    failure: Some(EventFailure::ScanError),
                };
            }
            return allow;
        }
        // 4c. Open-perm gating to executable content (see helper).
        if !is_exec && !Self::open_perm_warrants_scan(event_fd, stat.st_mode, &real_path) {
            return allow;
        }

        // 5. Scan the actual opened file object from event_fd (no
        // TOCTOU path race), through the verdict cache when the file
        // identity is known.
        let scan = |fd: i32| -> Result<(ScanVerdict, bool), String> {
            kernlock_core::analyzer::scan_file_from_fd_deadline(
                fd, &path_str, rules, policy, deadline,
            )
            .map(|res| {
                let cacheable = !res.excluded;
                (
                    ScanVerdict {
                        risk_score: res.risk_score,
                        is_suspicious: res.is_suspicious,
                        sha256: res.sha256,
                        threat_name: res.threat_name,
                        severity: res.severity,
                        summary: res.summary,
                        rule_ids: res.matches.iter().map(|m| m.rule_id.clone()).collect(),
                    },
                    cacheable,
                )
            })
            .map_err(|e| e.to_string())
        };
        let verdict_result: Result<ScanVerdict, EventFailure> =
            match (cache, Self::file_identity_key(event_fd, &path_str)) {
                (Some(cache), Some(key)) => {
                    match cache.get_or_scan(&key, deadline, || scan(event_fd)) {
                        CacheOutcome::Verdict(v) | CacheOutcome::Scanned(v) => Ok(v),
                        CacheOutcome::Timeout => Err(EventFailure::ScanTimeout),
                        CacheOutcome::ScanFailed(e) => {
                            warn!("fanotify fd scan error for {}: {}", path_str, e);
                            Err(EventFailure::ScanError)
                        }
                    }
                }
                _ => match scan(event_fd) {
                    Ok((v, _)) => Ok(v),
                    Err(e) => {
                        warn!("fanotify fd scan error for {}: {}", path_str, e);
                        Err(EventFailure::ScanError)
                    }
                },
            };

        let verdict = match verdict_result {
            Ok(v) => v,
            Err(failure) => {
                // Fail closed in enforcing modes; see module policy.
                let decision = match failure_decision(policy.mode, failure) {
                    FailureDecision::Deny => libc::FAN_DENY,
                    FailureDecision::Allow => libc::FAN_ALLOW,
                };
                return EvalOutcome {
                    decision,
                    threat: None,
                    failure: Some(failure),
                };
            }
        };

        // Policy exclusions by hash are re-checked against the cached
        // verdict's SHA-256 under current policy.
        if policy.excluded_hashes.contains(&verdict.sha256) {
            return allow;
        }

        if Self::verdict_denies(
            verdict.risk_score,
            &verdict.rule_ids,
            policy.auto_quarantine_threshold,
        ) {
            let action = if policy.mode == SecurityMode::Audit {
                "AuditObservedWouldBlock"
            } else if is_exec {
                "KernelExecutionBlocked"
            } else {
                "KernelFileAccessBlocked"
            };
            warn!(
                "fanotify BLOCKED (exec={}): {} (pid: {}, risk: {}, threat: {:?})",
                is_exec, path_str, event_pid, verdict.risk_score, verdict.threat_name
            );
            let title = if is_exec {
                format!(
                    "Execution Blocked: {}",
                    verdict.threat_name.as_deref().unwrap_or("Malicious Binary")
                )
            } else {
                format!(
                    "File Access Blocked: {}",
                    verdict.threat_name.as_deref().unwrap_or("Malicious File")
                )
            };
            let category = if is_exec {
                EventCategory::Process
            } else {
                EventCategory::File
            };
            let event = SecurityEvent {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                category,
                severity: verdict.severity,
                title,
                description: format!(
                    "Kernel fanotify blocked PID {} from {} file {}",
                    event_pid,
                    if is_exec { "executing" } else { "opening" },
                    path_str
                ),
                target: path_str.clone(),
                risk_score: verdict.risk_score,
                action_taken: action.to_string(),
                rule_ids: verdict.rule_ids.clone(),
                metadata: serde_json::json!({
                    "pid": event_pid,
                    "sha256": verdict.sha256,
                    "threat_name": verdict.threat_name,
                    "is_exec": is_exec,
                    "mask": event_mask,
                }),
            };
            let alert = ThreatAlert {
                id: Uuid::new_v4(),
                event_id: event.id,
                timestamp: event.timestamp,
                severity: verdict.severity,
                title: event.title.clone(),
                explanation: verdict.summary.clone(),
                target: path_str,
                risk_score: verdict.risk_score,
                status: AlertStatus::Open,
                recommended_action: if is_exec {
                    "Execution was blocked in kernel. Terminate invoking process and quarantine payload."
                        .to_string()
                } else {
                    "Access was blocked in kernel. Quarantine file and review endpoint logs."
                        .to_string()
                },
            };
            EvalOutcome {
                // Audit records the would-block verdict but allows.
                decision: if policy.mode == SecurityMode::Audit {
                    libc::FAN_ALLOW
                } else {
                    libc::FAN_DENY
                },
                threat: Some((event, alert)),
                failure: None,
            }
        } else {
            allow
        }
    }

    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_event<F>(
        event_fd: i32,
        event_pid: i32,
        self_pid: i32,
        event_mask: u64,
        vault_dir: &Path,
        policy: &PolicyConfig,
        rules: &RuleEngine,
        on_threat: &F,
    ) -> u32
    where
        F: Fn(SecurityEvent, ThreatAlert),
    {
        let outcome = Self::evaluate_internal(
            event_fd,
            event_pid,
            self_pid,
            event_mask,
            vault_dir,
            policy,
            rules,
            None,
            Instant::now() + FanotifyMonitorConfig::default().scan_timeout,
        );
        if let Some((event, alert)) = outcome.threat {
            on_threat(event, alert);
        }
        outcome.decision
    }

    /// Graceful stop: signal the reader via the wake pipe, join it
    /// (pending events are answered by shutdown policy inside the
    /// reader before it exits), and only then close the fanotify fd.
    /// The fd is never closed under a thread polling/reading it, and
    /// response writes are serialized against the close, so there is
    /// no fd-reuse race. Idempotent; safe to call from Drop and from
    /// a threat callback running on a worker/reader thread.
    pub fn stop(&self) {
        let already_stopped = {
            let mut shared = self.shared_write();
            let was = shared.stopped;
            shared.stopped = true;
            was
        };
        if already_stopped {
            return;
        }
        self.is_running.store(false, Ordering::SeqCst);

        #[cfg(target_os = "linux")]
        if let Some(inner) = &self.inner {
            if !inner.wake_closed.load(Ordering::SeqCst) {
                let byte = [1u8; 1];
                unsafe {
                    libc::write(
                        inner.wake_w,
                        byte.as_ptr() as *const libc::c_void,
                        byte.len(),
                    );
                }
            }
            let reader_handle = inner
                .reader
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            let reader_id = *inner.reader_id.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(handle) = reader_handle {
                if reader_id == Some(std::thread::current().id()) {
                    // Called from the reader itself: it will exit the
                    // loop, answer pending events, and the fd close
                    // below is guarded against in-flight responses.
                    drop(handle);
                } else {
                    let _ = handle.join();
                }
            }
            inner.close_fanotify_fd();
            inner.close_wake_pipe();
        }

        // Preserve a fatal Failed terminal state; otherwise Stopped.
        if self.health() != FanotifyMonitorHealth::Failed {
            self.set_health(FanotifyMonitorHealth::Stopped, None);
        } else {
            let reason = self.health_reason();
            Self::mirror_global(FanotifyMonitorHealth::Failed, reason);
        }
        info!("fanotify permission monitor stopped");
    }

    pub fn new_mock(health: FanotifyMonitorHealth, is_running: bool) -> Self {
        Self::new_mock_with_mounts(health, is_running, vec!["/".to_string()], Vec::new())
    }

    pub fn new_mock_with_mounts(
        health: FanotifyMonitorHealth,
        is_running: bool,
        monitored_mounts: Vec<String>,
        unmonitored_mounts: Vec<String>,
    ) -> Self {
        let health_reason = unmonitored_mounts_reason(&unmonitored_mounts);
        let mut shared = MonitorShared::new();
        shared.health = health;
        shared.reason = health_reason;
        shared.monitored_mounts = monitored_mounts;
        shared.unmonitored_mounts = unmonitored_mounts;
        shared.started_once = is_running;
        Self {
            shared: Arc::new(RwLock::new(shared)),
            is_running: Arc::new(AtomicBool::new(is_running)),
            owner: true,
            #[cfg(target_os = "linux")]
            inner: None,
        }
    }
}

impl Drop for FanotifyPermissionMonitor {
    fn drop(&mut self) {
        if self.owner {
            self.stop();
        }
    }
}

#[cfg(test)]
mod mount_selection_tests {
    use super::*;

    fn selected_mountpoints(content: &str) -> Vec<String> {
        parse_mount_selection(content)
            .selected
            .iter()
            .map(|e| e.mountpoint.clone())
            .collect()
    }

    fn excluded_mountpoints(content: &str) -> Vec<String> {
        parse_mount_selection(content)
            .excluded
            .iter()
            .map(|e| e.mountpoint.clone())
            .collect()
    }

    #[test]
    fn separate_home_boot_and_usb_mounts_are_selected() {
        let mounts = "\
/dev/sda2 / ext4 rw,relatime 0 0
/dev/sda3 /home ext4 rw,relatime 0 0
/dev/sda1 /boot vfat rw,relatime 0 0
/dev/sdb1 /media/user/USB exfat rw,nosuid,nodev 0 0
/dev/sdc1 /run/media/user/BACKUP ntfs3 rw,nosuid,nodev 0 0
proc /proc proc rw,nosuid,nodev,noexec 0 0
";
        assert_eq!(
            selected_mountpoints(mounts),
            vec![
                "/",
                "/boot",
                "/home",
                "/media/user/USB",
                "/run/media/user/BACKUP"
            ]
        );
        assert_eq!(excluded_mountpoints(mounts), vec!["/proc"]);
    }

    #[test]
    fn pseudo_filesystems_are_excluded() {
        let mounts = "\
/dev/sda2 / ext4 rw 0 0
proc /proc proc rw 0 0
sysfs /sys sysfs rw 0 0
devtmpfs /dev devtmpfs rw 0 0
devpts /dev/pts devpts rw 0 0
cgroup2 /sys/fs/cgroup cgroup2 rw 0 0
securityfs /sys/kernel/security securityfs rw 0 0
debugfs /sys/kernel/debug debugfs rw 0 0
tracefs /sys/kernel/tracing tracefs rw 0 0
configfs /sys/kernel/config configfs rw 0 0
fusectl /sys/fs/fuse/connections fusectl rw 0 0
mqueue /dev/mqueue mqueue rw 0 0
hugetlbfs /dev/hugepages hugetlbfs rw 0 0
autofs /proc/sys/fs/binfmt_misc autofs rw 0 0
binfmt_misc /proc/sys/fs/binfmt_misc binfmt_misc rw 0 0
rpc_pipefs /run/rpc_pipefs rpc_pipefs rw 0 0
nsfs /run/netns nsfs rw 0 0
bpf /sys/fs/bpf bpf rw 0 0
pstore /sys/fs/pstore pstore rw 0 0
efivarfs /sys/firmware/efi/efivars efivarfs rw 0 0
";
        assert_eq!(selected_mountpoints(mounts), vec!["/"]);
        // 19 pseudo entries, but autofs/binfmt_misc share a mountpoint and
        // the stacked-mount dedupe keeps only the topmost.
        assert_eq!(excluded_mountpoints(mounts).len(), 18);
    }

    #[test]
    fn tmpfs_staging_dirs_selected_system_runtime_tmpfs_excluded() {
        let mounts = "\
/dev/sda2 / ext4 rw 0 0
tmpfs /tmp tmpfs rw,nosuid,nodev,noexec 0 0
tmpfs /var/tmp tmpfs rw,nosuid,nodev 0 0
tmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0
tmpfs /run/user/1000 tmpfs rw,nosuid,nodev 0 0
tmpfs /home tmpfs rw,nosuid,nodev 0 0
tmpfs /run tmpfs rw,nosuid,nodev 0 0
tmpfs /run/credentials/systemd-journald.service tmpfs ro 0 0
tmpfs /run/lock tmpfs rw 0 0
tmpfs /var/lock tmpfs rw 0 0
tmpfs /sys/fs/cgroup/unified tmpfs rw 0 0
";
        assert_eq!(
            selected_mountpoints(mounts),
            vec![
                "/",
                "/dev/shm",
                "/home",
                "/run/user/1000",
                "/tmp",
                "/var/tmp"
            ]
        );
        assert_eq!(
            excluded_mountpoints(mounts),
            vec![
                "/run",
                "/run/credentials/systemd-journald.service",
                "/run/lock",
                "/sys/fs/cgroup/unified",
                "/var/lock"
            ]
        );
    }

    #[test]
    fn escaped_spaces_and_tabs_in_mountpoints_are_decoded() {
        let mounts = "\
/dev/sda2 / ext4 rw 0 0
/dev/sdb1 /media/user/My\\040Drive vfat rw 0 0
/dev/sdc1 /mnt/with\\011tab ext4 rw 0 0
";
        assert_eq!(
            selected_mountpoints(mounts),
            vec!["/", "/media/user/My Drive", "/mnt/with\ttab"]
        );
    }

    #[test]
    fn stacked_mountpoint_keeps_topmost_and_bind_mounts_all_kept() {
        let mounts = "\
/dev/sda2 / ext4 rw 0 0
/dev/sda3 /home ext4 rw 0 0
tmpfs /home tmpfs rw 0 0
/dev/sda4 /data ext4 rw 0 0
/dev/sda4 /home/user/data ext4 rw 0 0
";
        let selection = parse_mount_selection(mounts);
        let home: Vec<&MountEntry> = selection
            .selected
            .iter()
            .filter(|e| e.mountpoint == "/home")
            .collect();
        assert_eq!(home.len(), 1, "stacked /home must be marked once");
        assert_eq!(home[0].fstype, "tmpfs", "topmost mount wins");
        // Bind mount: same source at two mountpoints, both need a mark.
        assert!(selection.selected.iter().any(|e| e.mountpoint == "/data"));
        assert!(selection
            .selected
            .iter()
            .any(|e| e.mountpoint == "/home/user/data"));
    }

    #[test]
    fn root_only_and_malformed_lines() {
        let mounts = "\
overlay / overlay rw 0 0
garbage
proc /proc proc rw 0 0
";
        assert_eq!(selected_mountpoints(mounts), vec!["/"]);
        assert_eq!(excluded_mountpoints(mounts), vec!["/proc"]);
    }

    #[test]
    fn unmonitored_reason_names_the_gap() {
        assert!(unmonitored_mounts_reason(&[]).is_none());
        let reason =
            unmonitored_mounts_reason(&["/home (ext4): fanotify_mark failed: EPERM".to_string()])
                .expect("reason for unmarked mount");
        assert!(reason.contains("/home"));
        assert!(reason.contains("execute unblocked"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn allowlisted_system_paths_carve_out_user_exec_locations() {
        use std::path::Path;
        let allow = FanotifyPermissionMonitor::is_allowlisted_system_path;
        assert!(allow(Path::new("/proc/self/status")));
        assert!(allow(Path::new("/sys/kernel/debug")));
        assert!(allow(Path::new("/dev/null")));
        assert!(allow(Path::new("/run/dbus/system_bus_socket")));
        // Marked, user-writable exec locations must be evaluated.
        assert!(!allow(Path::new("/dev/shm/payload")));
        assert!(!allow(Path::new("/run/user/1000/payload")));
        assert!(!allow(Path::new("/run/media/user/USB/payload")));
        assert!(!allow(Path::new("/tmp/payload")));
        // Component-wise: a sibling prefix is not under /run.
        assert!(!allow(Path::new("/run-evil/payload")));
    }
}

/// Unit/simulation tests for the pure reliability primitives. These do
/// not touch the kernel; privileged runtime evidence lives in
/// `tests/fanotify_tests.rs` and CI's privileged job.
#[cfg(test)]
mod reliability_unit_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    const MOUNTINFO_BASE: &str = "\
36 35 8:2 / / ext4 rw,relatime shared:1 - ext4 /dev/sda2 rw
37 36 8:3 / /home ext4 rw,relatime shared:2 - ext4 /dev/sda3 rw
38 36 0:22 / /proc proc rw,nosuid,nodev,noexec - proc proc rw
39 36 0:44 / /tmp tmpfs rw,nosuid,nodev - tmpfs tmpfs rw
";

    fn selected(content: &str) -> Vec<String> {
        parse_mountinfo_selection(content)
            .selected
            .iter()
            .map(|e| e.mountpoint.clone())
            .collect()
    }

    #[test]
    fn verdict_denies_certain_signatures_and_threshold_only() {
        // Entropy/heuristic-only match below threshold must not deny
        // (whole-system marking would break legitimate system files).
        assert!(!FanotifyPermissionMonitor::verdict_denies(
            45,
            &["KL-HEUR-ENTROPY".to_string()],
            85
        ));
        assert!(!FanotifyPermissionMonitor::verdict_denies(
            60,
            &["KL-ELF-WX-SEGMENT".to_string()],
            85
        ));
        // Certain signatures deny regardless of score.
        assert!(FanotifyPermissionMonitor::verdict_denies(
            10,
            &["KL-SIG-EICAR".to_string()],
            85
        ));
        assert!(FanotifyPermissionMonitor::verdict_denies(
            10,
            &["KL-HASH-EICAR-Standard-AV-Test-File".to_string()],
            85
        ));
        // Aggregate risk at threshold denies.
        assert!(FanotifyPermissionMonitor::verdict_denies(85, &[], 85));
        assert!(!FanotifyPermissionMonitor::verdict_denies(0, &[], 85));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn directory_open_perm_is_allowed_not_scan_error_denied() {
        // Regression: under whole-system marking every directory open
        // previously hit scan-error -> FAN_DENY in Protection mode.
        let dir = std::env::temp_dir();
        let file = std::fs::File::open(&dir).expect("open temp dir");
        use std::os::unix::io::AsRawFd;
        let policy = PolicyConfig {
            mode: SecurityMode::Protection,
            ..Default::default()
        };
        let rules = RuleEngine::builtin();
        let decision = FanotifyPermissionMonitor::evaluate_event(
            file.as_raw_fd(),
            999_999,
            1,
            libc::FAN_OPEN_PERM,
            Path::new("/nonexistent-vault"),
            &policy,
            &rules,
            &|_e, _a| panic!("directory open must not raise a threat"),
        );
        assert_eq!(decision, libc::FAN_ALLOW);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn open_perm_gating_scans_executable_content_only() {
        use std::io::Write;
        use std::os::unix::io::AsRawFd;
        let dir = std::env::temp_dir().join(format!("kl-gate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let data = dir.join("notes.txt");
        std::fs::File::create(&data)
            .unwrap()
            .write_all(b"plain data, not executable content at all")
            .unwrap();
        let f = std::fs::File::open(&data).unwrap();
        assert!(!FanotifyPermissionMonitor::open_perm_warrants_scan(
            f.as_raw_fd(),
            0o100644,
            &data
        ));
        // Exec bit warrants scan regardless of content/extension.
        assert!(FanotifyPermissionMonitor::open_perm_warrants_scan(
            f.as_raw_fd(),
            0o100755,
            &data
        ));
        // ELF magic warrants scan even without exec bit.
        let elf = dir.join("payload.dat");
        std::fs::File::create(&elf)
            .unwrap()
            .write_all(b"\x7fELF\x02\x01\x01\x00rest")
            .unwrap();
        let f = std::fs::File::open(&elf).unwrap();
        assert!(FanotifyPermissionMonitor::open_perm_warrants_scan(
            f.as_raw_fd(),
            0o100644,
            &elf
        ));
        // Script extension warrants scan.
        assert!(FanotifyPermissionMonitor::open_perm_warrants_scan(
            f.as_raw_fd(),
            0o100644,
            Path::new("/tmp/run.sh")
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mountinfo_parsing_optional_fields_escapes_and_identity() {
        let content = "\
36 35 8:2 / / ext4 rw,relatime shared:1 master:2 - ext4 /dev/sda2 rw
40 36 8:17 / /media/user/My\\040Drive vfat rw,nosuid - vfat /dev/sdb1 rw
41 36 8:3 /sub\\011dir /bind ext4 rw - ext4 /dev/sda3 rw
garbage line
42 36 0:44 / /tmp tmpfs rw - tmpfs tmpfs rw
";
        let entries = parse_mountinfo(content);
        assert_eq!(entries.len(), 4, "malformed line skipped, rest parsed");
        let usb = entries
            .iter()
            .find(|e| e.mountpoint.contains("My"))
            .unwrap();
        assert_eq!(usb.mountpoint, "/media/user/My Drive");
        assert_eq!(usb.dev.as_deref(), Some("8:17"));
        assert_eq!(usb.mount_id, Some(40));
        let bind = entries.iter().find(|e| e.mountpoint == "/bind").unwrap();
        assert_eq!(bind.root.as_deref(), Some("/sub\tdir"));
        assert_eq!(
            selected(content),
            vec!["/", "/bind", "/media/user/My Drive", "/tmp"]
        );
    }

    #[test]
    fn mountinfo_diff_hotplug_unmount_remount_duplicate() {
        let base = parse_mountinfo_selection(MOUNTINFO_BASE).selected;
        // Identical re-read: everything unchanged, nothing re-marked.
        let diff = diff_selected_mounts(&base, &base.clone());
        assert!(diff.added.is_empty() && diff.removed.is_empty());
        assert_eq!(diff.unchanged.len(), base.len());

        // Hot-plug: USB mount appears after startup.
        let with_usb = format!(
            "{MOUNTINFO_BASE}50 36 8:33 / /media/user/USB exfat rw,nosuid - exfat /dev/sdc1 rw\n"
        );
        let new = parse_mountinfo_selection(&with_usb).selected;
        let diff = diff_selected_mounts(&base, &new);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].mountpoint, "/media/user/USB");
        assert!(diff.removed.is_empty());

        // Unmount: /home disappears.
        let without_home = MOUNTINFO_BASE.replace(
            "37 36 8:3 / /home ext4 rw,relatime shared:2 - ext4 /dev/sda3 rw\n",
            "",
        );
        let new = parse_mountinfo_selection(&without_home).selected;
        let diff = diff_selected_mounts(&base, &new);
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.removed[0].mountpoint, "/home");
        assert!(diff.added.is_empty());

        // Remount: different filesystem stacked on /home. Old identity
        // removed, new identity added — the old mark must not be
        // treated as covering the new mount.
        let remounted = MOUNTINFO_BASE.replace(
            "37 36 8:3 / /home ext4 rw,relatime shared:2 - ext4 /dev/sda3 rw",
            "37 36 0:99 / /home tmpfs rw - tmpfs tmpfs rw",
        );
        let new = parse_mountinfo_selection(&remounted).selected;
        let diff = diff_selected_mounts(&base, &new);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].fstype, "tmpfs");
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.removed[0].fstype, "ext4");
    }

    #[test]
    fn failure_policy_fail_closed_enforcing_allow_audit() {
        for failure in [
            EventFailure::ScanError,
            EventFailure::ScanTimeout,
            EventFailure::QueueOverflow,
            EventFailure::WorkerPanic,
            EventFailure::MalformedEvent,
            EventFailure::Shutdown,
        ] {
            assert_eq!(
                failure_decision(SecurityMode::Protection, failure),
                FailureDecision::Deny,
                "Protection must fail closed on {failure:?}"
            );
            assert_eq!(
                failure_decision(SecurityMode::Strict, failure),
                FailureDecision::Deny
            );
            assert_eq!(
                failure_decision(SecurityMode::Audit, failure),
                FailureDecision::Allow
            );
        }
    }

    fn header(event_len: u32, vers: u8, mask: u64, fd: i32, pid: i32) -> [u8; 24] {
        let mut h = [0u8; 24];
        h[0..4].copy_from_slice(&event_len.to_le_bytes());
        h[4] = vers;
        h[6..8].copy_from_slice(&24u16.to_le_bytes());
        h[8..16].copy_from_slice(&mask.to_le_bytes());
        h[16..20].copy_from_slice(&fd.to_le_bytes());
        h[20..24].copy_from_slice(&pid.to_le_bytes());
        h
    }

    #[test]
    fn malformed_event_does_not_abandon_following_events() {
        let mut buf = Vec::new();
        // Malformed: event_len too small.
        buf.extend_from_slice(&header(8, 3, 0x2, 10, 111));
        // Well-formed permission event after it: must still be parsed
        // (and therefore answered by the caller).
        buf.extend_from_slice(&header(24, 3, 0x2, 11, 222));
        // Overflow event.
        buf.extend_from_slice(&header(24, 3, FAN_Q_OVERFLOW_MASK, -1, 0));
        // Bad version with a bogus fd: fd must not be trusted.
        buf.extend_from_slice(&header(24, 99, 0x2, 12, 333));
        let events = parse_event_buffer(&buf);
        assert_eq!(events.len(), 4);
        assert!(matches!(
            events[0],
            ParsedEvent::Malformed {
                pending_fd: None,
                ..
            }
        ));
        assert_eq!(
            events[1],
            ParsedEvent::Permission {
                fd: 11,
                pid: 222,
                mask: 0x2
            }
        );
        assert_eq!(events[2], ParsedEvent::QueueOverflow);
        assert!(matches!(
            events[3],
            ParsedEvent::Malformed {
                pending_fd: None,
                ..
            }
        ));
    }

    #[test]
    fn truncated_event_reports_pending_fd_for_failure_response() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&header(24, 3, 0x2, 20, 111));
        // Claims 64 bytes but buffer ends: header complete, fd may be a
        // real pending event and must be answered, not abandoned.
        buf.extend_from_slice(&header(64, 3, 0x2, 21, 222));
        let events = parse_event_buffer(&buf);
        assert_eq!(events.len(), 2);
        assert!(matches!(
            events[1],
            ParsedEvent::Malformed {
                pending_fd: Some(21),
                ..
            }
        ));
    }

    fn key(ino: u64, ctime: i64) -> FileIdentityKey {
        FileIdentityKey {
            dev: 8,
            ino,
            size: 100,
            mtime_sec: 1000,
            mtime_nsec: 0,
            ctime_sec: ctime,
            ctime_nsec: 0,
            path: "/tmp/payload".to_string(),
        }
    }

    fn verdict(risk: u32) -> ScanVerdict {
        ScanVerdict {
            risk_score: risk,
            is_suspicious: risk >= 45,
            sha256: "abc".to_string(),
            threat_name: None,
            severity: Severity::Info,
            summary: "test".to_string(),
            rule_ids: Vec::new(),
        }
    }

    #[test]
    fn cache_hit_and_replacement_invalidation() {
        let cache = VerdictCache::new(4, Duration::from_secs(60));
        let scans = AtomicUsize::new(0);
        let deadline = Instant::now() + Duration::from_secs(5);
        let out = cache.get_or_scan(&key(1, 10), deadline, || {
            scans.fetch_add(1, Ordering::SeqCst);
            Ok((verdict(0), true))
        });
        assert!(matches!(out, CacheOutcome::Scanned(_)));
        // Same identity: hit, no rescan.
        let out = cache.get_or_scan(&key(1, 10), deadline, || {
            scans.fetch_add(1, Ordering::SeqCst);
            Ok((verdict(90), true))
        });
        assert!(matches!(out, CacheOutcome::Verdict(v) if v.risk_score == 0));
        // Same path, replaced file (new inode): must rescan.
        let out = cache.get_or_scan(&key(2, 10), deadline, || {
            scans.fetch_add(1, Ordering::SeqCst);
            Ok((verdict(90), true))
        });
        assert!(matches!(out, CacheOutcome::Scanned(v) if v.risk_score == 90));
        // Same inode modified in place (ctime changed, mtime/size
        // forged back): must rescan.
        let out = cache.get_or_scan(&key(1, 11), deadline, || {
            scans.fetch_add(1, Ordering::SeqCst);
            Ok((verdict(90), true))
        });
        assert!(matches!(out, CacheOutcome::Scanned(v) if v.risk_score == 90));
        assert_eq!(scans.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn cache_bounded_ttl_errors_and_panics_not_cached() {
        let cache = VerdictCache::new(2, Duration::from_millis(30));
        let deadline = Instant::now() + Duration::from_secs(5);
        for ino in 1..=3 {
            cache.get_or_scan(&key(ino, 10), deadline, || Ok((verdict(0), true)));
        }
        assert_eq!(cache.len(), 2, "capacity bound enforced");
        std::thread::sleep(Duration::from_millis(40));
        let scans = AtomicUsize::new(0);
        cache.get_or_scan(&key(3, 10), deadline, || {
            scans.fetch_add(1, Ordering::SeqCst);
            Ok((verdict(0), true))
        });
        assert_eq!(scans.load(Ordering::SeqCst), 1, "expired entry rescanned");

        let out = cache.get_or_scan(&key(9, 10), deadline, || Err("boom".to_string()));
        assert!(matches!(out, CacheOutcome::ScanFailed(_)));
        let out = cache.get_or_scan(&key(9, 10), deadline, || -> Result<_, String> {
            panic!("scan panic")
        });
        assert!(matches!(out, CacheOutcome::ScanFailed(_)));
        // Key not stuck in-flight after error/panic.
        let out = cache.get_or_scan(&key(9, 10), deadline, || Ok((verdict(0), true)));
        assert!(matches!(out, CacheOutcome::Scanned(_)));
        // Non-cacheable verdicts are returned but not stored.
        let out = cache.get_or_scan(&key(10, 10), deadline, || Ok((verdict(0), false)));
        assert!(matches!(out, CacheOutcome::Scanned(_)));
        let scans2 = AtomicUsize::new(0);
        cache.get_or_scan(&key(10, 10), deadline, || {
            scans2.fetch_add(1, Ordering::SeqCst);
            Ok((verdict(0), false))
        });
        assert_eq!(scans2.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn cache_coalesces_inflight_and_times_out_waiters() {
        let cache = Arc::new(VerdictCache::new(4, Duration::from_secs(60)));
        let scans = Arc::new(AtomicUsize::new(0));
        let owner = {
            let cache = cache.clone();
            let scans = scans.clone();
            std::thread::spawn(move || {
                cache.get_or_scan(&key(1, 10), Instant::now() + Duration::from_secs(5), || {
                    scans.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(300));
                    Ok((verdict(7), true))
                })
            })
        };
        std::thread::sleep(Duration::from_millis(50));
        // Waiter with a short deadline times out (caller denies in
        // enforcing modes) instead of blocking past its deadline.
        let out = cache.get_or_scan(
            &key(1, 10),
            Instant::now() + Duration::from_millis(50),
            || Ok((verdict(99), true)),
        );
        assert_eq!(out, CacheOutcome::Timeout);
        // Waiter with enough time coalesces onto the owner's scan.
        let out = cache.get_or_scan(&key(1, 10), Instant::now() + Duration::from_secs(5), || {
            Ok((verdict(99), true))
        });
        assert!(matches!(out, CacheOutcome::Verdict(v) if v.risk_score == 7));
        assert!(matches!(owner.join().unwrap(), CacheOutcome::Scanned(_)));
        assert_eq!(scans.load(Ordering::SeqCst), 1, "one scan for three opens");
    }
}

/// Simulation tests for coverage health transitions (no kernel):
/// Degraded while any selected mount is unmarked, recovery to Running
/// when coverage is restored, overflow Degraded until resync.
#[cfg(test)]
mod coverage_transition_tests {
    use super::*;

    fn entry(mountpoint: &str, dev: &str) -> MountEntry {
        MountEntry {
            source: "tmpfs".to_string(),
            mountpoint: mountpoint.to_string(),
            fstype: "tmpfs".to_string(),
            options: String::new(),
            mount_id: None,
            dev: Some(dev.to_string()),
            root: Some("/".to_string()),
        }
    }

    #[test]
    fn degraded_while_unmarked_recovers_when_coverage_restored() {
        let mut shared = MonitorShared::new();
        shared.whole_system = true;
        shared.started_once = true;
        let root = entry("/", "8:2");
        let usb = entry("/media/user/USB", "8:33");
        shared.marked.insert(root.identity(), root);
        shared.sync_mount_lists();
        shared.refresh(true);
        assert_eq!(shared.health, FanotifyMonitorHealth::Running);

        // Hot-plugged mount appears but cannot be marked yet.
        shared.unmarked.insert(
            usb.identity(),
            (usb.clone(), "fanotify_mark failed: EPERM".into()),
        );
        shared.sync_mount_lists();
        shared.refresh(true);
        assert_eq!(shared.health, FanotifyMonitorHealth::Degraded);
        assert!(shared
            .reason
            .as_deref()
            .unwrap()
            .contains("/media/user/USB"));

        // Mark succeeds on reconcile retry: back to Running.
        shared.unmarked.remove(&usb.identity());
        shared.marked.insert(usb.identity(), usb.clone());
        shared.sync_mount_lists();
        shared.refresh(true);
        assert_eq!(shared.health, FanotifyMonitorHealth::Running);
        assert!(shared.reason.is_none());

        // Unmount removes tracking; still Running with full coverage
        // of what remains.
        shared.marked.remove(&usb.identity());
        shared.sync_mount_lists();
        shared.refresh(true);
        assert_eq!(shared.health, FanotifyMonitorHealth::Running);
        assert_eq!(shared.monitored_mounts.len(), 1);
    }

    #[test]
    fn overflow_degraded_until_resync_then_recovers() {
        let mut shared = MonitorShared::new();
        shared.whole_system = true;
        shared.started_once = true;
        let root = entry("/", "8:2");
        shared.marked.insert(root.identity(), root);
        shared.sync_mount_lists();
        shared.refresh(true);
        assert_eq!(shared.health, FanotifyMonitorHealth::Running);

        shared.overflow_count += 1;
        shared.overflow_pending_resync = true;
        shared.refresh(true);
        assert_eq!(shared.health, FanotifyMonitorHealth::Degraded);
        assert!(shared.reason.as_deref().unwrap().contains("overflow"));

        // Successful resync (marks re-verified) recovers without
        // restart; the overflow stays counted.
        shared.overflow_pending_resync = false;
        shared.refresh(true);
        assert_eq!(shared.health, FanotifyMonitorHealth::Running);
        assert_eq!(shared.overflow_count, 1);
    }

    #[test]
    fn transient_and_exec_unsupported_degrade_never_running() {
        let mut shared = MonitorShared::new();
        shared.whole_system = true;
        shared.started_once = true;
        shared.transient_degraded = Some("queue overflow policy".into());
        shared.refresh(true);
        assert_eq!(shared.health, FanotifyMonitorHealth::Degraded);
        shared.transient_degraded = None;
        shared.exec_supported = false;
        shared.refresh(true);
        assert_eq!(shared.health, FanotifyMonitorHealth::Degraded);
        // Not running + full coverage = Initialized, not Running.
        shared.exec_supported = true;
        shared.refresh(false);
        assert_eq!(shared.health, FanotifyMonitorHealth::Initialized);
    }

    #[test]
    fn mock_stop_is_idempotent_and_terminal() {
        let monitor = FanotifyPermissionMonitor::new_mock(FanotifyMonitorHealth::Running, true);
        monitor.stop();
        assert_eq!(monitor.health(), FanotifyMonitorHealth::Stopped);
        assert!(!monitor.is_running());
        monitor.stop();
        assert_eq!(monitor.health(), FanotifyMonitorHealth::Stopped);
    }
}
