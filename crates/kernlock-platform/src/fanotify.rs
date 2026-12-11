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
        scan_file_from_fd, AlertStatus, EventCategory, PolicyConfig, RuleEngine, SecurityEvent,
        ThreatAlert,
    },
    std::fs,
    std::path::PathBuf,
    std::thread,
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

#[derive(Clone)]
pub struct FanotifyPermissionMonitor {
    #[cfg(target_os = "linux")]
    fanotify_fd: i32,
    health: Arc<RwLock<FanotifyMonitorHealth>>,
    health_reason: Arc<RwLock<Option<String>>>,
    is_running: Arc<AtomicBool>,
    exec_blocking_supported: Arc<AtomicBool>,
    monitored_mounts: Arc<RwLock<Vec<String>>>,
    unmonitored_mounts: Arc<RwLock<Vec<String>>>,
    excluded_mounts: Arc<RwLock<Vec<String>>>,
}

#[cfg(target_os = "linux")]
struct MarkOutcome {
    monitored: Vec<String>,
    unmonitored: Vec<String>,
    exec_supported: bool,
}

impl FanotifyPermissionMonitor {
    pub fn is_supported() -> bool {
        Self::probe_support().supported
    }

    pub fn is_exec_blocking_available() -> bool {
        Self::probe_support().exec_blocking_available
    }

    pub fn health(&self) -> FanotifyMonitorHealth {
        self.health
            .read()
            .map(|h| *h)
            .unwrap_or(FanotifyMonitorHealth::Failed)
    }

    pub fn health_reason(&self) -> Option<String> {
        self.health_reason
            .read()
            .map(|r| r.clone())
            .unwrap_or_default()
    }

    pub fn set_health(&self, health: FanotifyMonitorHealth, reason: Option<String>) {
        if let Ok(mut h) = self.health.write() {
            *h = health;
        }
        if let Ok(mut r) = self.health_reason.write() {
            *r = reason.clone();
        }
        #[cfg(target_os = "linux")]
        {
            if let Ok(mut gh) = GLOBAL_FANOTIFY_HEALTH.write() {
                *gh = health;
            }
            if let Ok(mut gr) = GLOBAL_FANOTIFY_REASON.write() {
                *gr = reason;
            }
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

    /// Read `/proc/mounts` and select the mounts fanotify must mark.
    /// Mountpoints that are not directories (single-file bind mounts such
    /// as Docker's `/etc/hosts`) are moved to `excluded`: no binary can be
    /// executed from a file mount, and marking one would only add failure
    /// noise. Root is always present in `selected` so init attempts it
    /// even if `/proc/mounts` is unreadable or incomplete.
    #[cfg(target_os = "linux")]
    pub fn discover_mount_selection() -> MountSelection {
        // mountinfo is preferred: it carries device/root identity for
        // mark tracking and hot-plug diffing. /proc/mounts is the
        // fallback for kernels/environments without it.
        let mut selection = match fs::read_to_string("/proc/self/mountinfo") {
            Ok(content) => parse_mountinfo_selection(&content),
            Err(_) => match fs::read_to_string("/proc/mounts") {
                Ok(content) => parse_mount_selection(&content),
                Err(_) => MountSelection::default(),
            },
        };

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

    /// Mark every selected mount on `fd`. Failure to mark `/` is a hard
    /// error (preserving the previous root-only init behavior); failure on
    /// any other mount is recorded in `unmonitored` and marking continues,
    /// so one unmarkable mount does not lose coverage of the rest — but
    /// the caller must then report Degraded, never full Active.
    ///
    /// `EINVAL` on the exec mask means the kernel/filesystem lacks
    /// `FAN_OPEN_EXEC_PERM`: on `/` that downgrades the whole monitor to
    /// `FAN_OPEN_PERM`-only (`exec_supported = false`); on a single other
    /// mount it falls back to open-perm for that mount and counts it
    /// unmonitored, because execution there is not blocked.
    #[cfg(target_os = "linux")]
    fn mark_selected_mounts(fd: i32, selected: &[MountEntry]) -> Result<MarkOutcome, String> {
        let mut outcome = MarkOutcome {
            monitored: Vec::new(),
            unmonitored: Vec::new(),
            exec_supported: true,
        };
        let mut mask = libc::FAN_OPEN_PERM | FAN_OPEN_EXEC_PERM;

        for entry in selected {
            let is_root = entry.mountpoint == "/";
            match Self::mark_mount(fd, &entry.mountpoint, mask) {
                Ok(()) => outcome.monitored.push(entry.describe()),
                Err(err) if err.raw_os_error() == Some(libc::EINVAL) && outcome.exec_supported => {
                    match Self::mark_mount(fd, &entry.mountpoint, libc::FAN_OPEN_PERM) {
                        Ok(()) if is_root => {
                            outcome.exec_supported = false;
                            mask = libc::FAN_OPEN_PERM;
                            outcome.monitored.push(entry.describe());
                        }
                        Ok(()) => outcome.unmonitored.push(format!(
                            "{}: FAN_OPEN_EXEC_PERM unsupported on this mount ({}); marked FAN_OPEN_PERM only, execution there is not blocked",
                            entry.describe(),
                            err
                        )),
                        Err(fallback_err) if is_root => {
                            return Err(format!("fanotify_mark failed: {}", fallback_err));
                        }
                        Err(fallback_err) => outcome.unmonitored.push(format!(
                            "{}: fanotify_mark failed: {}",
                            entry.describe(),
                            fallback_err
                        )),
                    }
                }
                Err(err) if is_root => {
                    return Err(format!("fanotify_mark failed: {}", err));
                }
                Err(err) => outcome.unmonitored.push(format!(
                    "{}: fanotify_mark failed: {}",
                    entry.describe(),
                    err
                )),
            }
        }
        Ok(outcome)
    }

    #[cfg(target_os = "linux")]
    pub fn init() -> Result<Self, String> {
        Self::init_with_target(None)
    }

    #[cfg(target_os = "linux")]
    pub fn init_with_target(target: Option<&Path>) -> Result<Self, String> {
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

        // Explicit-target init (tests, scoped monitoring) is unchanged:
        // one inode mark on the target. Whole-system init (None) marks
        // every selected mount; previously it marked only `/`, so
        // binaries on a separate /home, /tmp or USB mount executed
        // unblocked while protection reported Active.
        let (exec_supported, monitored, unmonitored, excluded) = match target {
            Some(target_path) => {
                let mut exec_supported = true;
                let mask = libc::FAN_OPEN_PERM | FAN_OPEN_EXEC_PERM | FAN_EVENT_ON_CHILD;
                let target_path_str = target_path.to_string_lossy().to_string();
                let target_c = match std::ffi::CString::new(target_path_str.as_str()) {
                    Ok(c) => c,
                    Err(e) => {
                        unsafe { libc::close(fd) };
                        return Err(e.to_string());
                    }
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
                            unsafe { libc::close(fd) };
                            return Err(format!(
                                "fanotify_mark failed: {}",
                                std::io::Error::last_os_error()
                            ));
                        }
                    } else {
                        unsafe { libc::close(fd) };
                        return Err(format!("fanotify_mark failed: {}", err));
                    }
                }
                (
                    exec_supported,
                    vec![target_path_str],
                    Vec::new(),
                    Vec::new(),
                )
            }
            None => {
                // Coverage is the mount set at init time. A filesystem
                // mounted afterwards (e.g. USB inserted later) is not
                // marked until the monitor restarts; watching mountinfo
                // for new mounts is future work, recorded in AUDIT.md.
                let selection = Self::discover_mount_selection();
                let excluded: Vec<String> =
                    selection.excluded.iter().map(|e| e.describe()).collect();
                match Self::mark_selected_mounts(fd, &selection.selected) {
                    Ok(outcome) => (
                        outcome.exec_supported,
                        outcome.monitored,
                        outcome.unmonitored,
                        excluded,
                    ),
                    Err(e) => {
                        unsafe { libc::close(fd) };
                        return Err(e);
                    }
                }
            }
        };

        // Partial coverage (or no exec blocking) is Degraded from the
        // start, and start() must not upgrade it to Running/Active.
        let degraded_reason = Self::coverage_degraded_reason(exec_supported, &unmonitored);
        let initial_health = if degraded_reason.is_some() {
            FanotifyMonitorHealth::Degraded
        } else {
            FanotifyMonitorHealth::Initialized
        };

        info!(
            "Fanotify kernel execution blocking monitor initialized (fd: {}, exec_blocking: {}, monitored_mounts: {}, unmonitored_mounts: {})",
            fd,
            exec_supported,
            monitored.len(),
            unmonitored.len()
        );
        if let Some(reason) = &degraded_reason {
            warn!("Fanotify coverage degraded: {}", reason);
        }
        let monitor = Self {
            fanotify_fd: fd,
            health: Arc::new(RwLock::new(initial_health)),
            health_reason: Arc::new(RwLock::new(degraded_reason.clone())),
            is_running: Arc::new(AtomicBool::new(false)),
            exec_blocking_supported: Arc::new(AtomicBool::new(exec_supported)),
            monitored_mounts: Arc::new(RwLock::new(monitored)),
            unmonitored_mounts: Arc::new(RwLock::new(unmonitored)),
            excluded_mounts: Arc::new(RwLock::new(excluded)),
        };
        monitor.set_health(initial_health, degraded_reason);
        Ok(monitor)
    }

    /// Why coverage is degraded, if it is: unmarked selected mounts and/or
    /// a kernel without `FAN_OPEN_EXEC_PERM`.
    #[cfg(target_os = "linux")]
    fn coverage_degraded_reason(exec_supported: bool, unmonitored: &[String]) -> Option<String> {
        let mut reasons = Vec::new();
        if !exec_supported {
            reasons.push(
                "FAN_OPEN_EXEC_PERM unsupported; FAN_OPEN_PERM only, execution blocking unavailable"
                    .to_string(),
            );
        }
        if let Some(reason) = unmonitored_mounts_reason(unmonitored) {
            reasons.push(reason);
        }
        if reasons.is_empty() {
            None
        } else {
            Some(reasons.join("; "))
        }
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
        self.exec_blocking_supported.load(Ordering::SeqCst)
    }

    pub fn monitored_mounts(&self) -> Vec<String> {
        self.monitored_mounts
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn unmonitored_mounts(&self) -> Vec<String> {
        self.unmonitored_mounts
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn excluded_mounts(&self) -> Vec<String> {
        self.excluded_mounts
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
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
                // Partial or 0-byte write: treat as non-fatal retryable error
                retries += 1;
                std::thread::sleep(std::time::Duration::from_millis(2 * (retries as u64)));
                continue;
            }

            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                // Interrupted by signal; retry immediately
                continue;
            }

            if err.raw_os_error() == Some(libc::EAGAIN) {
                // Backoff and retry
                retries += 1;
                std::thread::sleep(std::time::Duration::from_millis(2 * (retries as u64)));
                continue;
            }

            // Fatal write error
            return Err(err);
        }

        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!(
                "Exceeded {} retries writing fanotify permission response",
                MAX_RETRIES
            ),
        ))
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
        if self.is_running.swap(true, Ordering::SeqCst) {
            return;
        }
        // Partial mount coverage (or no exec blocking) stays Degraded
        // while the loop runs: the loop enforcing on marked mounts must
        // never be reported as full Active protection.
        match Self::coverage_degraded_reason(
            self.is_exec_blocking_supported(),
            &self.unmonitored_mounts(),
        ) {
            Some(reason) => self.set_health(FanotifyMonitorHealth::Degraded, Some(reason)),
            None => self.set_health(FanotifyMonitorHealth::Running, None),
        }

        let self_monitor = self.clone();
        let is_running = self.is_running.clone();
        let fanotify_fd = self.fanotify_fd;
        let self_pid = std::process::id() as i32;

        thread::spawn(move || {
            info!("fanotify kernel permission event loop started");
            let mut buf = [0u8; 64 * 1024];

            while is_running.load(Ordering::SeqCst) {
                let mut pfd = libc::pollfd {
                    fd: fanotify_fd,
                    events: libc::POLLIN,
                    revents: 0,
                };

                let poll_res = unsafe { libc::poll(&mut pfd, 1, 50) };
                if poll_res < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    error!("Fatal fanotify poll error on fd {}: {}", fanotify_fd, err);
                    self_monitor.set_health(
                        FanotifyMonitorHealth::Failed,
                        Some(format!("Fatal poll error: {}", err)),
                    );
                    is_running.store(false, Ordering::SeqCst);
                    break;
                }

                if poll_res == 0 {
                    continue;
                }

                if (pfd.revents & (libc::POLLERR | libc::POLLNVAL | libc::POLLHUP)) != 0 {
                    error!(
                        "fanotify fd {} error poll flags: {:#x}",
                        fanotify_fd, pfd.revents
                    );
                    self_monitor.set_health(
                        FanotifyMonitorHealth::Failed,
                        Some(format!("Poll returned error flags: {:#x}", pfd.revents)),
                    );
                    is_running.store(false, Ordering::SeqCst);
                    break;
                }

                if (pfd.revents & libc::POLLIN) == 0 {
                    continue;
                }

                let n = unsafe {
                    libc::read(
                        fanotify_fd,
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                    )
                };

                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EAGAIN)
                        || err.raw_os_error() == Some(libc::EINTR)
                    {
                        continue;
                    }
                    error!("Fatal fanotify event read error: {}", err);
                    self_monitor.set_health(
                        FanotifyMonitorHealth::Failed,
                        Some(format!("Fatal read error: {}", err)),
                    );
                    is_running.store(false, Ordering::SeqCst);
                    break;
                }

                if n == 0 {
                    info!("fanotify fd was closed (EOF on read)");
                    self_monitor.set_health(
                        FanotifyMonitorHealth::Stopped,
                        Some("Fanotify file descriptor closed".to_string()),
                    );
                    is_running.store(false, Ordering::SeqCst);
                    break;
                }

                let mut offset = 0;
                while offset + std::mem::size_of::<libc::fanotify_event_metadata>() <= n as usize {
                    let metadata = unsafe {
                        &*(buf[offset..].as_ptr() as *const libc::fanotify_event_metadata)
                    };

                    // Handle event queue overflow safely without discarding subsequent buffer events
                    if (metadata.mask & libc::FAN_Q_OVERFLOW) != 0 {
                        warn!("fanotify kernel event queue overflowed: some events were dropped");
                        self_monitor.set_health(
                            FanotifyMonitorHealth::Degraded,
                            Some(
                                "Kernel event queue overflowed: some events were dropped"
                                    .to_string(),
                            ),
                        );
                        let ev_len = metadata.event_len as usize;
                        if ev_len >= std::mem::size_of::<libc::fanotify_event_metadata>() {
                            offset += ev_len;
                        } else {
                            offset += std::mem::size_of::<libc::fanotify_event_metadata>();
                        }
                        continue;
                    }

                    if metadata.event_len
                        < std::mem::size_of::<libc::fanotify_event_metadata>() as u32
                    {
                        warn!("malformed fanotify event metadata: event_len too short");
                        break;
                    }

                    let event_fd = metadata.fd;
                    let event_pid = metadata.pid;
                    let event_mask = metadata.mask;

                    if event_fd >= 0 {
                        let policy = get_policy();
                        let decision = Self::evaluate_event(
                            event_fd, event_pid, self_pid, event_mask, &vault_dir, &policy, &rules,
                            &on_threat,
                        );

                        // Deliberate permission-response write recovery policy
                        let send_res =
                            Self::send_response_with_retry(fanotify_fd, event_fd, decision);
                        if let Err(e) = send_res {
                            error!(
                                "Fatal error sending fanotify permission response for fd {} (decision {}): {}. Transitioning to Failed state.",
                                event_fd, decision, e
                            );
                            self_monitor.set_health(
                                FanotifyMonitorHealth::Failed,
                                Some(format!(
                                    "Failed to write permission response for event fd {}: {}",
                                    event_fd, e
                                )),
                            );
                            is_running.store(false, Ordering::SeqCst);
                            unsafe {
                                libc::close(event_fd);
                            }
                            break;
                        }

                        unsafe {
                            libc::close(event_fd);
                        }
                    }

                    offset += metadata.event_len as usize;
                }
            }

            info!("fanotify kernel permission event loop terminated");
        });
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
        // 1. Self-exclusion: Never block KernLock daemon itself
        if event_pid == self_pid {
            return libc::FAN_ALLOW;
        }

        // 2. Identify whether this is an execution attempt (FAN_OPEN_EXEC_PERM) vs normal open (FAN_OPEN_PERM)
        let is_exec = (event_mask & FAN_OPEN_EXEC_PERM) != 0;

        // 3. Resolve diagnostic path from /proc/self/fd/<fd>
        let fd_path = format!("/proc/self/fd/{}", event_fd);
        let real_path =
            fs::read_link(&fd_path).unwrap_or_else(|_| PathBuf::from(format!("<fd:{event_fd}>")));
        let path_str = real_path.to_string_lossy().to_string();

        // 4. Skip internal / pseudo-filesystems and quarantine vault.
        // /run/user (XDG_RUNTIME_DIR) and /run/media (removable media)
        // are NOT skipped: they are user-writable exec locations and
        // their mounts are marked, so events there must be evaluated.
        if real_path.starts_with(vault_dir) || Self::is_allowlisted_system_path(&real_path) {
            return libc::FAN_ALLOW;
        }

        // 5. Policy path exclusions
        if policy.is_path_excluded(&real_path) {
            return libc::FAN_ALLOW;
        }

        // 6. In Audit mode, observe without blocking
        if policy.mode == SecurityMode::Audit {
            return libc::FAN_ALLOW;
        }

        // 7. Scan the ACTUAL OPENED FILE OBJECT directly from event_fd (no TOCTOU path races)
        match scan_file_from_fd(event_fd, &path_str, rules, policy) {
            Ok(res) => {
                if res.is_suspicious || res.risk_score >= policy.auto_quarantine_threshold {
                    let action = if is_exec {
                        "KernelExecutionBlocked"
                    } else {
                        "KernelFileAccessBlocked"
                    };

                    warn!(
                        "fanotify BLOCKED (exec={}): {} (pid: {}, risk: {}, threat: {:?})",
                        is_exec, path_str, event_pid, res.risk_score, res.threat_name
                    );

                    let title = if is_exec {
                        format!(
                            "Execution Blocked: {}",
                            res.threat_name.as_deref().unwrap_or("Malicious Binary")
                        )
                    } else {
                        format!(
                            "File Access Blocked: {}",
                            res.threat_name.as_deref().unwrap_or("Malicious File")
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
                        severity: res.severity,
                        title,
                        description: format!(
                            "Kernel fanotify blocked PID {} from {} file {}",
                            event_pid,
                            if is_exec { "executing" } else { "opening" },
                            path_str
                        ),
                        target: path_str.clone(),
                        risk_score: res.risk_score,
                        action_taken: action.to_string(),
                        rule_ids: res.matches.iter().map(|m| m.rule_id.clone()).collect(),
                        metadata: serde_json::json!({
                            "pid": event_pid,
                            "sha256": res.sha256,
                            "threat_name": res.threat_name,
                            "is_exec": is_exec,
                            "mask": event_mask,
                        }),
                    };

                    let alert = ThreatAlert {
                        id: Uuid::new_v4(),
                        event_id: event.id,
                        timestamp: event.timestamp,
                        severity: res.severity,
                        title: event.title.clone(),
                        explanation: res.summary.clone(),
                        target: path_str,
                        risk_score: res.risk_score,
                        status: AlertStatus::Open,
                        recommended_action: if is_exec {
                            "Execution was blocked in kernel. Terminate invoking process and quarantine payload."
                                .to_string()
                        } else {
                            "Access was blocked in kernel. Quarantine file and review endpoint logs."
                                .to_string()
                        },
                    };

                    on_threat(event, alert);

                    // Block execution / open in kernel
                    libc::FAN_DENY
                } else {
                    libc::FAN_ALLOW
                }
            }
            Err(e) => {
                warn!("fanotify fd scan error for {}: {}", path_str, e);
                // Fail closed in enforcing modes (Protection and
                // Strict): a scan error must not become an execution
                // bypass. Audit returns earlier and never reaches here.
                match failure_decision(policy.mode, EventFailure::ScanError) {
                    FailureDecision::Deny => libc::FAN_DENY,
                    FailureDecision::Allow => libc::FAN_ALLOW,
                }
            }
        }
    }

    pub fn stop(&self) {
        if self.is_running.swap(false, Ordering::SeqCst) {
            self.set_health(FanotifyMonitorHealth::Stopped, None);
            #[cfg(target_os = "linux")]
            if self.fanotify_fd >= 0 {
                unsafe {
                    libc::close(self.fanotify_fd);
                }
            }
            info!("fanotify permission monitor stopped");
        }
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
        Self {
            #[cfg(target_os = "linux")]
            fanotify_fd: -1,
            health: Arc::new(RwLock::new(health)),
            health_reason: Arc::new(RwLock::new(health_reason)),
            is_running: Arc::new(AtomicBool::new(is_running)),
            exec_blocking_supported: Arc::new(AtomicBool::new(true)),
            monitored_mounts: Arc::new(RwLock::new(monitored_mounts)),
            unmonitored_mounts: Arc::new(RwLock::new(unmonitored_mounts)),
            excluded_mounts: Arc::new(RwLock::new(Vec::new())),
        }
    }
}

impl Drop for FanotifyPermissionMonitor {
    fn drop(&mut self) {
        self.stop();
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
