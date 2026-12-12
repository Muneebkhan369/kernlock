use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use tracing::info;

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
        SecurityMode, ThreatAlert,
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

/// One entry from `/proc/mounts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub source: String,
    pub mountpoint: String,
    pub fstype: String,
    pub options: String,
}

impl MountEntry {
    pub fn describe(&self) -> String {
        format!("{} ({})", self.mountpoint, self.fstype)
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

/// Pure `/proc/mounts` parser + mount selection, split out for unit tests.
///
/// - Stacked mounts on one mountpoint: only the topmost (last) entry is
///   kept, because marking the path marks the topmost mount.
/// - Bind mounts (same source, several mountpoints) are all kept:
///   `FAN_MARK_MOUNT` marks are per-mount, so each mountpoint needs its
///   own mark or binaries reached through the other path bypass checks.
pub fn parse_mount_selection(content: &str) -> MountSelection {
    let mut entries: Vec<MountEntry> = Vec::new();
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let entry = MountEntry {
            source: unescape_mount_field(parts[0]),
            mountpoint: unescape_mount_field(parts[1]),
            fstype: parts[2].to_string(),
            options: parts.get(3).copied().unwrap_or_default().to_string(),
        };
        entries.retain(|e| e.mountpoint != entry.mountpoint);
        entries.push(entry);
    }

    let mut selection = MountSelection::default();
    for entry in entries {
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
        let mut selection = match fs::read_to_string("/proc/mounts") {
            Ok(content) => parse_mount_selection(&content),
            Err(_) => MountSelection::default(),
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
                // Fail-closed in Strict mode, fail-open in Protection mode
                if policy.mode == SecurityMode::Strict {
                    libc::FAN_DENY
                } else {
                    libc::FAN_ALLOW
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
