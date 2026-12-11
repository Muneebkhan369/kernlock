use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityMode {
    /// Observe, analyze, and alert without blocking or altering system state.
    #[default]
    Audit,
    /// Block or quarantine high-confidence threats when OS enforcement is available;
    /// safely fall back to Audit when enforcement is unsupported.
    Protection,
    /// Aggressive policy enforcement, strict path/binary restrictions, and immediate quarantine.
    Strict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventCategory {
    Process,
    File,
    Command,
    Persistence,
    Config,
    Quarantine,
    System,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMatch {
    pub rule_id: String,
    pub rule_name: String,
    pub severity: Severity,
    pub score: u32,
    pub category: EventCategory,
    pub explanation: String,
    pub evidence: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub category: EventCategory,
    pub severity: Severity,
    pub title: String,
    pub description: String,
    pub target: String,
    pub risk_score: u32,
    pub action_taken: String,
    pub rule_ids: Vec<String>,
    pub metadata: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatAlert {
    pub id: Uuid,
    pub event_id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub severity: Severity,
    pub title: String,
    pub explanation: String,
    pub target: String,
    pub risk_score: u32,
    pub status: AlertStatus,
    pub recommended_action: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertStatus {
    Open,
    Acknowledged,
    Quarantined,
    Resolved,
    FalsePositive,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub name: String,
    pub exe_path: String,
    pub cmdline: String,
    pub cwd: String,
    pub exe_deleted: bool,
    pub risk_score: u32,
    pub risk_flags: Vec<String>,
    pub matches: Vec<RuleMatch>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistenceEntry {
    pub id: String,
    pub source_type: String,
    pub location: String,
    pub name: String,
    pub command_or_target: String,
    pub enabled: bool,
    pub risk_score: u32,
    pub matches: Vec<RuleMatch>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionConfidence {
    Low,
    Medium,
    High,
    Certain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanMode {
    Quick,
    Full,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Queued,
    Running,
    Completed,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgress {
    pub scan_id: Uuid,
    pub mode: ScanMode,
    pub status: ScanStatus,
    pub current_path: String,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub threats_found: usize,
    pub errors_count: usize,
    pub is_complete: bool,
    pub is_cancelled: bool,
    pub started_at: DateTime<Utc>,
    pub elapsed_seconds: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanJobSummary {
    pub id: Uuid,
    pub mode: ScanMode,
    pub status: ScanStatus,
    pub started_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub threats_found: usize,
    pub errors_count: usize,
    pub target_paths: Vec<String>,
    pub threats: Vec<FileScanResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatRecord {
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub threat_name: String,
    pub path: String,
    pub sha256: String,
    pub severity: Severity,
    pub confidence: DetectionConfidence,
    pub risk_score: u32,
    pub action_taken: String,
    pub quarantine_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileScanResult {
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub file_type: String,
    pub entropy: f64,
    pub risk_score: u32,
    pub severity: Severity,
    pub confidence: DetectionConfidence,
    pub is_suspicious: bool,
    pub threat_name: Option<String>,
    pub excluded: bool,
    pub matches: Vec<RuleMatch>,
    pub summary: String,
    pub scanned_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandAnalysisResult {
    pub input_preview: String,
    pub risk_score: u32,
    pub severity: Severity,
    pub is_suspicious: bool,
    pub matches: Vec<RuleMatch>,
    pub summary: String,
    pub analyzed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub mode: SecurityMode,
    pub auto_quarantine_threshold: u32,
    pub watch_paths: Vec<String>,
    pub excluded_paths: Vec<String>,
    pub excluded_hashes: Vec<String>,
    pub excluded_processes: Vec<String>,
    pub max_scan_file_size_mb: u64,
    pub updated_at: DateTime<Utc>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            mode: SecurityMode::Audit,
            auto_quarantine_threshold: 85,
            watch_paths: Vec::new(),
            excluded_paths: Vec::new(),
            excluded_hashes: Vec::new(),
            excluded_processes: Vec::new(),
            max_scan_file_size_mb: 100,
            updated_at: Utc::now(),
        }
    }
}

impl PolicyConfig {
    /// Component-boundary exclusion: `/tmp` excludes `/tmp/x` but NOT
    /// `/tmp-evil` (the previous naive `starts_with` prefix match did,
    /// so an attacker could escape exclusion — or, worse, a legitimate
    /// exclusion silently covered unrelated paths).
    pub fn is_path_excluded<P: AsRef<std::path::Path>>(&self, path: P) -> bool {
        let p = path.as_ref().to_string_lossy();
        self.excluded_paths.iter().any(|excl| {
            if excl.is_empty() {
                return false;
            }
            let excl = excl.trim_end_matches('/');
            p.as_ref() == excl || p.starts_with(&format!("{excl}/"))
        })
    }

    /// Server-side policy validation. The frontend clamps these values,
    /// but a direct authenticated API call could previously set a
    /// threshold of 0 (quarantine everything) or >100 (never
    /// auto-quarantine in Protection/Strict mode), a 0/huge scan cap,
    /// relative watch/excluded paths, or malformed hashes — silently
    /// neutering protection. Rejected here before anything is saved.
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=100).contains(&self.auto_quarantine_threshold) {
            return Err(format!(
                "invalid policy: auto_quarantine_threshold must be 1..=100, got {}",
                self.auto_quarantine_threshold
            ));
        }
        if !(1..=1024).contains(&self.max_scan_file_size_mb) {
            return Err(format!(
                "invalid policy: max_scan_file_size_mb must be 1..=1024, got {}",
                self.max_scan_file_size_mb
            ));
        }
        for p in self.watch_paths.iter().chain(self.excluded_paths.iter()) {
            if p.is_empty() || !std::path::Path::new(p).is_absolute() {
                return Err(format!(
                    "invalid policy: watch/excluded paths must be absolute, got {p:?}"
                ));
            }
        }
        for h in &self.excluded_hashes {
            if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(
                    "invalid policy: excluded_hashes must be 64-char hex SHA-256 values"
                        .to_string(),
                );
            }
        }
        if self.excluded_processes.iter().any(|p| p.is_empty()) {
            return Err(
                "invalid policy: excluded_processes must not contain empty entries".to_string(),
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityStatus {
    pub name: String,
    pub supported: bool,
    pub enforcement_available: bool,
    pub active_mode: String,
    pub details: String,
}

/// Structured provider health: protection state must be derived from
/// real native-provider evidence, never from daemon/binary presence or
/// a probe connection alone. Fields are optional per platform; absent
/// means not proven, not assumed good.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct ProviderHealth {
    pub provider: String,
    pub state: String,
    pub reason: Option<String>,
    pub checked_at: Option<DateTime<Utc>>,
    pub last_event_at: Option<DateTime<Utc>>,
    pub last_verdict: Option<String>,
    #[serde(default)]
    pub monitored_mounts: Vec<String>,
    #[serde(default)]
    pub unmonitored_mounts: Vec<String>,
    pub overflow_count: Option<u64>,
    pub worker_count: Option<usize>,
    pub driver_loaded: Option<bool>,
    pub authorized_connection: Option<bool>,
    pub strict_acked: Option<bool>,
    pub activation_state: Option<String>,
    pub entitlement_available: Option<bool>,
    pub heartbeat_age_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlatformRuntimeStatus {
    pub protection_state: String,
    pub monitor_health: String,
    pub state_reason: Option<String>,
    pub platform_name: String,
    pub enforcement_mechanism: String,
    #[serde(default)]
    pub provider_health: ProviderHealth,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformCapabilities {
    pub os: String,
    pub arch: String,
    pub hostname: String,
    pub is_privileged: bool,
    pub kernel_blocking_available: bool,
    pub auto_quarantine_available: bool,
    pub active_mode: SecurityMode,
    pub fallback_reason: Option<String>,
    pub capabilities: Vec<CapabilityStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub id: Uuid,
    pub original_path: String,
    pub vault_path: String,
    pub sha256: String,
    pub original_mode: u32,
    pub size_bytes: u64,
    pub reason: String,
    pub quarantined_at: DateTime<Utc>,
    pub restored_at: Option<DateTime<Utc>>,
    pub status: QuarantineStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineStatus {
    Quarantined,
    Restoring,
    Restored,
    Deleting,
    Deleted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityReport {
    pub generated_at: DateTime<Utc>,
    pub host_os: String,
    pub hostname: String,
    pub security_mode: SecurityMode,
    pub total_events: usize,
    pub open_alerts: usize,
    pub critical_alerts: usize,
    pub quarantined_files: usize,
    pub suspicious_processes: Option<usize>,
    pub suspicious_persistence: Option<usize>,
    pub top_alerts: Vec<ThreatAlert>,
    pub capabilities: PlatformCapabilities,
    pub recommendations: Vec<String>,
}
