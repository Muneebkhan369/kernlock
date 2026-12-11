use crate::{hostname_string, PlatformError, PlatformSecurityProvider};
use kernlock_core::analyzer::analyze_file_bytes;
use kernlock_core::models::{
    CapabilityStatus, FileScanResult, PersistenceEntry, PlatformCapabilities,
    PlatformRuntimeStatus, PolicyConfig, ProcessInfo, SecurityMode,
};
use kernlock_core::rules::RuleEngine;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::sync::Arc;

/// Apple Endpoint Security Framework (ESF) Event Types
pub const ES_EVENT_TYPE_AUTH_EXEC: u32 = 0;
pub const ES_EVENT_TYPE_AUTH_OPEN: u32 = 1;
pub const ES_EVENT_TYPE_NOTIFY_FORK: u32 = 2;
pub const ES_EVENT_TYPE_NOTIFY_EXIT: u32 = 3;

/// Apple Endpoint Security Auth Decision Results
pub const ES_AUTH_RESULT_ALLOW: u32 = 0;
pub const ES_AUTH_RESULT_DENY: u32 = 1;

/// Apple `es_new_client_result_t` Return Codes
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum EsNewClientResult {
    Success = 0,
    ErrNotPermitted = 1,  // Missing Full Disk Access or System Extension approval
    ErrNotPrivileged = 2, // Must run as root / root privilege required
    ErrNotEntitled = 3,   // Missing com.apple.developer.endpoint-security.client entitlement
    ErrInvalidArgument = 4,
    ErrInternal = 5,
    ErrTooManyClients = 6,
}

/// Process Details extracted during ES_EVENT_TYPE_AUTH_EXEC
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EsProcessInfo {
    pub pid: i32,
    pub ppid: i32,
    pub uid: u32,
    pub gid: u32,
    pub executable_path: String,
    pub cdhash: Option<String>,
    pub team_id: Option<String>,
    pub signing_id: Option<String>,
    pub is_platform_binary: bool,
}

/// Incoming Auth Exec event to be evaluated
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EsAuthExecEvent {
    pub message_id: u64,
    pub target_executable: String,
    pub arguments: Vec<String>,
    pub process: EsProcessInfo,
    pub deadline_seconds: u64,
}

/// Auth response verdict sent back via `es_respond_auth_result`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EsAuthResponse {
    pub message_id: u64,
    pub result: u32, // ES_AUTH_RESULT_ALLOW or ES_AUTH_RESULT_DENY
    pub cache: bool,
    pub reason: String,
}

/// Bundle identifier of the Endpoint Security system extension. Must
/// match the dext `Info.plist`, the Xcode project, and the Swift host
/// constant (`host/SystemExtensionManager.swift`); enforced by
/// `extension/macos/scripts/check-macos-plists.py`.
pub const EXTENSION_BUNDLE_ID: &str = "com.kernlock.security.dext";

/// Heartbeat protocol spoken by `extension/macos/main.c`. A heartbeat
/// claiming `active` without the current protocol version, a
/// `subscribed` subscription state, and an extension version is
/// downgraded to `Degraded` — never trusted as `Active`.
pub const HEARTBEAT_PROTOCOL_VERSION: u64 = 1;
/// Heartbeats arrive every 5 s; older than this the client is `Failed`.
pub const HEARTBEAT_STALE_SECS: u64 = 15;
/// No ES event for this long while claiming `active` means the
/// subscription may be silently stale (AUTH_OPEN normally fires
/// constantly on a used Mac): report `Degraded`, never `Active`.
/// "No event yet" (`None`) is not stale — a freshly started client on
/// an idle machine legitimately has no events.
pub const LAST_EVENT_STALE_SECS: u64 = 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EndpointSecurityStatus {
    NotInstalled,
    AwaitingApproval,
    NotEntitled,
    NotPermitted,
    /// Client is alive but enforcement is unproven or impaired:
    /// unsubscribed, stale last-event, old heartbeat protocol, or
    /// still starting. Must never be reported as protection Active.
    Degraded,
    Active,
    Failed,
}

/// One heartbeat frame from the native ES client (main.c), as parsed
/// and type-validated by the daemon. Optional fields are `None` when
/// the client did not send them (e.g. an old client); validation
/// decides what that means instead of defaulting to healthy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeHeartbeat {
    pub client: String,
    pub pid: i32,
    /// Raw status string: active / awaiting_approval / not_permitted /
    /// not_entitled / degraded / failed.
    pub status: String,
    /// subscribed / unsubscribed / failed / starting, if reported.
    pub subscription_state: Option<String>,
    /// Seconds since the last ES event, `None` if no event yet or
    /// not reported.
    pub last_event_age_secs: Option<u64>,
    pub extension_version: Option<String>,
    pub protocol_version: Option<u64>,
    /// Last startup/subscription/socket error reported by the client.
    pub error: Option<String>,
}

impl NativeHeartbeat {
    pub fn new(client: &str, pid: i32, status: &str) -> Self {
        Self {
            client: client.to_string(),
            pid,
            status: status.to_string(),
            subscription_state: None,
            last_event_age_secs: None,
            extension_version: None,
            protocol_version: None,
            error: None,
        }
    }
}

/// Pure heartbeat validation: map a reported heartbeat to the status
/// the daemon may actually claim. Returns `Err` for frames that must
/// be rejected outright (unknown status, wrong client, bad pid,
/// unsupported protocol, malformed fields); downgrades unproven
/// `active` claims to `Degraded` with the reason in the second element.
pub fn validate_heartbeat(
    heartbeat: &NativeHeartbeat,
) -> Result<(EndpointSecurityStatus, Option<String>), &'static str> {
    if heartbeat.client != "endpoint_security" {
        return Err("unknown heartbeat client");
    }
    if heartbeat.pid <= 0 {
        return Err("heartbeat pid must be positive");
    }
    if let Some(version) = heartbeat.protocol_version {
        if version != HEARTBEAT_PROTOCOL_VERSION {
            return Err("unsupported heartbeat protocol version");
        }
    }
    if let Some(state) = heartbeat.subscription_state.as_deref() {
        if !matches!(state, "subscribed" | "unsubscribed" | "failed" | "starting") {
            return Err("unknown subscription_state");
        }
    }
    if let Some(version) = heartbeat.extension_version.as_deref() {
        if version.is_empty() || version.len() > 64 {
            return Err("invalid extension_version");
        }
    }
    if let Some(age) = heartbeat.last_event_age_secs {
        if age > 7 * 24 * 3600 {
            return Err("implausible last_event_age_secs");
        }
    }

    let reported = match heartbeat.status.as_str() {
        "active" => EndpointSecurityStatus::Active,
        "awaiting_approval" => EndpointSecurityStatus::AwaitingApproval,
        "not_permitted" => EndpointSecurityStatus::NotPermitted,
        "not_entitled" => EndpointSecurityStatus::NotEntitled,
        "degraded" | "starting" => EndpointSecurityStatus::Degraded,
        "failed" => EndpointSecurityStatus::Failed,
        _ => return Err("unknown heartbeat status"),
    };

    if reported != EndpointSecurityStatus::Active {
        return Ok((reported, heartbeat.error.clone()));
    }
    // `active` is a claim of enforcement; require the evidence.
    if heartbeat.protocol_version != Some(HEARTBEAT_PROTOCOL_VERSION) {
        return Ok((
            EndpointSecurityStatus::Degraded,
            Some("active heartbeat without current protocol_version; enforcement unproven".into()),
        ));
    }
    if heartbeat.subscription_state.as_deref() != Some("subscribed") {
        return Ok((
            EndpointSecurityStatus::Degraded,
            Some(format!(
                "ES client not subscribed (subscription_state={}); not enforcing",
                heartbeat
                    .subscription_state
                    .as_deref()
                    .unwrap_or("unreported")
            )),
        ));
    }
    if heartbeat.extension_version.is_none() {
        return Ok((
            EndpointSecurityStatus::Degraded,
            Some("active heartbeat without extension_version; enforcement unproven".into()),
        ));
    }
    if let Some(age) = heartbeat.last_event_age_secs {
        if age > LAST_EVENT_STALE_SECS {
            return Ok((
                EndpointSecurityStatus::Degraded,
                Some(format!(
                    "no Endpoint Security event for {age}s; subscription may be stale"
                )),
            ));
        }
    }
    Ok((EndpointSecurityStatus::Active, None))
}

/// Effective status given heartbeat age: an `Active` claim whose
/// heartbeat has stopped is `Failed`, and a `Degraded` claim that goes
/// silent is `Failed` too. Never promotes anything.
pub fn effective_status(
    status: EndpointSecurityStatus,
    heartbeat_age_secs: Option<u64>,
) -> EndpointSecurityStatus {
    match (status, heartbeat_age_secs) {
        (EndpointSecurityStatus::Active | EndpointSecurityStatus::Degraded, Some(age))
            if age > HEARTBEAT_STALE_SECS =>
        {
            EndpointSecurityStatus::Failed
        }
        (status, _) => status,
    }
}

/// Strictly parse a daemon verdict frame (the C client implements the
/// same rules; this is the testable reference). Substring matches
/// inside other fields, duplicate keys, trailing garbage, unknown
/// verdicts/modes, and message-id mismatches are all rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonVerdict {
    pub block: bool,
    pub mode: Option<String>,
    pub message_id: Option<u64>,
}

pub fn parse_daemon_verdict(
    frame: &str,
    expected_message_id: Option<u64>,
) -> Option<DaemonVerdict> {
    let value: serde_json::Value = serde_json::from_str(frame.trim()).ok()?;
    let obj = value.as_object()?;
    // serde_json silently keeps the last duplicate key; reject frames
    // where a security-relevant key appears more than once.
    for key in ["verdict", "mode", "message_id"] {
        if frame.matches(&format!("\"{key}\"")).count() > 1 {
            return None;
        }
    }
    let block = match obj.get("verdict")?.as_str()? {
        "block" | "deny" => true,
        "allow" => false,
        _ => return None,
    };
    let mode = match obj.get("mode") {
        None => None,
        Some(v) => match v.as_str()? {
            m @ ("audit" | "protection" | "strict") => Some(m.to_string()),
            _ => return None,
        },
    };
    let message_id = match obj.get("message_id") {
        None => None,
        Some(v) => Some(v.as_u64()?),
    };
    if let Some(expected) = expected_message_id {
        if message_id != Some(expected) {
            return None;
        }
    }
    Some(DaemonVerdict {
        block,
        mode,
        message_id,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeClientHealth {
    pub is_alive: bool,
    pub last_heartbeat_timestamp: u64,
    pub pid: Option<i32>,
    pub status: EndpointSecurityStatus,
    #[serde(default)]
    pub subscription_state: Option<String>,
    /// Age of the last ES event as reported at heartbeat time.
    #[serde(default)]
    pub last_event_age_secs: Option<u64>,
    #[serde(default)]
    pub extension_version: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
    /// Why an `active` claim was downgraded, when it was.
    #[serde(default)]
    pub degraded_reason: Option<String>,
}

impl Default for NativeClientHealth {
    fn default() -> Self {
        Self {
            is_alive: false,
            last_heartbeat_timestamp: 0,
            pid: None,
            status: EndpointSecurityStatus::NotInstalled,
            subscription_state: None,
            last_event_age_secs: None,
            extension_version: None,
            last_error: None,
            degraded_reason: None,
        }
    }
}

impl NativeClientHealth {
    /// Last-event age *now*: reported age plus time since that
    /// heartbeat arrived, so a client that stops heartbeating cannot
    /// keep a fresh-looking last-event age.
    pub fn current_last_event_age_secs(&self, now: u64) -> Option<u64> {
        self.last_event_age_secs
            .map(|age| age.saturating_add(now.saturating_sub(self.last_heartbeat_timestamp)))
    }
}

#[derive(Debug, Clone)]
pub struct EndpointSecurityClient {
    health: Arc<std::sync::RwLock<NativeClientHealth>>,
}

impl EndpointSecurityClient {
    pub fn new() -> Self {
        Self {
            health: Arc::new(std::sync::RwLock::new(NativeClientHealth::default())),
        }
    }

    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// Legacy heartbeat without subscription/version evidence. An
    /// `Active` claim through this path is downgraded to `Degraded`:
    /// enforcement is unproven without the detailed fields.
    pub fn record_native_heartbeat(&self, pid: i32, status: EndpointSecurityStatus) {
        let status_str = match status {
            EndpointSecurityStatus::Active => "active",
            EndpointSecurityStatus::AwaitingApproval => "awaiting_approval",
            EndpointSecurityStatus::NotPermitted => "not_permitted",
            EndpointSecurityStatus::NotEntitled => "not_entitled",
            EndpointSecurityStatus::Degraded => "degraded",
            EndpointSecurityStatus::Failed | EndpointSecurityStatus::NotInstalled => "failed",
        };
        let _ = self.record_heartbeat_detailed(&NativeHeartbeat::new(
            "endpoint_security",
            pid,
            status_str,
        ));
    }

    /// Validate and record a detailed heartbeat. Returns the effective
    /// status actually recorded, or `Err` if the frame was rejected
    /// (previous health is left untouched on rejection).
    pub fn record_heartbeat_detailed(
        &self,
        heartbeat: &NativeHeartbeat,
    ) -> Result<EndpointSecurityStatus, &'static str> {
        let (status, degraded_reason) = validate_heartbeat(heartbeat)?;
        if let Ok(mut guard) = self.health.write() {
            guard.is_alive = matches!(
                status,
                EndpointSecurityStatus::Active | EndpointSecurityStatus::Degraded
            );
            guard.pid = Some(heartbeat.pid);
            guard.status = status;
            guard.last_heartbeat_timestamp = Self::now_secs();
            guard.subscription_state = heartbeat.subscription_state.clone();
            guard.last_event_age_secs = heartbeat.last_event_age_secs;
            guard.extension_version = heartbeat.extension_version.clone();
            guard.last_error = heartbeat.error.clone();
            guard.degraded_reason = degraded_reason;
        }
        Ok(status)
    }

    /// Snapshot with heartbeat expiry applied: stale Active/Degraded
    /// becomes Failed, and last-event age is aged to now. A stale
    /// last-event age on an Active client downgrades it to Degraded.
    pub fn health_snapshot(&self) -> NativeClientHealth {
        let now = Self::now_secs();
        if let Ok(mut guard) = self.health.write() {
            let age = if guard.last_heartbeat_timestamp > 0 {
                Some(now.saturating_sub(guard.last_heartbeat_timestamp))
            } else {
                None
            };
            let effective = effective_status(guard.status, age);
            if effective != guard.status {
                guard.status = effective;
                guard.is_alive = false;
                guard.degraded_reason = Some(format!(
                    "heartbeat stale (>{HEARTBEAT_STALE_SECS}s); ES client presumed dead"
                ));
            } else if guard.status == EndpointSecurityStatus::Active {
                if let Some(event_age) = guard.current_last_event_age_secs(now) {
                    if event_age > LAST_EVENT_STALE_SECS {
                        guard.status = EndpointSecurityStatus::Degraded;
                        guard.degraded_reason = Some(format!(
                            "no Endpoint Security event for {event_age}s; subscription may be stale"
                        ));
                    }
                }
            }
            guard.clone()
        } else {
            NativeClientHealth {
                status: EndpointSecurityStatus::Failed,
                ..NativeClientHealth::default()
            }
        }
    }

    /// Probe whether ESF client is authorized and actively enforcing with heartbeat expiry
    pub fn probe_status(&self) -> EndpointSecurityStatus {
        self.health_snapshot().status
    }

    pub fn is_active(&self) -> bool {
        self.probe_status() == EndpointSecurityStatus::Active
    }

    /// Pre-execution evaluation callback with fail-open (Protection) vs fail-closed (Strict) policy
    pub fn evaluate_auth_exec(
        &self,
        event: &EsAuthExecEvent,
        mode: SecurityMode,
        is_threat: bool,
    ) -> EsAuthResponse {
        let (result, cache) = match (mode, is_threat) {
            (SecurityMode::Audit, _) => (ES_AUTH_RESULT_ALLOW, false),
            (SecurityMode::Protection, true) => (ES_AUTH_RESULT_DENY, false),
            (SecurityMode::Protection, false) => (ES_AUTH_RESULT_ALLOW, true),
            (SecurityMode::Strict, true) => (ES_AUTH_RESULT_DENY, false),
            (SecurityMode::Strict, false) => (ES_AUTH_RESULT_ALLOW, true),
        };

        EsAuthResponse {
            message_id: event.message_id,
            result,
            cache,
            reason: if is_threat {
                "Threat detected by KernLock detection rules".to_string()
            } else {
                "Clean executable verified".to_string()
            },
        }
    }
}

impl Default for EndpointSecurityClient {
    fn default() -> Self {
        Self::new()
    }
}

pub struct MacOsSecurityProvider {
    es_client: EndpointSecurityClient,
}

impl MacOsSecurityProvider {
    pub fn new() -> Self {
        Self {
            es_client: EndpointSecurityClient::new(),
        }
    }

    pub fn es_client(&self) -> &EndpointSecurityClient {
        &self.es_client
    }
}

impl Default for MacOsSecurityProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl PlatformSecurityProvider for MacOsSecurityProvider {
    fn probe_capabilities(&self, requested_mode: SecurityMode) -> PlatformCapabilities {
        let health = self.es_client.health_snapshot();
        let es_status = health.status;
        let es_active = es_status == EndpointSecurityStatus::Active;

        let capabilities = vec![
            CapabilityStatus {
                name: "Apple Endpoint Security Framework (ESF)".to_string(),
                supported: es_active,
                enforcement_available: es_active,
                active_mode: if es_active {
                    format!("Active ({:?})", requested_mode)
                } else {
                    "Unavailable (Requires macOS System Extension approval, entitlement & Full Disk Access)"
                        .to_string()
                },
                details: format!(
                    "ES_EVENT_TYPE_AUTH_EXEC pre-execution blocking. Status: {:?}. Subscription: {}. Last ES event age: {}. Extension version: {}.{}",
                    es_status,
                    health.subscription_state.as_deref().unwrap_or("unreported"),
                    health
                        .last_event_age_secs
                        .map(|age| format!("{age}s"))
                        .unwrap_or_else(|| "none yet/unreported".to_string()),
                    health.extension_version.as_deref().unwrap_or("unreported"),
                    health
                        .degraded_reason
                        .as_deref()
                        .map(|reason| format!(" Degraded: {reason}"))
                        .unwrap_or_default(),
                ),
            },
            CapabilityStatus {
                name: "Process Execution Interception (AUTH_EXEC)".to_string(),
                supported: es_active,
                enforcement_available: es_active,
                active_mode: if es_active {
                    "Active (Synchronous ES callback)".to_string()
                } else {
                    "Unavailable (EndpointSecurity client not initialized)".to_string()
                },
                details: "Apple EndpointSecurity AUTH_EXEC callback intercepts binary launch attempts and delivers allow/deny verdicts."
                    .to_string(),
            },
            CapabilityStatus {
                name: "Full Disk Access (FDA) Permission".to_string(),
                supported: false,
                enforcement_available: false,
                active_mode: "Unknown (not queried; heartbeat does not prove FDA)".to_string(),
                details: "Endpoint Security clients require Full Disk Access granted in macOS System Settings -> Privacy & Security."
                    .to_string(),
            },
            CapabilityStatus {
                name: "Process & LaunchAgents/LaunchDaemons Telemetry".to_string(),
                supported: false,
                enforcement_available: false,
                active_mode: "Unsupported (Native macOS provider not yet implemented)".to_string(),
                details: "macOS process inspection and plist startup scanning are planned for Phase 3."
                    .to_string(),
            },
        ];

        let kernel_blocking = es_active;
        let active_mode = if kernel_blocking {
            requested_mode
        } else {
            SecurityMode::Audit
        };

        let fallback_reason = if !kernel_blocking {
            Some(format!(
                "macOS Endpoint Security (ESF) System Extension is not active or missing Full Disk Access; execution blocking unavailable (requested {:?}); operating in static-scan Audit mode.",
                requested_mode
            ))
        } else {
            None
        };

        PlatformCapabilities {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            hostname: hostname_string(),
            is_privileged: false,
            kernel_blocking_available: kernel_blocking,
            auto_quarantine_available: kernel_blocking,
            active_mode,
            fallback_reason,
            capabilities,
        }
    }

    fn runtime_enforcement_status(&self, requested_mode: SecurityMode) -> PlatformRuntimeStatus {
        let health = self.es_client.health_snapshot();
        let es_status = health.status;
        let last_event = health
            .last_event_age_secs
            .map(|age| format!("last ES event {age}s ago"))
            .unwrap_or_else(|| "no ES event yet".to_string());
        let (protection_state, monitor_health, state_reason) = match es_status {
            EndpointSecurityStatus::NotInstalled => (
                "Unavailable".to_string(),
                "Unavailable".to_string(),
                Some("Apple EndpointSecurity System Extension is not installed.".to_string()),
            ),
            EndpointSecurityStatus::AwaitingApproval => (
                "Degraded".to_string(),
                "Standby".to_string(),
                Some("System Extension awaiting user approval in System Settings -> Privacy & Security.".to_string()),
            ),
            EndpointSecurityStatus::NotPermitted => (
                "Unavailable".to_string(),
                "Failed".to_string(),
                Some("Missing Full Disk Access (FDA) permission in System Settings.".to_string()),
            ),
            EndpointSecurityStatus::NotEntitled => (
                "Unavailable".to_string(),
                "Failed".to_string(),
                Some("Missing com.apple.developer.endpoint-security.client entitlement.".to_string()),
            ),
            EndpointSecurityStatus::Failed => (
                "Failed".to_string(),
                "Failed".to_string(),
                Some(format!(
                    "Endpoint Security client crashed, disconnected, or heartbeat expired. {}{}",
                    health
                        .last_error
                        .as_deref()
                        .map(|e| format!("Last error: {e}. "))
                        .unwrap_or_default(),
                    last_event
                )),
            ),
            EndpointSecurityStatus::Degraded => (
                "Degraded".to_string(),
                "Degraded".to_string(),
                Some(format!(
                    "Endpoint Security client alive but not proven enforcing: {} ({last_event}).",
                    health
                        .degraded_reason
                        .clone()
                        .or_else(|| health.last_error.clone())
                        .unwrap_or_else(|| "subscription unproven".to_string())
                )),
            ),
            EndpointSecurityStatus::Active => {
                if requested_mode == SecurityMode::Audit {
                    (
                        "Degraded".to_string(),
                        "Running".to_string(),
                        Some(format!("EndpointSecurity client subscribed; Audit mode active (observing without blocking); {last_event}.")),
                    )
                } else {
                    (
                        "Active".to_string(),
                        "Running".to_string(),
                        Some(format!(
                            "Apple EndpointSecurity client subscribed and enforcing pre-execution AUTH_EXEC verdicts (extension {}, {last_event}).",
                            health.extension_version.as_deref().unwrap_or("unknown")
                        )),
                    )
                }
            }
        };

        PlatformRuntimeStatus {
            provider_health: kernlock_core::ProviderHealth {
                provider: "macos_endpoint_security".to_string(),
                state: protection_state.clone(),
                reason: state_reason.clone(),
                checked_at: Some(chrono::Utc::now()),
                activation_state: Some("unknown_not_queried".to_string()),
                entitlement_available: None,
                heartbeat_age_secs: if health.last_heartbeat_timestamp > 0 {
                    Some(
                        EndpointSecurityClient::now_secs()
                            .saturating_sub(health.last_heartbeat_timestamp),
                    )
                } else {
                    None
                },
                ..Default::default()
            },
            protection_state,
            monitor_health,
            state_reason,
            platform_name: "macOS".to_string(),
            enforcement_mechanism: "endpoint_security".to_string(),
        }
    }

    fn record_heartbeat(&self, client: &str, pid: i32, status: &str) {
        // Legacy path: no subscription/version evidence, so an
        // "active" claim is downgraded to Degraded by validation.
        let _ = self
            .es_client
            .record_heartbeat_detailed(&NativeHeartbeat::new(client, pid, status));
    }

    fn record_heartbeat_detailed(&self, heartbeat: &NativeHeartbeat) -> Result<(), &'static str> {
        self.es_client.record_heartbeat_detailed(heartbeat)?;
        Ok(())
    }

    fn list_processes(
        &self,
        _rules: &RuleEngine,
        _policy: &PolicyConfig,
    ) -> Result<Vec<ProcessInfo>, PlatformError> {
        Err(PlatformError::Unsupported(
            "macOS process enumeration is not yet implemented (Phase 3)".to_string(),
        ))
    }

    fn scan_persistence(
        &self,
        _rules: &RuleEngine,
    ) -> Result<Vec<PersistenceEntry>, PlatformError> {
        Err(PlatformError::Unsupported(
            "macOS persistence scanning is not yet implemented (Phase 3)".to_string(),
        ))
    }

    fn scan_path(
        &self,
        path: &Path,
        rules: &RuleEngine,
        policy: &PolicyConfig,
    ) -> Result<Vec<FileScanResult>, PlatformError> {
        let mut out = Vec::new();
        if path.is_file() {
            let bytes = fs::read(path)?;
            out.push(analyze_file_bytes(
                &path.to_string_lossy(),
                &bytes,
                rules,
                policy,
            ));
        }
        Ok(out)
    }
}
