use crate::scanner::ScanManager;
use anyhow::Result;
use chrono::Utc;
use kernlock_core::{
    analyze_command, builtin_baseline_timestamp, AlertStatus, CommandAnalysisResult,
    DefinitionStatus, EventCategory, FileScanResult, PersistenceEntry, PlatformCapabilities,
    PolicyConfig, ProcessInfo, QuarantineRecord, RuleEngine, SecurityEvent, SecurityMode,
    SecurityReport, Severity, SignedThreatBundle, ThreatAlert, BUILTIN_BASELINE_VERSION,
    OFFICIAL_PUBLIC_KEY_HEX,
};
use kernlock_platform::{
    default_provider, fanotify::FanotifyPermissionMonitor, PlatformSecurityProvider,
};
use kernlock_quarantine::QuarantineManager;
use kernlock_storage::Storage;
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::mpsc;
use tracing::{error, info, warn};
use uuid::Uuid;

#[derive(Clone)]
pub struct KernLockEngine {
    pub rules: Arc<RuleEngine>,
    pub storage: Storage,
    pub quarantine: QuarantineManager,
    pub provider: Arc<Box<dyn PlatformSecurityProvider>>,
    pub scanner: ScanManager,
    watcher_active: Arc<Mutex<bool>>,
    fanotify_monitor: Arc<Mutex<Option<FanotifyPermissionMonitor>>>,
    definitions_status: Arc<Mutex<DefinitionStatus>>,
    trusted_keys: Arc<RwLock<HashSet<String>>>,
    update_lock: Arc<Mutex<()>>,
    data_dir: PathBuf,
    recovery_summary: Arc<Mutex<Option<String>>>,
}

impl KernLockEngine {
    pub fn init<P: AsRef<Path>>(data_dir: P) -> Result<Self> {
        let base = data_dir.as_ref();
        std::fs::create_dir_all(base)?;
        let db_path = base.join("kernlock.db");
        let vault_dir = base.join("quarantine");

        let storage = Storage::open(db_path)?;
        // P14: scans left Running/Queued by a previous process are
        // interrupted, never left appearing active after restart.
        match storage.reconcile_stale_scans() {
            Ok(0) => {}
            Ok(n) => warn!(
                "Reconciled {n} stale scan job(s) from previous daemon run as Failed/interrupted"
            ),
            Err(e) => warn!("Stale scan reconciliation failed: {e}"),
        }
        let quarantine = QuarantineManager::new(vault_dir, storage.clone())?;
        let recovery_report = quarantine.recover_on_startup()?;
        let recovery_summary = if recovery_report.is_empty() {
            None
        } else {
            Some(format!("recovered={} finalized_deletions={} finalized_restores={} stranded={} failures={} unresolved={}",
                recovery_report.recovered_to_quarantine.len(), recovery_report.finalized_deletions.len(),
                recovery_report.finalized_restores.len(), recovery_report.unverified_stranded_files.len(),
                recovery_report.recovery_failures.len(), recovery_report.unresolved_states.len()))
        };
        if !recovery_report.is_empty() {
            info!(
                "Quarantine startup recovery audit: {} recovered, {} finalized deletions, {} finalized restores, {} unverified stranded files, {} failures, {} unresolved states",
                recovery_report.recovered_to_quarantine.len(),
                recovery_report.finalized_deletions.len(),
                recovery_report.finalized_restores.len(),
                recovery_report.unverified_stranded_files.len(),
                recovery_report.recovery_failures.len(),
                recovery_report.unresolved_states.len(),
            );
        }
        let rules = Arc::new(RuleEngine::builtin());
        let provider = Arc::new(default_provider());
        let scanner = ScanManager::new(
            rules.clone(),
            storage.clone(),
            quarantine.clone(),
            provider.clone(),
        );

        let mut initial_trusted = HashSet::new();
        initial_trusted.insert(OFFICIAL_PUBLIC_KEY_HEX.to_lowercase());
        if let Ok(persisted_keys) = storage.list_trusted_keys() {
            for k in persisted_keys {
                initial_trusted.insert(k.to_lowercase());
            }
        }
        let trusted_keys = Arc::new(RwLock::new(initial_trusted));

        // Restore persisted threat definitions from database if available
        let mut initial_version = BUILTIN_BASELINE_VERSION.to_string();
        let mut initial_timestamp = builtin_baseline_timestamp();
        let mut hash_count = 5;
        let mut byte_count = 5;

        match storage.load_threat_bundle() {
            Ok(Some(persisted_bundle)) => {
                let mut is_valid = false;
                // Recover a poisoned lock instead of panicking at startup:
                // a poisoned RwLock only means a previous holder panicked;
                // the stored trusted-key set is still readable and safe to use.
                let current_trusted = trusted_keys
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                for trusted in current_trusted.iter() {
                    if persisted_bundle.verify_with_hex_key(trusted).is_ok() {
                        is_valid = true;
                        break;
                    }
                }
                drop(current_trusted);

                if is_valid {
                    // Fully validate manifest (rules, regexes, hashes, byte patterns) before activation
                    match RuleEngine::validate_manifest(&persisted_bundle.manifest) {
                        Ok(()) => {
                            let new_rules = persisted_bundle.manifest.rules;
                            let new_hashes = persisted_bundle.manifest.hash_signatures;
                            let new_bytes = persisted_bundle.manifest.byte_signatures;

                            let _rule_count = new_rules.len();
                            let h_count = new_hashes.len();
                            let b_count = new_bytes.len();

                            if let Err(e) =
                                rules.replace_definitions(new_rules, new_hashes, new_bytes)
                            {
                                warn!(
                                    "Failed to activate persisted rules: {}; retaining built-in baseline",
                                    e
                                );
                            } else {
                                info!(
                                    "Restoring persisted threat definitions v{} (timestamp {})",
                                    persisted_bundle.manifest.version,
                                    persisted_bundle.manifest.timestamp
                                );
                                initial_version = persisted_bundle.manifest.version;
                                initial_timestamp = persisted_bundle.manifest.timestamp;
                                hash_count = h_count;
                                byte_count = b_count;
                            }
                        }
                        Err(e) => {
                            warn!(
                                "Persisted threat bundle failed validation on startup: {}; retaining built-in baseline",
                                e
                            );
                        }
                    }
                } else {
                    warn!(
                        "Persisted threat bundle failed signature verification against trusted keys; retaining built-in baseline"
                    );
                }
            }
            Ok(None) => {}
            Err(e) => {
                warn!(
                    "Failed to read persisted threat definitions from storage: {}; retaining built-in baseline",
                    e
                );
            }
        }

        let definitions_status = Arc::new(Mutex::new(DefinitionStatus {
            version: initial_version,
            last_updated: initial_timestamp,
            rule_count: rules.rule_count(),
            hash_signature_count: hash_count,
            byte_signature_count: byte_count,
            official_public_key: OFFICIAL_PUBLIC_KEY_HEX.to_string(),
        }));

        Ok(Self {
            rules,
            storage,
            quarantine,
            provider,
            scanner,
            watcher_active: Arc::new(Mutex::new(false)),
            fanotify_monitor: Arc::new(Mutex::new(None)),
            definitions_status,
            trusted_keys,
            update_lock: Arc::new(Mutex::new(())),
            data_dir: base.to_path_buf(),
            recovery_summary: Arc::new(Mutex::new(recovery_summary)),
        })
    }

    pub fn add_trusted_key_hex(&self, key_hex: &str) {
        let clean = key_hex.trim().to_lowercase();
        let _ = self.storage.add_trusted_key(&clean);
        if let Ok(mut guard) = self.trusted_keys.write() {
            guard.insert(clean);
        }
    }

    pub fn capabilities(&self) -> PlatformCapabilities {
        let policy = self.storage.get_policy().unwrap_or_default();
        self.provider.probe_capabilities(policy.mode)
    }

    pub fn definition_status(&self) -> DefinitionStatus {
        let mut status = self
            .definitions_status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        status.rule_count = self.rules.rule_count();
        status
    }

    pub fn update_definitions(&self, bundle: SignedThreatBundle) -> Result<DefinitionStatus> {
        // Prevent concurrent update races
        let _lock = self
            .update_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("Update lock poisoned"))?;

        // 1. Verify bundle against explicitly pinned trusted keys ONLY
        let trusted_keys = self
            .trusted_keys
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();

        let mut verified = false;
        for trusted_key in &trusted_keys {
            if bundle.verify_with_hex_key(trusted_key).is_ok() {
                verified = true;
                break;
            }
        }

        if !verified {
            return Err(anyhow::anyhow!(
                "Cryptographic signature verification failed: bundle is not signed by any pinned trusted public key (self-supplied or unknown keys rejected)"
            ));
        }

        // 2. Anti-rollback validation: version and timestamp must strictly advance
        let current_status = self
            .definitions_status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        kernlock_core::validate_version_advance(
            &current_status.version,
            Some(current_status.last_updated),
            &bundle.manifest.version,
            bundle.manifest.timestamp,
        )
        .map_err(|e| anyhow::anyhow!("Version rollback rejected: {}", e))?;

        // 3. TRANSACTIONAL INTEGRITY: Validate and compile EVERY definition before persisting to database
        RuleEngine::validate_manifest(&bundle.manifest)
            .map_err(|e| anyhow::anyhow!("Invalid definition in signed bundle: {}", e))?;

        // 4. Persist verified bundle to database atomically BEFORE activating in-memory
        self.storage.save_threat_bundle(&bundle).map_err(|e| {
            anyhow::anyhow!("Failed to persist threat definitions to database: {}", e)
        })?;

        // 5. Atomically replace rules AND dynamic hash/byte signatures in scanner engine
        let new_rule_count = bundle.manifest.rules.len();
        let new_hash_count = bundle.manifest.hash_signatures.len();
        let new_byte_count = bundle.manifest.byte_signatures.len();

        self.rules
            .replace_definitions(
                bundle.manifest.rules,
                bundle.manifest.hash_signatures,
                bundle.manifest.byte_signatures,
            )
            .map_err(|e| {
                anyhow::anyhow!("Failed to activate validated threat definitions: {}", e)
            })?;

        // 6. Update cached status only after atomic replacement succeeds
        let mut status = self
            .definitions_status
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        status.version = bundle.manifest.version;
        status.last_updated = bundle.manifest.timestamp;
        status.rule_count = new_rule_count;
        status.hash_signature_count = new_hash_count;
        status.byte_signature_count = new_byte_count;

        let updated_status = status.clone();
        drop(status);

        self.record_system_event(
            EventCategory::Config,
            Severity::Info,
            "Threat Definitions Updated",
            &format!(
                "Threat intelligence bundle v{} applied ({} rules, {} hash signatures, {} byte signatures)",
                updated_status.version,
                updated_status.rule_count,
                updated_status.hash_signature_count,
                updated_status.byte_signature_count
            ),
            "threat_definitions",
            "updated",
        );

        Ok(updated_status)
    }

    pub fn is_watcher_active(&self) -> bool {
        *self
            .watcher_active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_fanotify_active(&self) -> bool {
        if let Ok(guard) = self.fanotify_monitor.lock() {
            guard.as_ref().map(|m| m.is_running()).unwrap_or(false)
        } else {
            false
        }
    }

    pub fn fanotify_health(&self) -> kernlock_platform::fanotify::FanotifyMonitorHealth {
        if let Ok(guard) = self.fanotify_monitor.lock() {
            guard
                .as_ref()
                .map(|m| m.health())
                .unwrap_or(kernlock_platform::fanotify::FanotifyMonitorHealth::Uninitialized)
        } else {
            kernlock_platform::fanotify::FanotifyMonitorHealth::Failed
        }
    }

    pub fn fanotify_health_reason(&self) -> Option<String> {
        if let Ok(guard) = self.fanotify_monitor.lock() {
            guard.as_ref().and_then(|m| m.health_reason())
        } else {
            None
        }
    }

    pub fn fanotify_unmonitored_mounts(&self) -> Vec<String> {
        if let Ok(guard) = self.fanotify_monitor.lock() {
            guard
                .as_ref()
                .map(|m| m.unmonitored_mounts())
                .unwrap_or_default()
        } else {
            Vec::new()
        }
    }

    pub fn inject_fanotify_monitor_for_testing(
        &self,
        monitor: kernlock_platform::fanotify::FanotifyPermissionMonitor,
    ) {
        if let Ok(mut guard) = self.fanotify_monitor.lock() {
            *guard = Some(monitor);
        }
    }

    pub fn runtime_status(&self) -> kernlock_core::PlatformRuntimeStatus {
        let policy = self.storage.get_policy().unwrap_or_default();
        let (protection_state, monitor_health, state_reason) = self.get_protection_state();
        let provider_status = self.provider.runtime_enforcement_status(policy.mode);
        let mut provider_health = provider_status.provider_health;
        provider_health.state = protection_state.clone();
        provider_health.reason = state_reason.clone();
        provider_health.checked_at = Some(chrono::Utc::now());
        if let Ok(guard) = self.fanotify_monitor.lock() {
            if let Some(m) = guard.as_ref() {
                provider_health.monitored_mounts = m.monitored_mounts();
                provider_health.unmonitored_mounts = m.unmonitored_mounts();
                provider_health.overflow_count = Some(m.overflow_count());
            }
        }
        kernlock_core::PlatformRuntimeStatus {
            protection_state,
            monitor_health,
            state_reason,
            platform_name: provider_status.platform_name,
            enforcement_mechanism: provider_status.enforcement_mechanism,
            provider_health,
        }
    }

    pub fn get_protection_state(&self) -> (String, String, Option<String>) {
        let policy = self.storage.get_policy().unwrap_or_default();
        let capabilities = self.capabilities();
        let fanotify_active = self.is_fanotify_active();
        let watcher_active = self.is_watcher_active();
        let f_health = self.fanotify_health();

        #[cfg(target_os = "linux")]
        {
            // 1. Check for fatal kernel enforcement monitor failure
            if f_health == kernlock_platform::fanotify::FanotifyMonitorHealth::Failed {
                return (
                    "Failed".to_string(),
                    "Failed".to_string(),
                    Some(
                        "Kernel execution blocking monitor encountered a fatal runtime error"
                            .to_string(),
                    ),
                );
            }

            // 2. Degraded state (queue overflow, unmarked mounts, no exec
            // blocking): MUST NEVER report Active!
            if f_health == kernlock_platform::fanotify::FanotifyMonitorHealth::Degraded {
                return (
                    "Degraded".to_string(),
                    "Degraded".to_string(),
                    Some(self.fanotify_health_reason().unwrap_or_else(|| {
                        "Kernel event queue overflowed: some events were dropped; enforcement degraded"
                            .to_string()
                    })),
                );
            }

            // 2b. Running loop but incomplete mount coverage: binaries on
            // unmarked mounts execute unblocked, so never Active even if
            // health somehow says Running.
            let unmonitored_mounts = self.fanotify_unmonitored_mounts();
            if fanotify_active && !unmonitored_mounts.is_empty() {
                return (
                    "Degraded".to_string(),
                    "Degraded".to_string(),
                    kernlock_platform::fanotify::unmonitored_mounts_reason(&unmonitored_mounts),
                );
            }

            // 3. Monitor stopped
            if f_health == kernlock_platform::fanotify::FanotifyMonitorHealth::Stopped {
                return (
                    "Degraded".to_string(),
                    "Stopped".to_string(),
                    Some("Kernel execution blocking monitor is stopped".to_string()),
                );
            }

            // 4. Kernel blocking actively running
            if fanotify_active
                && f_health == kernlock_platform::fanotify::FanotifyMonitorHealth::Running
            {
                if policy.mode == kernlock_core::SecurityMode::Audit {
                    return (
                        "Degraded".to_string(),
                        "Running".to_string(),
                        Some("Audit Mode active: observing and logging without active kernel execution blocking.".to_string()),
                    );
                } else {
                    return (
                        "Active".to_string(),
                        "Running".to_string(),
                        Some("Kernel execution blocking active and enforcing.".to_string()),
                    );
                }
            }

            // 5. Kernel blocking capability unavailable in this environment
            if !capabilities.kernel_blocking_available || !capabilities.is_privileged {
                if watcher_active {
                    return (
                        "Degraded".to_string(),
                        "Degraded".to_string(),
                        Some(
                            "Kernel blocking unavailable (requires CAP_SYS_ADMIN/root). Operating in degraded mode with user-space filesystem watcher."
                                .to_string(),
                        ),
                    );
                } else {
                    return (
                        "Unavailable".to_string(),
                        "Unavailable".to_string(),
                        capabilities.fallback_reason.clone().or_else(|| {
                            Some("Kernel execution blocking is unavailable in this environment (missing privileges/driver)".to_string())
                        }),
                    );
                }
            }

            // 6. Kernel blocking available but monitor in standby or uninitialized
            if watcher_active {
                (
                    "Degraded".to_string(),
                    "Degraded".to_string(),
                    Some(
                        "Kernel blocking monitor is standby; user-space filesystem watcher is active."
                            .to_string(),
                    ),
                )
            } else {
                let health_str = match f_health {
                    kernlock_platform::fanotify::FanotifyMonitorHealth::Uninitialized => {
                        "Uninitialized"
                    }
                    _ => "Standby",
                };
                (
                    "Degraded".to_string(),
                    health_str.to_string(),
                    Some("Protection is in standby mode.".to_string()),
                )
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            let status = self.provider.runtime_enforcement_status(policy.mode);
            (
                status.protection_state,
                status.monitor_health,
                status.state_reason,
            )
        }
    }

    pub fn start_fanotify_monitor(&self) {
        if !FanotifyPermissionMonitor::is_supported() {
            info!("fanotify is not supported on this host/environment; skipping kernel permission monitor");
            return;
        }

        match FanotifyPermissionMonitor::init() {
            Ok(monitor) => {
                let engine = self.clone();
                let vault_dir = engine.quarantine.vault_dir().to_path_buf();
                let rules = engine.rules.clone();
                let engine_for_policy = engine.clone();
                let policy_provider = Arc::new(move || engine_for_policy.enforcement_policy());

                monitor.start(vault_dir, policy_provider, rules, move |event, alert| {
                    let _ = engine.storage.insert_event(&event);
                    let _ = engine.storage.insert_alert(&alert);
                });

                if let Ok(mut guard) = self.fanotify_monitor.lock() {
                    *guard = Some(monitor);
                }
                info!("fanotify kernel permission monitor active");
            }
            Err(e) => {
                warn!("Unable to initialize fanotify permission monitor: {}", e);
            }
        }
    }

    pub fn evaluate_authorization_request(&self, path_str: &str, pid: i32, is_exec: bool) -> bool {
        let path = Path::new(path_str);
        let policy = self.enforcement_policy();
        // Audit scans and records below, but never blocks.

        // 2. Policy path exclusions
        if policy.is_path_excluded(path) {
            return false;
        }

        // 3. Scan file content directly using bounded streaming reader
        if path.is_file() {
            if let Ok(mut file) = std::fs::File::open(path) {
                if let Ok(res) = kernlock_core::analyzer::scan_stream_reader(
                    &mut file,
                    path_str,
                    &self.rules,
                    &policy,
                ) {
                    if res.is_suspicious || res.risk_score >= policy.auto_quarantine_threshold {
                        let action = if is_exec {
                            "KernelExecutionBlocked"
                        } else {
                            "KernelFileAccessBlocked"
                        };

                        let event = SecurityEvent {
                            id: Uuid::new_v4(),
                            timestamp: Utc::now(),
                            category: if is_exec {
                                EventCategory::Process
                            } else {
                                EventCategory::File
                            },
                            severity: res.severity,
                            title: format!(
                                "{} Blocked: {}",
                                if is_exec { "Execution" } else { "Access" },
                                res.threat_name.as_deref().unwrap_or("Malicious File")
                            ),
                            description: format!(
                                "Kernel authorization blocked PID {} from {} file {}",
                                pid,
                                if is_exec { "executing" } else { "opening" },
                                path_str
                            ),
                            target: path_str.to_string(),
                            risk_score: res.risk_score,
                            action_taken: action.to_string(),
                            rule_ids: res.matches.iter().map(|m| m.rule_id.clone()).collect(),
                            metadata: serde_json::json!({
                                "pid": pid,
                                "sha256": res.sha256,
                                "threat_name": res.threat_name,
                                "is_exec": is_exec,
                            }),
                        };

                        let alert = ThreatAlert {
                            id: Uuid::new_v4(),
                            event_id: event.id,
                            timestamp: event.timestamp,
                            severity: res.severity,
                            title: event.title.clone(),
                            explanation: res.summary.clone(),
                            target: path_str.to_string(),
                            risk_score: res.risk_score,
                            status: AlertStatus::Open,
                            recommended_action: if is_exec {
                                "Execution was blocked. Terminate invoking process and quarantine payload."
                                    .to_string()
                            } else {
                                "Access was blocked. Quarantine payload and inspect logs."
                                    .to_string()
                            },
                        };

                        let _ = self.storage.insert_event(&event);
                        let _ = self.storage.insert_alert(&alert);

                        // Audit observed and recorded; it never blocks.
                        return policy.mode != SecurityMode::Audit;
                    }
                } else if policy.mode == SecurityMode::Strict {
                    return true;
                }
            } else if policy.mode == SecurityMode::Strict {
                return true;
            }
        } else if policy.mode == SecurityMode::Strict {
            return true;
        }

        false // ALLOWED
    }

    #[cfg(unix)]
    pub fn start_unix_socket_server(&self, data_dir: &Path) {
        let engine = self.clone();
        let fallback_path = data_dir.join("kernlock.sock");

        tokio::spawn(async move {
            let primary_dir = Path::new("/var/run/kernlock");
            let (sock_path, used_fallback) = if std::fs::create_dir_all(primary_dir).is_ok() {
                (primary_dir.join("kernlock.sock"), false)
            } else {
                // Native clients try /var/run/kernlock first, then
                // $KERNLOCK_SOCKET_PATH, then this fallback path (see
                // extension/macos/main.c connect_daemon_socket). Log it
                // explicitly so a split-path misconfiguration is visible.
                warn!(
                    "Cannot create /var/run/kernlock; Unix socket falls back to {}. Native clients must use KERNLOCK_SOCKET_PATH or the data-dir fallback.",
                    fallback_path.display()
                );
                (fallback_path.clone(), true)
            };
            let _ = used_fallback;

            if sock_path.exists() {
                let _ = std::fs::remove_file(&sock_path);
            }

            let listener = match tokio::net::UnixListener::bind(&sock_path) {
                Ok(l) => {
                    info!(
                        "Unix domain socket server listening on {}",
                        sock_path.display()
                    );
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        &sock_path,
                        std::fs::Permissions::from_mode(0o600),
                    );
                    l
                }
                Err(e) => {
                    warn!(
                        "Failed to bind Unix domain socket at {}: {}",
                        sock_path.display(),
                        e
                    );
                    return;
                }
            };

            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        // Validate peer credentials if available on Linux
                        #[cfg(target_os = "linux")]
                        if let Ok(ucred) = stream.peer_cred() {
                            let peer_uid = ucred.uid();
                            let self_uid = unsafe { libc::geteuid() };
                            // Accept connections from root (0) or self process UID
                            if peer_uid != 0 && peer_uid != self_uid {
                                warn!(
                                    "Rejected unauthorized Unix domain socket connection from UID {}",
                                    peer_uid
                                );
                                continue;
                            }
                        }

                        let eng = engine.clone();
                        tokio::spawn(async move {
                            use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
                            let (reader, mut writer) = stream.into_split();
                            let mut lines = BufReader::new(reader).lines();

                            while let Ok(Some(line)) = lines.next_line().await {
                                let trimmed = line.trim();
                                if trimmed.is_empty() {
                                    continue;
                                }

                                if trimmed.len() > 4096 {
                                    let _ = writer
                                        .write_all(b"{\"error\":\"frame_too_large\"}\n")
                                        .await;
                                    let _ = writer.flush().await;
                                    break;
                                }

                                if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
                                {
                                    let action = val.get("action").and_then(|v| v.as_str());
                                    if action == Some("eval_es") {
                                        let path_str =
                                            val.get("path").and_then(|v| v.as_str()).unwrap_or("");
                                        let pid =
                                            val.get("pid").and_then(|v| v.as_i64()).unwrap_or(0)
                                                as i32;
                                        let is_exec = val
                                            .get("is_exec")
                                            .and_then(|v| v.as_bool())
                                            .unwrap_or(false);
                                        // ES metadata from main.c (all
                                        // optional for old clients):
                                        // message_id is echoed so the
                                        // client can strictly match the
                                        // verdict to its request;
                                        // cdhash/team_id/deadline are
                                        // accepted and type-checked but
                                        // never trusted as a verdict.
                                        let message_id =
                                            val.get("message_id").and_then(|v| v.as_u64());
                                        let _cdhash = val
                                            .get("cdhash")
                                            .and_then(|v| v.as_str())
                                            .filter(|s| s.len() <= 128);
                                        let _team_id = val
                                            .get("team_id")
                                            .and_then(|v| v.as_str())
                                            .filter(|s| s.len() <= 64);
                                        let _deadline_remaining_ms = val
                                            .get("deadline_remaining_ms")
                                            .and_then(|v| v.as_u64());

                                        let policy = eng.get_policy().unwrap_or_default();
                                        let mode_str = match policy.mode {
                                            SecurityMode::Audit => "audit",
                                            SecurityMode::Protection => "protection",
                                            SecurityMode::Strict => "strict",
                                        };

                                        let blocked = eng
                                            .evaluate_authorization_request(path_str, pid, is_exec);
                                        let verdict_str = if blocked { "block" } else { "allow" };
                                        let resp = match message_id {
                                            Some(id) => format!(
                                                "{{\"verdict\":\"{}\",\"mode\":\"{}\",\"message_id\":{}}}\n",
                                                verdict_str, mode_str, id
                                            ),
                                            None => format!(
                                                "{{\"verdict\":\"{}\",\"mode\":\"{}\"}}\n",
                                                verdict_str, mode_str
                                            ),
                                        };
                                        let _ = writer.write_all(resp.as_bytes()).await;
                                        let _ = writer.flush().await;
                                    } else if action == Some("heartbeat") {
                                        // Hardened heartbeat: no defaults.
                                        // A missing client/status or pid<=0
                                        // must NOT flip the client to Active
                                        // — previously any local process could
                                        // send {"action":"heartbeat"} and
                                        // fabricate Active/enforcing. The pid
                                        // must also be a live process.
                                        let client =
                                            match val.get("client").and_then(|v| v.as_str()) {
                                                Some(c) => c,
                                                None => {
                                                    warn!(
                                                    "Rejected heartbeat with missing client field"
                                                );
                                                    continue;
                                                }
                                            };
                                        let pid = match val.get("pid").and_then(|v| v.as_i64()) {
                                            Some(p) if p > 0 && p <= i32::MAX as i64 => p as i32,
                                            _ => {
                                                warn!(
                                                    "Rejected heartbeat with missing/invalid pid"
                                                );
                                                continue;
                                            }
                                        };
                                        let status =
                                            match val.get("status").and_then(|v| v.as_str()) {
                                                Some(s) => s,
                                                None => {
                                                    warn!(
                                                    "Rejected heartbeat with missing status field"
                                                );
                                                    continue;
                                                }
                                            };
                                        // Liveness check: kill(pid, 0) == 0
                                        // means the process exists (no signal
                                        // sent). A dead/fabricated pid is
                                        // rejected instead of recorded.
                                        let pid_alive = unsafe { libc::kill(pid, 0) } == 0;
                                        if !pid_alive {
                                            warn!(
                                                "Rejected heartbeat for non-existent pid {}",
                                                pid
                                            );
                                            continue;
                                        }
                                        // Detailed fields: when present
                                        // they must have the right JSON
                                        // type — a wrong-typed field is a
                                        // malformed frame, rejected whole
                                        // rather than silently dropped
                                        // (dropping subscription_state
                                        // would still be safe: validation
                                        // downgrades active to Degraded).
                                        let opt_string = |key: &str| -> Option<Option<String>> {
                                            match val.get(key) {
                                                None | Some(serde_json::Value::Null) => Some(None),
                                                Some(v) => v
                                                    .as_str()
                                                    .filter(|s| s.len() <= 256)
                                                    .map(|s| Some(s.to_string())),
                                            }
                                        };
                                        let opt_u64 = |key: &str| -> Option<Option<u64>> {
                                            match val.get(key) {
                                                None | Some(serde_json::Value::Null) => Some(None),
                                                Some(v) => v.as_u64().map(Some),
                                            }
                                        };
                                        let (subscription_state, extension_version, error) = match (
                                            opt_string("subscription_state"),
                                            opt_string("extension_version"),
                                            opt_string("error"),
                                        ) {
                                            (Some(a), Some(b), Some(c)) => (a, b, c),
                                            _ => {
                                                warn!("Rejected heartbeat with malformed string field");
                                                continue;
                                            }
                                        };
                                        let (last_event_age_secs, protocol_version) = match (
                                            opt_u64("last_event_age_secs"),
                                            opt_u64("protocol_version"),
                                        ) {
                                            (Some(a), Some(b)) => (a, b),
                                            _ => {
                                                warn!("Rejected heartbeat with malformed numeric field");
                                                continue;
                                            }
                                        };
                                        let heartbeat = kernlock_platform::macos::NativeHeartbeat {
                                            client: client.to_string(),
                                            pid,
                                            status: status.to_string(),
                                            subscription_state,
                                            last_event_age_secs,
                                            extension_version,
                                            protocol_version,
                                            error,
                                        };
                                        if let Err(reason) =
                                            eng.provider.record_heartbeat_detailed(&heartbeat)
                                        {
                                            warn!("Rejected heartbeat: {}", reason);
                                            continue;
                                        }
                                        let _ = writer
                                            .write_all(
                                                b"{\"status\":\"ok\",\"acknowledged\":true}\n",
                                            )
                                            .await;
                                        let _ = writer.flush().await;
                                    } else {
                                        let _ = writer
                                            .write_all(b"{\"error\":\"unknown_action\"}\n")
                                            .await;
                                        let _ = writer.flush().await;
                                    }
                                }
                            }
                        });
                    }
                    Err(e) => {
                        warn!("Unix socket accept error: {}", e);
                    }
                }
            }
        });
    }

    pub fn start_windows_minifilter(&self) {
        #[cfg(target_os = "windows")]
        {
            let engine = self.clone();
            let rules = self.rules.clone();
            let engine_for_policy = self.clone();
            let policy_provider = Arc::new(move || engine_for_policy.enforcement_policy());
            // Shared client: provider health must observe this loop.
            let client = self.provider.minifilter_client().unwrap_or_default();
            client.start(rules, policy_provider, move |event, alert| {
                let _ = engine.storage.insert_event(&event);
                let _ = engine.storage.insert_alert(&alert);
            });
            info!("Windows Minifilter listener started");
        }
    }

    /// Redacted diagnostics bundle: versions, provider health, policy
    /// summary, DB check, quarantine/recovery counts, definitions, and
    /// a capped log tail with token/home/hostname redacted. Never
    /// includes auth token, quarantine contents, or (by default) paths.
    pub fn diagnostics(&self, include_paths: bool) -> serde_json::Value {
        let runtime = self.runtime_status();
        let policy = self.enforcement_policy();
        let log_tail: Vec<String> = std::fs::read_to_string(self.data_dir.join("kernlock.log"))
            .map(|s| {
                s.lines()
                    .rev()
                    .take(200)
                    .map(|l| redact_line(l, &self.data_dir))
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect()
            })
            .unwrap_or_default();
        serde_json::json!({
            "format": "kernlock-diagnostics", "format_version": 1,
            "generated_at": Utc::now().to_rfc3339(),
            "version": env!("CARGO_PKG_VERSION"),
            "protection_state": runtime.protection_state,
            "provider_health": runtime.provider_health,
            "policy": {"mode": format!("{:?}", policy.mode),
                "auto_quarantine_threshold": policy.auto_quarantine_threshold,
                "watch_path_count": policy.watch_paths.len(),
                "excluded_path_count": policy.excluded_paths.len(),
                "paths_included": include_paths,
                "watch_paths": if include_paths { serde_json::json!(policy.watch_paths) } else { serde_json::Value::Null }},
            "database": self.storage.check().unwrap_or_else(|e| serde_json::json!({"error": e.to_string()})),
            "quarantine_recovery": self.recovery_summary.lock().ok().and_then(|g| g.clone()),
            "definitions": self.definition_status(),
            "rules_loaded": self.rules.rule_count(),
            "log_tail": log_tail,
        })
    }

    pub fn export_config(&self) -> Result<serde_json::Value> {
        let policy = self.get_policy()?;
        let canonical = serde_json::to_string(&policy)?;
        Ok(serde_json::json!({
            "format": "kernlock-config", "format_version": 1,
            "exported_at": Utc::now().to_rfc3339(),
            "app_version": env!("CARGO_PKG_VERSION"),
            "policy": policy,
            "sha256": kernlock_core::sha256_hex(canonical.as_bytes()),
        }))
    }

    /// Import a config envelope. Validates checksum + policy, caps
    /// size, and requires explicit confirmation to weaken enforcement
    /// (mode downgrade or new exclusions). Dry-run validates only.
    pub fn import_config(
        &self,
        envelope: &serde_json::Value,
        dry_run: bool,
        confirm_downgrade: bool,
    ) -> Result<PolicyConfig> {
        let text = serde_json::to_string(envelope)?;
        if text.len() > 256 * 1024 {
            anyhow::bail!("invalid config: envelope too large");
        }
        if envelope.get("format").and_then(|v| v.as_str()) != Some("kernlock-config")
            || envelope.get("format_version").and_then(|v| v.as_u64()) != Some(1)
        {
            anyhow::bail!("invalid config: unsupported format/version");
        }
        let policy: PolicyConfig = serde_json::from_value(
            envelope
                .get("policy")
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("invalid config: missing policy"))?,
        )?;
        policy.validate().map_err(|e| anyhow::anyhow!("{e}"))?;
        let canonical = serde_json::to_string(&policy)?;
        let expected = envelope
            .get("sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if kernlock_core::sha256_hex(canonical.as_bytes()) != expected {
            anyhow::bail!("invalid config: checksum mismatch");
        }
        let current = self.enforcement_policy();
        let rank = |m: SecurityMode| match m {
            SecurityMode::Audit => 0,
            SecurityMode::Protection => 1,
            SecurityMode::Strict => 2,
        };
        let weakening = rank(policy.mode) < rank(current.mode)
            || policy
                .excluded_paths
                .iter()
                .any(|p| !current.excluded_paths.contains(p))
            || policy
                .excluded_hashes
                .iter()
                .any(|h| !current.excluded_hashes.contains(h));
        if weakening && !confirm_downgrade {
            anyhow::bail!("invalid config: weakening change requires confirm_downgrade=true");
        }
        if dry_run {
            return Ok(policy);
        }
        self.update_policy(policy)
    }

    pub fn get_policy(&self) -> Result<PolicyConfig> {
        Ok(self.storage.get_policy()?)
    }

    /// Enforcement policy: a storage/policy read error must NEVER
    /// silently downgrade to the Audit default (fail-open). Fall back
    /// to Strict with default thresholds and log loudly; status paths
    /// may still surface the error separately.
    pub fn enforcement_policy(&self) -> PolicyConfig {
        match self.storage.get_policy() {
            Ok(p) => p,
            Err(e) => {
                tracing::error!("policy read failed ({e}); failing closed to Strict");
                PolicyConfig {
                    mode: SecurityMode::Strict,
                    ..PolicyConfig::default()
                }
            }
        }
    }

    pub fn update_policy(&self, mut policy: PolicyConfig) -> Result<PolicyConfig> {
        policy.validate().map_err(|e| anyhow::anyhow!("{e}"))?;
        policy.updated_at = Utc::now();
        self.storage.save_policy(&policy)?;
        self.record_system_event(
            EventCategory::Config,
            Severity::Info,
            "Security Policy Updated",
            &format!("Security mode set to {:?}", policy.mode),
            "policy_config",
            "saved",
        );
        Ok(policy)
    }

    pub fn analyze_command_text(&self, input: &str) -> Result<CommandAnalysisResult> {
        let result = analyze_command(input, &self.rules);
        if result.is_suspicious {
            let rule_ids: Vec<String> = result.matches.iter().map(|m| m.rule_id.clone()).collect();
            let event = SecurityEvent {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                category: EventCategory::Command,
                severity: result.severity,
                title: "Suspicious Command/Script Detected".to_string(),
                description: result.summary.clone(),
                target: result.input_preview.clone(),
                risk_score: result.risk_score,
                action_taken: "analyzed_audit".to_string(),
                rule_ids,
                metadata: serde_json::json!({ "matches": result.matches }),
            };
            self.storage.insert_event(&event)?;

            let alert = ThreatAlert {
                id: Uuid::new_v4(),
                event_id: event.id,
                timestamp: event.timestamp,
                severity: result.severity,
                title: event.title.clone(),
                explanation: result
                    .matches
                    .iter()
                    .map(|m| format!("[{}] {}: {}", m.rule_id, m.rule_name, m.explanation))
                    .collect::<Vec<_>>()
                    .join("\n"),
                target: result.input_preview.clone(),
                risk_score: result.risk_score,
                status: AlertStatus::Open,
                recommended_action: result
                    .matches
                    .first()
                    .map(|m| m.remediation.clone())
                    .unwrap_or_else(|| "Review command before execution.".to_string()),
            };
            self.storage.insert_alert(&alert)?;
        }
        Ok(result)
    }

    pub fn scan_path(&self, path: &Path) -> Result<Vec<FileScanResult>> {
        let policy = self.get_policy()?;
        let caps = self.provider.probe_capabilities(policy.mode);
        let results = self.provider.scan_path(path, &self.rules, &policy)?;

        for res in &results {
            if res.is_suspicious {
                let mut action_taken = "alerted_audit".to_string();
                let mut alert_status = AlertStatus::Open;

                if caps.active_mode != SecurityMode::Audit
                    && res.risk_score >= policy.auto_quarantine_threshold
                {
                    match self.quarantine.quarantine_file(&res.path, &res.summary) {
                        Ok(_) => {
                            action_taken = "quarantined".to_string();
                            alert_status = AlertStatus::Quarantined;
                        }
                        Err(e) => {
                            warn!("Auto-quarantine failed for {}: {}", res.path, e);
                            action_taken = format!("quarantine_failed_audit_fallback: {}", e);
                        }
                    }
                }

                let rule_ids: Vec<String> = res.matches.iter().map(|m| m.rule_id.clone()).collect();
                let event = SecurityEvent {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    category: EventCategory::File,
                    severity: res.severity,
                    title: format!("Suspicious File: {}", res.path),
                    description: res.summary.clone(),
                    target: res.path.clone(),
                    risk_score: res.risk_score,
                    action_taken,
                    rule_ids,
                    metadata: serde_json::json!({
                        "sha256": res.sha256,
                        "entropy": res.entropy,
                        "file_type": res.file_type,
                    }),
                };
                self.storage.insert_event(&event)?;

                let alert = ThreatAlert {
                    id: Uuid::new_v4(),
                    event_id: event.id,
                    timestamp: event.timestamp,
                    severity: res.severity,
                    title: event.title.clone(),
                    explanation: res
                        .matches
                        .iter()
                        .map(|m| format!("[{}] {}: {}", m.rule_id, m.rule_name, m.explanation))
                        .collect::<Vec<_>>()
                        .join("\n"),
                    target: res.path.clone(),
                    risk_score: res.risk_score,
                    status: alert_status,
                    recommended_action: res
                        .matches
                        .first()
                        .map(|m| m.remediation.clone())
                        .unwrap_or_else(|| "Quarantine or inspect the file.".to_string()),
                };
                self.storage.insert_alert(&alert)?;
            }
        }

        Ok(results)
    }

    pub fn list_processes(&self) -> Result<Vec<ProcessInfo>> {
        let policy = self.get_policy()?;
        Ok(self.provider.list_processes(&self.rules, &policy)?)
    }

    pub fn scan_persistence(&self) -> Result<Vec<PersistenceEntry>> {
        Ok(self.provider.scan_persistence(&self.rules)?)
    }

    pub fn quarantine_file(&self, path: &Path, reason: &str) -> Result<QuarantineRecord> {
        let rec = self.quarantine.quarantine_file(path, reason)?;
        self.record_system_event(
            EventCategory::Quarantine,
            Severity::Medium,
            "File Quarantined",
            reason,
            &rec.original_path,
            "quarantined",
        );
        Ok(rec)
    }

    pub fn restore_quarantine(&self, id: Uuid) -> Result<QuarantineRecord> {
        let rec = self.quarantine.restore_file(id)?;
        self.record_system_event(
            EventCategory::Quarantine,
            Severity::Info,
            "File Restored from Quarantine",
            "User restored quarantined file to original path",
            &rec.original_path,
            "restored",
        );
        Ok(rec)
    }

    pub fn delete_quarantine(&self, id: Uuid) -> Result<()> {
        self.quarantine.delete_permanently(id)?;
        self.record_system_event(
            EventCategory::Quarantine,
            Severity::Info,
            "Quarantined File Deleted",
            "User permanently deleted quarantined file",
            &id.to_string(),
            "deleted",
        );
        Ok(())
    }

    pub fn generate_report(&self) -> Result<SecurityReport> {
        let policy = self.get_policy()?;
        let capabilities = self.provider.probe_capabilities(policy.mode);
        let events = self.storage.list_events(500)?;
        let alerts = self.storage.list_alerts(500)?;
        let quarantine = self.quarantine.list()?;
        let processes_res = self.list_processes();
        let persistence_res = self.scan_persistence();

        let open_alerts = alerts
            .iter()
            .filter(|a| a.status == AlertStatus::Open)
            .count();
        let critical_alerts = alerts
            .iter()
            .filter(|a| a.status == AlertStatus::Open && a.severity == Severity::Critical)
            .count();
        let quarantined_files = quarantine
            .iter()
            .filter(|q| q.status == kernlock_core::QuarantineStatus::Quarantined)
            .count();
        let suspicious_processes = processes_res
            .as_ref()
            .ok()
            .map(|ps| ps.iter().filter(|p| p.risk_score >= 40).count());
        let suspicious_persistence = persistence_res
            .as_ref()
            .ok()
            .map(|ps| ps.iter().filter(|p| p.risk_score >= 40).count());

        let mut recommendations = Vec::new();
        if let Some(reason) = &capabilities.fallback_reason {
            recommendations.push(reason.clone());
        }
        match suspicious_processes {
            Some(n) if n > 0 => recommendations.push(format!(
                "Investigate {} suspicious running process(es) flagged in Process Monitor.",
                n
            )),
            None => recommendations
                .push("Process monitoring is unsupported or unavailable on this host.".to_string()),
            _ => {}
        }
        match suspicious_persistence {
            Some(n) if n > 0 => recommendations.push(format!(
                "Review {} suspicious persistence/startup entry(s).",
                n
            )),
            None => recommendations.push(
                "Persistence scanning is unsupported or unavailable on this host.".to_string(),
            ),
            _ => {}
        }
        if open_alerts > 0 {
            recommendations.push(format!("Triage {} open threat alert(s).", open_alerts));
        }
        if recommendations.is_empty() {
            recommendations.push(
                "No active threats detected. Keep watch paths and rules updated.".to_string(),
            );
        }

        Ok(SecurityReport {
            generated_at: Utc::now(),
            host_os: capabilities.os.clone(),
            hostname: capabilities.hostname.clone(),
            security_mode: capabilities.active_mode,
            total_events: events.len(),
            open_alerts,
            critical_alerts,
            quarantined_files,
            suspicious_processes,
            suspicious_persistence,
            top_alerts: alerts.into_iter().take(10).collect(),
            capabilities,
            recommendations,
        })
    }

    pub fn format_report_markdown(&self, report: &SecurityReport) -> String {
        let mut md = String::new();
        md.push_str("# KernLock Security Report\n\n");
        md.push_str(&format!(
            "- **Generated At:** {}\n",
            report.generated_at.to_rfc3339()
        ));
        md.push_str(&format!(
            "- **Host:** {} ({})\n",
            report.hostname, report.host_os
        ));
        md.push_str(&format!("- **Active Mode:** {:?}\n", report.security_mode));
        md.push_str(&format!(
            "- **Total Recorded Events:** {}\n",
            report.total_events
        ));
        md.push_str(&format!(
            "- **Open Alerts:** {} (Critical: {})\n",
            report.open_alerts, report.critical_alerts
        ));
        md.push_str(&format!(
            "- **Quarantined Files:** {}\n",
            report.quarantined_files
        ));
        md.push_str(&format!(
            "- **Suspicious Processes:** {}\n",
            report
                .suspicious_processes
                .map(|n| n.to_string())
                .unwrap_or_else(|| "N/A (Unsupported on this platform)".to_string())
        ));
        md.push_str(&format!(
            "- **Suspicious Persistence Entries:** {}\n\n",
            report
                .suspicious_persistence
                .map(|n| n.to_string())
                .unwrap_or_else(|| "N/A (Unsupported on this platform)".to_string())
        ));

        md.push_str("## Recommendations\n\n");
        for rec in &report.recommendations {
            md.push_str(&format!("- {}\n", rec));
        }
        md.push('\n');

        md.push_str("## Platform Capabilities\n\n");
        for cap in &report.capabilities.capabilities {
            md.push_str(&format!(
                "- **{}**: {} (`{}`)\n",
                cap.name, cap.active_mode, cap.details
            ));
        }
        md
    }

    pub fn start_realtime_watcher(&self) {
        let engine = self.clone();
        tokio::spawn(async move {
            let (tx, mut rx) = mpsc::channel::<PathBuf>(256);

            let watcher_res =
                notify::recommended_watcher(move |res: Result<notify::Event, notify::Error>| {
                    if let Ok(event) = res {
                        if matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_)) {
                            for p in event.paths {
                                let _ = tx.blocking_send(p);
                            }
                        }
                    }
                });

            let mut watcher: RecommendedWatcher = match watcher_res {
                Ok(w) => w,
                Err(e) => {
                    error!("Failed to initialize filesystem watcher: {}", e);
                    return;
                }
            };

            let policy = engine.get_policy().unwrap_or_default();
            let mut watched_any = false;
            let mut paths = policy.watch_paths;
            if paths.is_empty() {
                if let Ok(home) = std::env::var("HOME") {
                    let dl = PathBuf::from(&home).join("Downloads");
                    if dl.exists() {
                        paths.push(dl.display().to_string());
                    }
                }
                if Path::new("/tmp").exists() {
                    paths.push("/tmp".to_string());
                }
            }

            for p in paths {
                let path = PathBuf::from(&p);
                if path.exists() {
                    if let Err(e) = watcher.watch(&path, RecursiveMode::NonRecursive) {
                        warn!("Unable to watch {}: {}", p, e);
                    } else {
                        info!("Real-time file watcher active on {}", p);
                        watched_any = true;
                    }
                }
            }

            if let Ok(mut guard) = engine.watcher_active.lock() {
                *guard = watched_any;
            }

            while let Some(path) = rx.recv().await {
                if path.is_file() {
                    let _ = engine.scan_path(&path);
                }
            }
        });
    }

    fn record_system_event(
        &self,
        category: EventCategory,
        severity: Severity,
        title: &str,
        description: &str,
        target: &str,
        action_taken: &str,
    ) {
        let ev = SecurityEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            category,
            severity,
            title: title.to_string(),
            description: description.to_string(),
            target: target.to_string(),
            risk_score: 0,
            action_taken: action_taken.to_string(),
            rule_ids: Vec::new(),
            metadata: serde_json::json!({}),
        };
        let _ = self.storage.insert_event(&ev);
    }
}

fn redact_line(line: &str, data_dir: &Path) -> String {
    let mut out = line.replace(&data_dir.to_string_lossy().to_string(), "<data-dir>");
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            out = out.replace(&home, "<home>");
        }
    }
    // Strip anything token-shaped.
    for marker in ["Bearer ", "auth.token", "api_token", "token="] {
        if let Some(idx) = out.find(marker) {
            out.truncate(idx + marker.len());
            out.push_str("<redacted>");
        }
    }
    if out.len() > 512 {
        out.truncate(512);
    }
    out
}
