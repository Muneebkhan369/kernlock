use kernlock_core::{PolicyConfig, SecurityMode};
use kernlock_daemon::engine::KernLockEngine;

#[test]
fn diagnostics_redacts_and_config_roundtrip_with_downgrade_guard() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("kernlock.log"),
        "Bearer supersecrettokenvalue\nnormal line\n",
    )
    .unwrap();
    let engine = KernLockEngine::init(tmp.path()).unwrap();
    let diag = engine.diagnostics(false).to_string();
    assert!(
        !diag.contains("supersecrettokenvalue"),
        "diagnostics leaked token: {diag}"
    );
    assert!(diag.contains("kernlock-diagnostics"));

    engine
        .update_policy(PolicyConfig {
            mode: SecurityMode::Strict,
            ..Default::default()
        })
        .unwrap();
    let exported = engine.export_config().unwrap();
    // Tampered checksum rejected.
    let mut bad = exported.clone();
    bad["sha256"] = serde_json::json!("00".repeat(32));
    assert!(engine.import_config(&bad, true, true).is_err());
    // Downgrade Strict -> Audit requires explicit confirmation.
    let mut audit = exported.clone();
    audit["policy"]["mode"] = serde_json::json!("audit");
    let policy: PolicyConfig = serde_json::from_value(audit["policy"].clone()).unwrap();
    audit["sha256"] = serde_json::json!(kernlock_core::sha256_hex(
        serde_json::to_string(&policy).unwrap().as_bytes()
    ));
    assert!(engine.import_config(&audit, false, false).is_err());
    assert!(engine.import_config(&audit, true, true).is_ok());
    assert_eq!(
        engine.get_policy().unwrap().mode,
        SecurityMode::Strict,
        "dry-run must not persist"
    );
}

#[test]
fn db_backup_no_clobber_and_check() {
    let tmp = tempfile::tempdir().unwrap();
    let engine = KernLockEngine::init(tmp.path()).unwrap();
    let dest = tmp.path().join("backup.db");
    engine.storage.backup_to(&dest).unwrap();
    assert!(dest.exists());
    assert!(
        engine.storage.backup_to(&dest).is_err(),
        "backup must not overwrite"
    );
    let check = engine.storage.check().unwrap();
    assert_eq!(check["integrity"], "ok");
}
