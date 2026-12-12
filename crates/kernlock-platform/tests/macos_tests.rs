use kernlock_core::SecurityMode;
use kernlock_platform::{
    macos::{
        EndpointSecurityClient, EsAuthExecEvent, EsProcessInfo, MacOsSecurityProvider,
        ES_AUTH_RESULT_ALLOW, ES_AUTH_RESULT_DENY, ES_EVENT_TYPE_AUTH_EXEC,
        ES_EVENT_TYPE_AUTH_OPEN,
    },
    PlatformSecurityProvider,
};

#[test]
fn test_macos_provider_never_claims_kernel_blocking_without_system_extension() {
    let provider = MacOsSecurityProvider::new();

    for mode in [
        SecurityMode::Audit,
        SecurityMode::Protection,
        SecurityMode::Strict,
    ] {
        let caps = provider.probe_capabilities(mode);

        assert!(!caps.kernel_blocking_available);
        assert!(!caps.auto_quarantine_available);
        assert_eq!(caps.active_mode, SecurityMode::Audit);

        let fallback = caps
            .fallback_reason
            .expect("Fallback reason must be present");
        assert!(fallback.contains("Endpoint Security"));
        assert!(fallback.contains("unavailable"));

        // Verify capability statuses
        let esf_cap = caps
            .capabilities
            .iter()
            .find(|c| c.name.contains("Endpoint Security"))
            .expect("Endpoint Security capability must exist");
        assert!(!esf_cap.supported);
        assert!(!esf_cap.enforcement_available);
        assert!(esf_cap.active_mode.contains("Unavailable"));
    }
}

#[test]
fn test_macos_endpoint_security_verdict_evaluation() {
    let client = EndpointSecurityClient::new();

    let event = EsAuthExecEvent {
        message_id: 2002,
        target_executable: "/tmp/suspicious_script.sh".to_string(),
        arguments: vec!["/tmp/suspicious_script.sh".to_string()],
        process: EsProcessInfo {
            pid: 501,
            ppid: 1,
            uid: 501,
            gid: 20,
            executable_path: "/bin/bash".to_string(),
            cdhash: None,
            team_id: None,
            signing_id: None,
            is_platform_binary: false,
        },
        deadline_seconds: 5,
    };

    // Protection mode + threat detected -> Deny execution, do not cache
    let threat_resp = client.evaluate_auth_exec(&event, SecurityMode::Protection, true);
    assert_eq!(threat_resp.message_id, 2002);
    assert_eq!(threat_resp.result, ES_AUTH_RESULT_DENY);
    assert!(!threat_resp.cache);

    // Protection mode + clean file -> Allow execution, cache decision
    let clean_resp = client.evaluate_auth_exec(&event, SecurityMode::Protection, false);
    assert_eq!(clean_resp.message_id, 2002);
    assert_eq!(clean_resp.result, ES_AUTH_RESULT_ALLOW);
    assert!(clean_resp.cache);

    // Audit mode + threat detected -> Allow execution (Audit only), do not cache
    let audit_resp = client.evaluate_auth_exec(&event, SecurityMode::Audit, true);
    assert_eq!(audit_resp.message_id, 2002);
    assert_eq!(audit_resp.result, ES_AUTH_RESULT_ALLOW);
    assert!(!audit_resp.cache);

    // Verify constants
    assert_eq!(ES_EVENT_TYPE_AUTH_EXEC, 0);
    assert_eq!(ES_EVENT_TYPE_AUTH_OPEN, 1);
    assert_eq!(ES_AUTH_RESULT_ALLOW, 0);
    assert_eq!(ES_AUTH_RESULT_DENY, 1);
}

fn active_heartbeat() -> kernlock_platform::macos::NativeHeartbeat {
    kernlock_platform::macos::NativeHeartbeat {
        client: "endpoint_security".to_string(),
        pid: 12345,
        status: "active".to_string(),
        subscription_state: Some("subscribed".to_string()),
        last_event_age_secs: Some(3),
        extension_version: Some("1.0.0".to_string()),
        protocol_version: Some(kernlock_platform::macos::HEARTBEAT_PROTOCOL_VERSION),
        error: None,
    }
}

#[test]
fn test_macos_native_client_health_integration() {
    use kernlock_platform::macos::EndpointSecurityStatus;

    let client = EndpointSecurityClient::new();
    assert_eq!(client.probe_status(), EndpointSecurityStatus::NotInstalled);
    assert!(!client.is_active());

    // Native client reports AwaitingApproval
    client.record_native_heartbeat(12345, EndpointSecurityStatus::AwaitingApproval);
    assert_eq!(
        client.probe_status(),
        EndpointSecurityStatus::AwaitingApproval
    );
    assert!(!client.is_active());

    // Legacy heartbeat claiming Active without subscription/version
    // evidence must be downgraded to Degraded, never Active.
    client.record_native_heartbeat(12345, EndpointSecurityStatus::Active);
    assert_eq!(client.probe_status(), EndpointSecurityStatus::Degraded);
    assert!(!client.is_active());

    // Detailed heartbeat with live subscription evidence -> Active.
    let recorded = client
        .record_heartbeat_detailed(&active_heartbeat())
        .expect("valid detailed heartbeat");
    assert_eq!(recorded, EndpointSecurityStatus::Active);
    assert_eq!(client.probe_status(), EndpointSecurityStatus::Active);
    assert!(client.is_active());
    let health = client.health_snapshot();
    assert_eq!(health.subscription_state.as_deref(), Some("subscribed"));
    assert_eq!(health.last_event_age_secs, Some(3));
    assert_eq!(health.extension_version.as_deref(), Some("1.0.0"));

    // Native client encounters a fatal error or revocation
    client.record_native_heartbeat(12345, EndpointSecurityStatus::Failed);
    assert_eq!(client.probe_status(), EndpointSecurityStatus::Failed);
    assert!(!client.is_active());
}

#[test]
fn test_heartbeat_validation_downgrades_unproven_active() {
    use kernlock_platform::macos::{validate_heartbeat, EndpointSecurityStatus};

    // Fully evidenced active is the only Active.
    assert_eq!(
        validate_heartbeat(&active_heartbeat()).unwrap().0,
        EndpointSecurityStatus::Active
    );

    // No event yet (None) is not stale.
    let mut hb = active_heartbeat();
    hb.last_event_age_secs = None;
    assert_eq!(
        validate_heartbeat(&hb).unwrap().0,
        EndpointSecurityStatus::Active
    );

    for mutate in [
        |hb: &mut kernlock_platform::macos::NativeHeartbeat| {
            hb.subscription_state = Some("unsubscribed".into())
        },
        |hb: &mut kernlock_platform::macos::NativeHeartbeat| {
            hb.subscription_state = Some("failed".into())
        },
        |hb: &mut kernlock_platform::macos::NativeHeartbeat| hb.subscription_state = None,
        |hb: &mut kernlock_platform::macos::NativeHeartbeat| hb.protocol_version = None,
        |hb: &mut kernlock_platform::macos::NativeHeartbeat| hb.extension_version = None,
        |hb: &mut kernlock_platform::macos::NativeHeartbeat| {
            hb.last_event_age_secs = Some(kernlock_platform::macos::LAST_EVENT_STALE_SECS + 1)
        },
    ] {
        let mut hb = active_heartbeat();
        mutate(&mut hb);
        let (status, reason) = validate_heartbeat(&hb).unwrap();
        assert_eq!(status, EndpointSecurityStatus::Degraded, "{hb:?}");
        assert!(reason.is_some(), "{hb:?}");
    }
}

#[test]
fn test_heartbeat_validation_rejects_malformed_frames() {
    use kernlock_platform::macos::validate_heartbeat;

    for mutate in [
        |hb: &mut kernlock_platform::macos::NativeHeartbeat| hb.client = "other".into(),
        |hb: &mut kernlock_platform::macos::NativeHeartbeat| hb.pid = 0,
        |hb: &mut kernlock_platform::macos::NativeHeartbeat| hb.pid = -1,
        |hb: &mut kernlock_platform::macos::NativeHeartbeat| hb.status = "yolo".into(),
        |hb: &mut kernlock_platform::macos::NativeHeartbeat| hb.protocol_version = Some(99),
        |hb: &mut kernlock_platform::macos::NativeHeartbeat| {
            hb.subscription_state = Some("yolo".into())
        },
        |hb: &mut kernlock_platform::macos::NativeHeartbeat| {
            hb.extension_version = Some(String::new())
        },
        |hb: &mut kernlock_platform::macos::NativeHeartbeat| {
            hb.last_event_age_secs = Some(u64::MAX)
        },
    ] {
        let mut hb = active_heartbeat();
        mutate(&mut hb);
        assert!(validate_heartbeat(&hb).is_err(), "{hb:?}");
    }

    // Non-active statuses pass through with their error detail.
    let mut hb = active_heartbeat();
    hb.status = "not_entitled".into();
    hb.subscription_state = Some("failed".into());
    hb.error = Some("es_new_client_failed_3".into());
    let (status, reason) = validate_heartbeat(&hb).unwrap();
    assert_eq!(
        status,
        kernlock_platform::macos::EndpointSecurityStatus::NotEntitled
    );
    assert_eq!(reason.as_deref(), Some("es_new_client_failed_3"));
}

#[test]
fn test_effective_status_stale_heartbeat_fails_never_promotes() {
    use kernlock_platform::macos::{
        effective_status, EndpointSecurityStatus, HEARTBEAT_STALE_SECS,
    };

    assert_eq!(
        effective_status(EndpointSecurityStatus::Active, Some(HEARTBEAT_STALE_SECS)),
        EndpointSecurityStatus::Active
    );
    assert_eq!(
        effective_status(
            EndpointSecurityStatus::Active,
            Some(HEARTBEAT_STALE_SECS + 1)
        ),
        EndpointSecurityStatus::Failed
    );
    assert_eq!(
        effective_status(
            EndpointSecurityStatus::Degraded,
            Some(HEARTBEAT_STALE_SECS + 1)
        ),
        EndpointSecurityStatus::Failed
    );
    assert_eq!(
        effective_status(EndpointSecurityStatus::NotInstalled, Some(99999)),
        EndpointSecurityStatus::NotInstalled
    );
    assert_eq!(
        effective_status(EndpointSecurityStatus::Active, None),
        EndpointSecurityStatus::Active
    );
}

#[test]
fn test_provider_degraded_never_reports_active_protection() {
    use kernlock_platform::macos::EndpointSecurityStatus;

    let provider = MacOsSecurityProvider::new();
    let mut hb = active_heartbeat();
    hb.subscription_state = Some("unsubscribed".into());
    provider.record_heartbeat_detailed(&hb).unwrap();
    assert_eq!(
        provider.es_client().probe_status(),
        EndpointSecurityStatus::Degraded
    );
    let runtime = provider.runtime_enforcement_status(SecurityMode::Protection);
    assert_eq!(runtime.protection_state, "Degraded");
    assert_ne!(runtime.protection_state, "Active");
    let reason = runtime.state_reason.expect("degraded reason");
    assert!(reason.contains("not subscribed"), "{reason}");
    assert!(reason.contains("last ES event 3s ago"), "{reason}");
    let caps = provider.probe_capabilities(SecurityMode::Protection);
    assert!(!caps.kernel_blocking_available);
    assert_eq!(caps.active_mode, SecurityMode::Audit);
}

#[test]
fn test_provider_active_only_with_subscribed_heartbeat() {
    let provider = MacOsSecurityProvider::new();
    provider
        .record_heartbeat_detailed(&active_heartbeat())
        .unwrap();
    let runtime = provider.runtime_enforcement_status(SecurityMode::Protection);
    assert_eq!(runtime.protection_state, "Active");
    let reason = runtime.state_reason.expect("active reason");
    assert!(reason.contains("subscribed"), "{reason}");
    assert!(reason.contains("last ES event 3s ago"), "{reason}");
    // Audit mode with a live client is Degraded, not Active.
    let runtime = provider.runtime_enforcement_status(SecurityMode::Audit);
    assert_eq!(runtime.protection_state, "Degraded");
}

#[test]
fn test_parse_daemon_verdict_strict() {
    use kernlock_platform::macos::parse_daemon_verdict;

    let v = parse_daemon_verdict(
        "{\"verdict\":\"block\",\"mode\":\"strict\",\"message_id\":7}\n",
        Some(7),
    )
    .expect("valid block verdict");
    assert!(v.block);
    assert_eq!(v.mode.as_deref(), Some("strict"));
    assert_eq!(v.message_id, Some(7));

    assert!(
        !parse_daemon_verdict("{\"verdict\":\"allow\",\"message_id\":7}", Some(7))
            .unwrap()
            .block
    );
    // Substring attack: a verdict buried in another field must not flip
    // the real verdict (the old C parser used strstr and would block).
    assert!(
        !parse_daemon_verdict(
            "{\"note\":\"\\\"verdict\\\":\\\"block\\\"\",\"verdict\":\"allow\",\"message_id\":7}",
            Some(7)
        )
        .unwrap()
        .block
    );
    // Duplicate keys, id mismatch/missing, trailing garbage, unknown
    // verdict/mode, non-JSON: all rejected.
    for frame in [
        "{\"verdict\":\"allow\",\"verdict\":\"block\",\"message_id\":7}",
        "{\"verdict\":\"allow\",\"message_id\":8}",
        "{\"verdict\":\"allow\"}",
        "{\"verdict\":\"allow\",\"message_id\":7} garbage",
        "{\"verdict\":\"maybe\",\"message_id\":7}",
        "{\"verdict\":\"allow\",\"mode\":\"yolo\",\"message_id\":7}",
        "not json",
        "{}",
        "{\"mode\":\"strict\",\"message_id\":7}",
    ] {
        assert!(parse_daemon_verdict(frame, Some(7)).is_none(), "{frame}");
    }
}
