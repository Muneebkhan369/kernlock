//! KL-CMD-007 must flag wiping system directories themselves, not
//! removing an application's own subdirectory (the P15 upgrade test
//! proved the old pattern blocked KernLock's own postrm script:
//! `rm -rf /var/lib/kernlock` matched via the `/var` prefix).

use kernlock_core::rules::{RuleEngine, RuleTarget};

fn wipe_matches(input: &str) -> bool {
    RuleEngine::builtin()
        .evaluate(RuleTarget::Command, input)
        .iter()
        .any(|m| m.rule_id == "KL-CMD-007")
}

#[test]
fn wipe_rule_matches_system_directories() {
    for cmd in [
        "rm -rf /",
        "rm -rf /*",
        "rm -rf /etc",
        "rm -rf /var/*",
        "rm -rf --no-preserve-root /usr",
    ] {
        assert!(wipe_matches(cmd), "should match: {cmd}");
    }
}

#[test]
fn wipe_rule_ignores_app_subdirectories() {
    for cmd in [
        "rm -rf /var/lib/kernlock",
        "rm -rf /etc/kernlock",
        "rm -rf /var/tmp/kernlock-evil.sh",
        "rm -rf /home/user/build",
    ] {
        assert!(!wipe_matches(cmd), "should not match: {cmd}");
    }
}
