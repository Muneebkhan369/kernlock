//! Product-claims regression test: user-facing text must not describe
//! KernLock as a complete/production antivirus, and must keep the
//! honest platform status. Runs in the existing Linux CI job via
//! `cargo test --workspace`.

use std::path::PathBuf;

fn repo_file(rel: &str) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

#[test]
fn user_facing_claims_are_honest() {
    let readme = repo_file("README.md");
    let app = repo_file("apps/desktop/src/App.tsx");
    let deb = repo_file("scripts/package-deb.sh");
    let unit = repo_file("packaging/systemd/kernlock.service");

    for (name, text) in [
        ("README", &readme),
        ("App.tsx", &app),
        ("package-deb.sh", &deb),
    ] {
        for forbidden in [
            "Production-grade endpoint antivirus",
            "Next-generation cross-platform",
            "signed threat intelligence",
            "complete antivirus equivalent",
        ] {
            assert!(
                !text.contains(forbidden),
                "{name} contains forbidden claim: {forbidden}"
            );
        }
    }
    // Required honest status markers.
    assert!(readme.contains("NOT production-ready"), "README status");
    assert!(
        readme.contains("YARA is **not implemented**"),
        "README YARA"
    );
    assert!(app.contains("Not production-ready"), "UI status");
    assert!(deb.contains("Not a complete"), "deb description");
    // systemd: no private mount namespace, no CAP_SYS_PTRACE.
    assert!(unit.contains("PrivateMounts=false"), "host mount namespace");
    for directive in [
        "ProtectSystem=",
        "ProtectKernelTunables=",
        "ProtectControlGroups=",
        "ProtectKernelLogs=",
        "PrivateTmp=true",
        "PrivateDevices=true",
    ] {
        assert!(
            !unit.lines().any(|l| l.starts_with(directive)),
            "{directive} implies a mount namespace and re-blinds fanotify"
        );
    }
    for line in unit.lines() {
        if line.starts_with("AmbientCapabilities=") || line.starts_with("CapabilityBoundingSet=") {
            assert!(
                !line.contains("CAP_SYS_PTRACE"),
                "CAP_SYS_PTRACE must not be granted: {line}"
            );
            assert!(line.contains("CAP_SYS_ADMIN"), "fanotify cap: {line}");
        }
    }
}
