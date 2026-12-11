#!/usr/bin/env bash
set -euo pipefail

# KernLock Security - Privileged Fanotify Execution Blocking Acceptance Runner
# Must be executed in an environment with CAP_SYS_ADMIN / root (e.g. privileged container or sudo)
#
# Runs two kernel-runtime acceptance tests, sequentially, each in its
# own process, under KERNLOCK_REQUIRE_PRIVILEGED=1 so missing
# privileges/tmpfs-mount ability fail loudly instead of skipping:
#   1. test_privileged_linux_fanotify_execution_blocking
#      single-target mark, exec blocking, stop/restart.
#   2. test_privileged_linux_fanotify_multi_mount_hotplug
#      production whole-system init, exec blocking on a second tmpfs
#      mount and on a mount added after startup (hot-plug), unmount
#      coverage tracking, graceful stop. Evidence lines are grepped
#      so a pass without multi-mount verification cannot slip through.
# NOTE: uid 0 alone is not enough; fanotify needs CAP_SYS_ADMIN. In a
# container without it this script fails loudly (by design).

echo "==> Building Linux Privileged Fanotify Test Binary..."
# Ensure cargo is in PATH if cargo is not found
if ! command -v cargo &>/dev/null; then
    for candidate in "$HOME/.cargo/bin/cargo" "/root/.cargo/bin/cargo" "/home/runner/.cargo/bin/cargo"; do
        if [ -x "$candidate" ]; then
            export PATH="$(dirname "$candidate"):$PATH"
            break
        fi
    done
fi

echo "==> Building Linux Privileged Fanotify Test Binary..."
TEST_BIN=""
if command -v cargo &>/dev/null; then
    TEST_BIN=$(cargo test -p kernlock-platform --test fanotify_tests --no-run --message-format=json 2>/dev/null | grep -o '"executable":"[^"]*"' | cut -d'"' -f4 | head -n 1 || true)
fi

echo "==> Locating compiled fanotify_tests test runner binary..."
if [ -z "$TEST_BIN" ] || [ ! -x "$TEST_BIN" ]; then
    TEST_BIN=$(ls -t target/debug/deps/fanotify_tests-* 2>/dev/null | grep -v '\.d$' | head -n 1 || true)
fi

if [ -z "$TEST_BIN" ] || [ ! -x "$TEST_BIN" ]; then
    echo "::error title=Privileged fanotify acceptance failed::fanotify_tests binary not located"
    echo "ERROR: Failed to locate fanotify_tests test runner binary!" >&2
    exit 1
fi
echo "==> Found test binary at: $TEST_BIN"


# Emit a GitHub Actions error annotation with a bounded, sanitized tail
# of the failure output, so CI failures are readable via the check-run
# annotations API without log sign-in. No-op outside Actions (the
# ::error:: line is harmless plain text locally).
emit_failure_annotation() {
    local label="$1"
    local output="$2"
    local tail_text
    tail_text=$(printf '%s' "$output" | tail -n 40 | tail -c 3000)
    tail_text=${tail_text//'%'/'%25'}
    tail_text=${tail_text//$'\r'/'%0D'}
    tail_text=${tail_text//$'\n'/'%0A'}
    echo "::error title=Privileged fanotify acceptance failed: ${label}::${tail_text}"
}

# run_and_verify_test <test_name> <evidence_grep> <command...>
run_and_verify_test() {
    local test_name="$1"
    local evidence="$2"
    shift 2
    local output
    if ! output=$("$@" "$test_name" --exact --nocapture --test-threads=1 2>&1); then
        echo "$output"
        emit_failure_annotation "$test_name" "$output"
        echo "ERROR: $test_name failed!" >&2
        exit 1
    fi
    echo "$output"
    # The test's own [PASSED]/[EVIDENCE] lines interleave between
    # "test <name> ..." and "ok" under --nocapture, so match the
    # harness summary instead (exactly one test, zero failures);
    # the evidence-marker grep below remains mandatory.
    if ! echo "$output" | grep -q "test result: ok\. 1 passed; 0 failed"; then
        emit_failure_annotation "$test_name did not run/pass" "$output"
        echo "ERROR: $test_name did not run and pass!" >&2
        exit 1
    fi
    if [ -n "$evidence" ] && ! echo "$output" | grep -q "$evidence"; then
        emit_failure_annotation "$test_name missing evidence marker" "$output"
        echo "ERROR: $test_name passed without required evidence marker: $evidence" >&2
        echo "ERROR: refusing to report this as verified." >&2
        exit 1
    fi
}

run_privileged_suite() {
    # $@ = command prefix (e.g. "sudo env KERNLOCK_REQUIRE_PRIVILEGED=1")
    run_and_verify_test \
        test_privileged_linux_fanotify_execution_blocking \
        "real execution blocking, stop/restart and error recovery verified" \
        "$@" "$TEST_BIN"
    run_and_verify_test \
        test_privileged_linux_fanotify_multi_mount_hotplug \
        "exec blocking verified on hot-plugged mount" \
        "$@" "$TEST_BIN"
    echo "==> Linux Privileged Acceptance Passed: single-target and multi-mount/hot-plug execution blocking verified in kernel."
}

# --- P15 installed-system phase -------------------------------------------
# Exercises the actual .deb + systemd service + production daemon on the
# CI runner (systemd host). This is installed-system evidence for the
# paths below; it is NOT reboot/early-boot/USB evidence (needs a VM).
# Cleanup trap: never leave the runner enforcing or the package installed.
installed_cleanup() {
    rc=$?
    if [ $rc -ne 0 ]; then
        echo "::error title=installed-system phase failed::exit $rc last_cmd=${KERNLOCK_LAST_CMD:-unknown}; journal: $($SUDO journalctl -u kernlock.service -n 20 --no-pager 2>/dev/null | tail -n 20 | tr '\n' ' ')"
    fi
    $SUDO systemctl stop kernlock.service 2>/dev/null || true
    $SUDO dpkg --purge kernlock >/dev/null 2>&1 || true
}
run_installed_system_phase() {
    echo "==> P15 installed-system phase: building .deb"
    bash ./scripts/package-deb.sh >/tmp/kernlock-deb-build.log 2>&1 || { tail -n 40 /tmp/kernlock-deb-build.log; emit_failure_annotation "deb build" "$(tail -n 40 /tmp/kernlock-deb-build.log)"; exit 1; }
    DEB=$(ls target/debian/kernlock_*.deb | head -n 1)
    [ -n "$DEB" ] || { echo "ERROR: .deb not found" >&2; exit 1; }
    dpkg-deb -I "$DEB" | grep -q "Depends:" || { echo "ERROR: control lacks Depends" >&2; exit 1; }
    trap installed_cleanup EXIT
    trap 'KERNLOCK_LAST_CMD=$BASH_COMMAND' DEBUG
    echo "==> Installing $DEB"
    $SUDO dpkg -i "$DEB"
    $SUDO systemctl is-enabled kernlock.service
    $SUDO systemctl is-active kernlock.service
    [ "$(stat -c %a /var/lib/kernlock)" = "700" ] || { echo "ERROR: /var/lib/kernlock not 0700" >&2; exit 1; }
    [ "$(stat -c %U /usr/bin/kernlock)" = "root" ] || { echo "ERROR: binary not root-owned" >&2; exit 1; }
    MAINPID=$($SUDO systemctl show -p MainPID --value kernlock.service)
    echo "daemon MainPID=$MAINPID mnt_ns=$(readlink /proc/$MAINPID/ns/mnt) host_mnt_ns=$(readlink /proc/self/ns/mnt)"
    # API: fresh install mode + provider health, then Protection blocking.
    python3 - >/tmp/kernlock-installed-py.log 2>&1 <<'PYEOF' || { echo "::error title=installed python phase::$(tail -n 20 /tmp/kernlock-installed-py.log | tr '\n' ' ')"; exit 1; }
import json, urllib.request, pathlib, subprocess, sys, time
token = pathlib.Path("/var/lib/kernlock/auth.token").read_text().strip() if pathlib.Path("/var/lib/kernlock/auth.token").exists() else subprocess.check_output(["sudo","cat","/var/lib/kernlock/auth.token"]).decode().strip()
def call(method, path, body=None):
    req = urllib.request.Request("http://127.0.0.1:17420"+path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": "Bearer "+token, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read())
for _ in range(30):
    try:
        status = call("GET", "/api/status"); break
    except Exception:
        time.sleep(1)
else:
    sys.exit("daemon API never came up")
print("fresh-install protection_state=", status["protection_state"], "mode=", status["policy"]["mode"],
      "provider=", status.get("provider_health", {}).get("provider"))
assert status["policy"]["mode"] == "audit", "fresh install must start in Audit (documented)"
pol = status["policy"]; pol["mode"] = "protection"
call("PUT", "/api/policy", pol)
pathlib.Path("/var/tmp/kernlock-benign.sh").write_text("#!/bin/sh\necho benign-ok\n")
pathlib.Path("/var/tmp/kernlock-evil.sh").write_text("#!/bin/sh\n# X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*\necho evil-ran\n")
subprocess.run(["chmod","+x","/var/tmp/kernlock-benign.sh","/var/tmp/kernlock-evil.sh"], check=True)
out = subprocess.run(["/var/tmp/kernlock-benign.sh"], capture_output=True, text=True, timeout=30)
assert "benign-ok" in out.stdout, f"benign blocked: {out}"
try:
    out = subprocess.run(["/var/tmp/kernlock-evil.sh"], capture_output=True, text=True, timeout=30)
    assert "evil-ran" not in out.stdout, "EICAR fixture executed under installed Protection daemon"
except PermissionError:
    pass  # fanotify FAN_DENY surfaces as EPERM on exec: blocked
print("[EVIDENCE] installed daemon Protection blocking verified (benign allowed, EICAR denied)")
PYEOF
    echo "==> Restart + kill -9 recovery"
    $SUDO systemctl restart kernlock.service
    $SUDO systemctl is-active kernlock.service
    MAINPID=$($SUDO systemctl show -p MainPID --value kernlock.service)
    $SUDO kill -9 "$MAINPID" || true
    for i in $(seq 1 30); do
        if $SUDO systemctl is-active --quiet kernlock.service; then break; fi
        sleep 1
    done
    $SUDO systemctl is-active kernlock.service
    echo "[EVIDENCE] installed service restart and kill-9 recovery verified"
    echo "==> Remove + purge"
    $SUDO dpkg -r kernlock
    [ ! -e /usr/bin/kernlock ] || { echo "ERROR: binary remains after remove" >&2; exit 1; }
    [ -d /var/lib/kernlock ] || { echo "ERROR: state dir should survive remove" >&2; exit 1; }
    $SUDO dpkg --purge kernlock
    [ ! -e /var/lib/kernlock ] || { echo "ERROR: state dir remains after purge" >&2; exit 1; }
    trap - EXIT DEBUG
    echo "==> P15 installed-system phase passed"
}

echo "==> Running Linux Privileged Fanotify Execution Blocking Acceptance Test..."
if [ "$(id -u)" -eq 0 ]; then
    echo "==> Running with root (CAP_SYS_ADMIN)..."
    export KERNLOCK_REQUIRE_PRIVILEGED=1
    SUDO=""
    run_privileged_suite env KERNLOCK_REQUIRE_PRIVILEGED=1
    run_installed_system_phase
elif sudo -n true 2>/dev/null; then
    echo "==> Running with passwordless sudo (CAP_SYS_ADMIN)..."
    SUDO="sudo"
    run_privileged_suite sudo env KERNLOCK_REQUIRE_PRIVILEGED=1
    run_installed_system_phase
elif [ -t 0 ] && command -v sudo >/dev/null 2>&1; then
    echo "==> Interactive terminal detected. Prompting for sudo access to run kernel fanotify test..."
    if sudo -v; then
        run_privileged_suite sudo env KERNLOCK_REQUIRE_PRIVILEGED=1
    else
        echo "==> [SKIPPED] Sudo authentication failed. Unprivileged Diagnostic Only — Kernel protection not verified." >&2
        exit 77
    fi
else
    echo "==> [SKIPPED] Unprivileged Diagnostic Only — Kernel protection not verified."
    echo "==> Real kernel execution blocking requires CAP_SYS_ADMIN (root or interactive sudo)."
    echo "==> Executing test runner in diagnostic mode to verify graceful fallback handling without panic..."
    "$TEST_BIN" test_privileged_linux_fanotify_execution_blocking --exact --nocapture
    "$TEST_BIN" test_privileged_linux_fanotify_multi_mount_hotplug --exact --nocapture
    echo "==> Diagnostic check completed. NOTE: Kernel protection was NOT verified because CAP_SYS_ADMIN was absent."
    exit 77
fi

