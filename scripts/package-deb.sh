#!/usr/bin/env bash
set -euo pipefail

# KernLock Security - Debian Packaging Script
# Builds and packages the production daemon into a standard .deb package

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

VERSION="$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)"
[ -n "$VERSION" ] || { echo "version not found in Cargo.toml" >&2; exit 1; }
ARCH="$(uname -m)"

case "${ARCH}" in
    x86_64)
        DEB_ARCH="amd64"
        ;;
    aarch64|arm64)
        DEB_ARCH="arm64"
        ;;
    *)
        echo "Unsupported architecture: ${ARCH}" >&2
        exit 1
        ;;
esac

PACKAGE_NAME="kernlock"
PKG_DIR="${REPO_ROOT}/target/debian/${PACKAGE_NAME}_${VERSION}_${DEB_ARCH}"

echo "==> Building release binary for kernlock-daemon..."
cargo build --release -p kernlock-daemon

echo "==> Preparing Debian package directory layout..."
rm -rf "${PKG_DIR}"
mkdir -p "${PKG_DIR}/DEBIAN"
mkdir -p "${PKG_DIR}/usr/bin"
mkdir -p "${PKG_DIR}/lib/systemd/system"
mkdir -p "${PKG_DIR}/etc/kernlock"
mkdir -p "${PKG_DIR}/var/lib/kernlock"
mkdir -p "${PKG_DIR}/usr/share/doc/kernlock"

# Copy binary
cp "${REPO_ROOT}/target/release/kernlock" "${PKG_DIR}/usr/bin/kernlock"
chmod 0755 "${PKG_DIR}/usr/bin/kernlock"

# Copy systemd unit
cp "${REPO_ROOT}/packaging/systemd/kernlock.service" "${PKG_DIR}/lib/systemd/system/kernlock.service"
chmod 0644 "${PKG_DIR}/lib/systemd/system/kernlock.service"

# Copy default rules
cp "${REPO_ROOT}/rules/builtin_rules.yaml" "${PKG_DIR}/etc/kernlock/builtin_rules.yaml"
chmod 0644 "${PKG_DIR}/etc/kernlock/builtin_rules.yaml"

# Copy documentation
cp "${REPO_ROOT}/README.md" "${PKG_DIR}/usr/share/doc/kernlock/README.md"

# Generate control file
cat <<EOF > "${PKG_DIR}/DEBIAN/control"
Package: ${PACKAGE_NAME}
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${DEB_ARCH}
Depends: libc6 (>= 2.31)
Recommends: systemd
Maintainer: KernLock Security Team <support@kernlock.security>
Description: KernLock Endpoint Security Daemon (early-stage)
 Detect. Block. Explain.
 Early-stage Linux-first endpoint security daemon: fanotify execution
 blocking, static scanning and reversible quarantine. Not a complete
 antivirus and not production-ready; Windows/macOS native enforcement
 is build-verified only. YARA is not implemented.
EOF

# Generate postinst script
cat <<'EOF' > "${PKG_DIR}/DEBIAN/postinst"
#!/bin/sh
set -e

# Create secure state directory
mkdir -p /var/lib/kernlock/quarantine
chmod 0700 /var/lib/kernlock
chmod 0700 /var/lib/kernlock/quarantine

if [ "$1" != "configure" ]; then exit 0; fi
# Reload systemd and enable/start service if systemd is active.
# Respect an admin-masked unit: never force-enable it on upgrade.
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    if [ "$(systemctl is-enabled kernlock.service 2>/dev/null || true)" = "masked" ]; then
        # Admin-masked unit: respect it. Do not enable, start, or fail
        # the install; protection stays off until the admin unmasks.
        echo "WARNING: kernlock.service is masked; not enabling or starting it" >&2
        exit 0
    fi
    systemctl enable kernlock.service
    systemctl restart kernlock.service
    if ! systemctl is-active --quiet kernlock.service; then
        echo "ERROR: kernlock.service failed to activate after installation" >&2
        systemctl status kernlock.service --no-pager >&2 || true
        exit 1
    fi
fi

exit 0
EOF
chmod 0755 "${PKG_DIR}/DEBIAN/postinst"

# Generate prerm script
cat <<'EOF' > "${PKG_DIR}/DEBIAN/prerm"
#!/bin/sh
set -e

# On upgrade, stop (but do not disable) the daemon before unpack:
# a Protection-mode daemon fanotify-blocks dpkg writing its own new
# binary (kernlock.dpkg-new matches signatures in the binary), which
# made every upgrade fail. Policy mode persists in the state DB and
# postinst restarts the service, restoring enforcement. The tradeoff
# is a protection gap during the upgrade window itself.
# On remove/deconfigure, stop and disable.
case "$1" in
    upgrade)
        if [ -d /run/systemd/system ]; then
            systemctl stop kernlock.service || true
        fi
        ;;
    remove|deconfigure)
        if [ -d /run/systemd/system ]; then
            systemctl stop kernlock.service || true
            systemctl disable kernlock.service || true
        fi
        ;;
esac

exit 0
EOF
chmod 0755 "${PKG_DIR}/DEBIAN/prerm"

# Generate postrm script
cat <<'EOF' > "${PKG_DIR}/DEBIAN/postrm"
#!/bin/sh
set -e

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi

if [ "$1" = "purge" ]; then
    rm -rf /var/lib/kernlock
    rm -rf /etc/kernlock
    rm -rf /run/kernlock
fi

exit 0
EOF
chmod 0755 "${PKG_DIR}/DEBIAN/postrm"

printf '/etc/kernlock/builtin_rules.yaml\n' > "${PKG_DIR}/DEBIAN/conffiles"
(cd "${PKG_DIR}" && find usr lib etc -type f -exec md5sum {} + > DEBIAN/md5sums)
echo "==> Building Debian package..."
chmod 0755 "${PKG_DIR}/DEBIAN"
dpkg-deb --build --root-owner-group "${PKG_DIR}"

DEB_FILE="${REPO_ROOT}/target/debian/${PACKAGE_NAME}_${VERSION}_${DEB_ARCH}.deb"
echo "==> Package successfully created at: ${DEB_FILE}"
(cd "$(dirname "${DEB_FILE}")" && sha256sum "$(basename "${DEB_FILE}")" > "$(basename "${DEB_FILE}").sha256")
ls -lh "${DEB_FILE}"
dpkg -c "${DEB_FILE}"
