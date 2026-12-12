#!/bin/bash
# KernLock macOS packaging: embed + sign + notarize KernLock.app with its
# Endpoint Security system extension.
#
# STATUS: script is real, but a distributable build is BLOCKED until
# Apple grants the restricted entitlements to a real Team ID:
#   * com.apple.developer.endpoint-security.client   (on the dext)
#       Request: https://developer.apple.com/contact/request/endpoint-security/
#       Apple reviews the use case; approval is bound to the Team ID and
#       surfaced as a capability on the App ID / provisioning profile.
#       Without the grant, es_new_client returns
#       ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED at runtime no matter how
#       the bundle is signed.
#   * com.apple.developer.system-extension.install    (on the host app)
#       Required for OSSystemExtensionRequest activation.
#
# Placeholders (script refuses to run while any remain):
#   KERNLOCK_TEAM_ID        e.g. ABCDE12345          (REPLACE_WITH_TEAM_ID)
#   KERNLOCK_SIGN_IDENTITY  "Developer ID Application: <Org> (<TEAM_ID>)"
#   KERNLOCK_HOST_APP       path to built KernLock.app (Tauri bundle)
#   KERNLOCK_NOTARY_PROFILE notarytool keychain profile name
#                           (xcrun notarytool store-credentials ...)
#
# Signing order matters — inside-out, never --deep for signing:
#   1. .systemextension (dext entitlements, hardened runtime, timestamp)
#   2. embed into KernLock.app/Contents/Library/SystemExtensions/
#   3. host app (host entitlements, hardened runtime, timestamp)
#   4. verify (codesign --verify --deep --strict is for *verification*)
#   5. notarize the zipped app, then staple the ticket to the .app
#
# Usage:
#   package-macos.sh --check   # plist consistency + bash syntax only;
#                              # works anywhere python3 exists, signs nothing
#   KERNLOCK_TEAM_ID=... KERNLOCK_SIGN_IDENTITY=... \
#   KERNLOCK_HOST_APP=path/to/KernLock.app \
#   KERNLOCK_NOTARY_PROFILE=... package-macos.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MACOS_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BUNDLE_ID="com.kernlock.security.dext"
DEXT_NAME="${BUNDLE_ID}.systemextension"
DEXT_ENTITLEMENTS="$MACOS_DIR/com.kernlock.security.dext/kernlock.entitlements"
HOST_ENTITLEMENTS="$MACOS_DIR/host/KernLockHost.entitlements"

if [[ "${1:-}" == "--check" ]]; then
    python3 "$SCRIPT_DIR/check-macos-plists.py"
    echo "check-only: nothing signed, embedded, or notarized."
    exit 0
fi

TEAM_ID="${KERNLOCK_TEAM_ID:-REPLACE_WITH_TEAM_ID}"
SIGN_IDENTITY="${KERNLOCK_SIGN_IDENTITY:-Developer ID Application: REPLACE_WITH_ORG (REPLACE_WITH_TEAM_ID)}"
HOST_APP="${KERNLOCK_HOST_APP:-}"
NOTARY_PROFILE="${KERNLOCK_NOTARY_PROFILE:-REPLACE_WITH_NOTARY_PROFILE}"

fail() { echo "ERROR: $*" >&2; exit 1; }

[[ "$(uname -s)" == "Darwin" ]] || fail "packaging must run on macOS (codesign/xcodebuild/notarytool); use --check elsewhere"
[[ "$TEAM_ID" != "REPLACE_WITH_TEAM_ID" ]] || fail "KERNLOCK_TEAM_ID is still the placeholder REPLACE_WITH_TEAM_ID — a real Apple Developer Team ID with the Endpoint Security entitlement grant is required (BLOCKED without it)"
[[ "$SIGN_IDENTITY" != *REPLACE_WITH* ]] || fail "KERNLOCK_SIGN_IDENTITY still contains a placeholder"
[[ "$SIGN_IDENTITY" == *"$TEAM_ID"* ]] || fail "KERNLOCK_SIGN_IDENTITY must name team $TEAM_ID"
[[ -n "$HOST_APP" && -d "$HOST_APP" ]] || fail "KERNLOCK_HOST_APP must point at a built KernLock.app bundle"
[[ "$NOTARY_PROFILE" != "REPLACE_WITH_NOTARY_PROFILE" ]] || fail "KERNLOCK_NOTARY_PROFILE is still a placeholder; create one with: xcrun notarytool store-credentials <profile> --apple-id <id> --team-id $TEAM_ID"

# Source consistency first; never package a mismatched bundle id.
python3 "$SCRIPT_DIR/check-macos-plists.py"

BUILD_DIR="$MACOS_DIR/build"
echo "==> Building system extension (Release, team $TEAM_ID)"
xcodebuild -project "$MACOS_DIR/KernLockExtension.xcodeproj" \
    -target KernLockExtension \
    -configuration Release \
    DEVELOPMENT_TEAM="$TEAM_ID" \
    CODE_SIGN_IDENTITY="$SIGN_IDENTITY" \
    SYMROOT="$BUILD_DIR"

DEXT_PATH="$BUILD_DIR/Release/$DEXT_NAME"
[[ -d "$DEXT_PATH" ]] || fail "built extension not found at $DEXT_PATH"
python3 "$SCRIPT_DIR/check-macos-plists.py" --built-extension "$DEXT_PATH"

echo "==> Signing extension (hardened runtime + ES entitlements)"
codesign --force --verify --verbose \
    --sign "$SIGN_IDENTITY" \
    --entitlements "$DEXT_ENTITLEMENTS" \
    --options runtime \
    --timestamp \
    "$DEXT_PATH"
# The embedded entitlement string must actually be in the signature.
codesign -d --entitlements :- "$DEXT_PATH" 2>/dev/null \
    | grep -q "com.apple.developer.endpoint-security.client" \
    || fail "signed extension lacks embedded Endpoint Security entitlement"

echo "==> Embedding into $HOST_APP/Contents/Library/SystemExtensions/"
EMBED_DIR="$HOST_APP/Contents/Library/SystemExtensions"
mkdir -p "$EMBED_DIR"
rm -rf "$EMBED_DIR/$DEXT_NAME"
cp -R "$DEXT_PATH" "$EMBED_DIR/$DEXT_NAME"

echo "==> Signing host app (hardened runtime + system-extension.install)"
codesign --force --verify --verbose \
    --sign "$SIGN_IDENTITY" \
    --entitlements "$HOST_ENTITLEMENTS" \
    --options runtime \
    --timestamp \
    "$HOST_APP"

echo "==> Verifying signatures"
codesign --verify --deep --strict --verbose=2 "$HOST_APP"
spctl --assess --type execute --verbose "$HOST_APP" || \
    echo "NOTE: spctl assessment failed pre-notarization (expected until stapled)."

echo "==> Notarizing"
ZIP_PATH="$BUILD_DIR/KernLock-notarize.zip"
rm -f "$ZIP_PATH"
ditto -c -k --keepParent "$HOST_APP" "$ZIP_PATH"
xcrun notarytool submit "$ZIP_PATH" \
    --keychain-profile "$NOTARY_PROFILE" \
    --wait
xcrun stapler staple "$HOST_APP"
xcrun stapler validate "$HOST_APP"

echo "Done: $HOST_APP (extension embedded, signed inside-out, notarized, stapled)."
echo "Activation still requires user/MDM approval + Full Disk Access on the"
echo "target Mac; see ../ACTIVATION_RUNBOOK.md. Do not claim protection is"
echo "Active until the daemon reports a validated ES heartbeat."
