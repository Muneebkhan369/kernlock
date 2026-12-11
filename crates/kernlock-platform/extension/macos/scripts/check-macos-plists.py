#!/usr/bin/env python3
"""Fail-loud consistency checks for the macOS system extension.

Verifies, using only the standard library (plistlib), that every place
which names the extension agrees:

  * Swift host constant `extensionBundleIdentifier`
    (host/SystemExtensionManager.swift)
  * `CFBundleIdentifier` in com.kernlock.security.dext/Info.plist
  * every `PRODUCT_BUNDLE_IDENTIFIER` in the Xcode project
  * the embedded bundle name `<bundle-id>.systemextension`
  * `KERNLOCK_EXTENSION_VERSION` in main.c vs CFBundleShortVersionString
  * Endpoint Security entitlement present and true in the dext
    entitlements; system-extension-install entitlement present and
    true in the host entitlements
  * CFBundlePackageType == SYSX and a non-empty
    NSSystemExtensionUsageDescription

With `--built-extension PATH` it additionally checks the *built*
.systemextension bundle's Contents/Info.plist bundle identifier and
version. CI runs that after xcodebuild and separately inspects the
signed entitlements with `codesign -d --entitlements :-`.

This proves source/bundle consistency only. It does NOT prove Apple
granted any entitlement, that signing used a real Team ID, or that the
extension can activate — those are runtime/BLOCKED items (see
../ACTIVATION_RUNBOOK.md).

Exit status: 0 = consistent, 1 = any mismatch (all mismatches printed).
"""

import argparse
import plistlib
import re
import sys
from pathlib import Path

MACOS_DIR = Path(__file__).resolve().parent.parent
EXPECTED_BUNDLE_ID = "com.kernlock.security.dext"
ES_ENTITLEMENT = "com.apple.developer.endpoint-security.client"
HOST_ENTITLEMENT = "com.apple.developer.system-extension.install"

errors = []


def check(condition, message):
    if condition:
        print(f"ok: {message}")
    else:
        errors.append(message)
        print(f"ERROR: {message}")


def load_plist(path):
    with open(path, "rb") as fh:
        return plistlib.load(fh)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--built-extension",
        metavar="PATH",
        help="path to a built .systemextension bundle to also verify",
    )
    args = parser.parse_args()

    info = load_plist(MACOS_DIR / "com.kernlock.security.dext" / "Info.plist")
    dext_ent = load_plist(
        MACOS_DIR / "com.kernlock.security.dext" / "kernlock.entitlements"
    )
    host_ent = load_plist(MACOS_DIR / "host" / "KernLockHost.entitlements")
    swift = (MACOS_DIR / "host" / "SystemExtensionManager.swift").read_text()
    pbxproj = (
        MACOS_DIR / "KernLockExtension.xcodeproj" / "project.pbxproj"
    ).read_text()
    main_c = (MACOS_DIR / "main.c").read_text()

    bundle_id = info.get("CFBundleIdentifier")
    check(
        bundle_id == EXPECTED_BUNDLE_ID,
        f"Info.plist CFBundleIdentifier == {EXPECTED_BUNDLE_ID} (got {bundle_id!r})",
    )
    check(
        info.get("CFBundlePackageType") == "SYSX",
        f"Info.plist CFBundlePackageType == SYSX (got {info.get('CFBundlePackageType')!r})",
    )
    usage = info.get("NSSystemExtensionUsageDescription") or ""
    check(bool(usage.strip()), "NSSystemExtensionUsageDescription is non-empty")

    m = re.search(r'extensionBundleIdentifier\s*=\s*"([^"]+)"', swift)
    check(m is not None, "Swift extensionBundleIdentifier constant found")
    if m:
        check(
            m.group(1) == bundle_id,
            f"Swift bundle id {m.group(1)!r} == Info.plist {bundle_id!r}",
        )

    pbx_ids = re.findall(r"PRODUCT_BUNDLE_IDENTIFIER\s*=\s*([^;\s]+)\s*;", pbxproj)
    check(len(pbx_ids) >= 1, "pbxproj PRODUCT_BUNDLE_IDENTIFIER present")
    for pbx_id in pbx_ids:
        check(
            pbx_id == bundle_id,
            f"pbxproj PRODUCT_BUNDLE_IDENTIFIER {pbx_id!r} == Info.plist {bundle_id!r}",
        )
    check(
        f"{bundle_id}.systemextension" in pbxproj,
        "pbxproj product name is <bundle-id>.systemextension",
    )
    check(
        "ENABLE_HARDENED_RUNTIME = YES" in pbxproj,
        "pbxproj enables hardened runtime (ENABLE_HARDENED_RUNTIME = YES)",
    )

    check(
        dext_ent.get(ES_ENTITLEMENT) is True,
        f"dext entitlements contain {ES_ENTITLEMENT}=true",
    )
    check(
        host_ent.get(HOST_ENTITLEMENT) is True,
        f"host entitlements contain {HOST_ENTITLEMENT}=true",
    )

    version = info.get("CFBundleShortVersionString")
    m = re.search(r'#define\s+KERNLOCK_EXTENSION_VERSION\s+"([^"]+)"', main_c)
    check(m is not None, "main.c KERNLOCK_EXTENSION_VERSION found")
    if m:
        check(
            m.group(1) == version,
            f"main.c version {m.group(1)!r} == CFBundleShortVersionString {version!r}",
        )

    if args.built_extension:
        built = Path(args.built_extension)
        built_info_path = built / "Contents" / "Info.plist"
        check(built_info_path.is_file(), f"built bundle has {built_info_path}")
        if built_info_path.is_file():
            built_info = load_plist(built_info_path)
            check(
                built_info.get("CFBundleIdentifier") == bundle_id,
                "built bundle CFBundleIdentifier "
                f"{built_info.get('CFBundleIdentifier')!r} == {bundle_id!r}",
            )
            check(
                built_info.get("CFBundleShortVersionString") == version,
                "built bundle version "
                f"{built_info.get('CFBundleShortVersionString')!r} == {version!r}",
            )
        check(
            built.name == f"{bundle_id}.systemextension",
            f"built bundle name {built.name!r} == {bundle_id}.systemextension",
        )
        macos_dir = built / "Contents" / "MacOS"
        check(macos_dir.is_dir(), f"built bundle has {macos_dir}")
        if macos_dir.is_dir():
            check(
                any(p.is_file() for p in macos_dir.iterdir()),
                "built bundle Contents/MacOS contains an executable",
            )

    if errors:
        print(f"\n{len(errors)} consistency error(s); failing.")
        return 1
    print("\nAll macOS plist/bundle consistency checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
