// KernLock — macOS System Extension activation host.
//
// This file is the host-app side of the Endpoint Security system
// extension (`com.kernlock.security.dext`). It must be compiled into the
// signed host application (KernLock.app) that embeds the extension at:
//
//   KernLock.app/Contents/Library/SystemExtensions/
//       com.kernlock.security.dext.systemextension
//
// Honesty contract:
//   * `didFinishWithResult(.completed)` means macOS finished the
//     activation/deactivation *request*. It does NOT prove the
//     Endpoint Security client created a client, subscribed, has Full
//     Disk Access, or is enforcing. Protection may only be reported
//     Active from the daemon's validated ES heartbeat (see main.c and
//     crates/kernlock-platform/src/macos.rs).
//   * No status in this file is ever fabricated: every state below is
//     driven by an OSSystemExtensionRequest delegate callback or by
//     submitting a request. There is no timer, cache, or default that
//     promotes the extension to "active".
//   * Runtime activation is BLOCKED until Apple grants
//     `com.apple.developer.endpoint-security.client` to a real Team ID,
//     the host is signed with `com.apple.developer.system-extension.install`
//     (see KernLockHost.entitlements), notarized, and a user/MDM approves
//     the extension on a real Mac. CI only type-checks this file
//     (`swiftc -typecheck`); it never activates anything.

import Foundation
import SystemExtensions

/// Observable lifecycle state of an activation/deactivation request.
///
/// Deliberately has no `active`/`enforcing` case: request completion is
/// not enforcement health.
public enum SystemExtensionActivationStatus: Equatable {
    /// No request has been submitted by this manager instance.
    case unknown
    /// Activation request submitted; waiting for macOS / the user.
    case activationRequested
    /// Deactivation request submitted; waiting for macOS / the user.
    case deactivationRequested
    /// macOS requires the user to approve in
    /// System Settings > Privacy & Security. Not installed yet.
    case needsUserApproval
    /// Request accepted but only takes effect after a reboot.
    /// Not active until then (and until the ES heartbeat proves it).
    case willCompleteAfterReboot
    /// Activation request completed. The extension *should* be loaded
    /// by launchd; ES health is still unproven (daemon heartbeat decides).
    case activationCompleted
    /// Deactivation request completed.
    case deactivationCompleted
    /// A replacement was offered and declined (see replacement policy).
    case replacementDeclined(existingVersion: String, newVersion: String)
    /// Request failed. `code` is the raw `OSSystemExtensionError.Code`
    /// value when available, otherwise the NSError code.
    case failed(message: String, code: Int)
}

/// Submits `OSSystemExtensionRequest` activation/deactivation requests
/// for the KernLock Endpoint Security extension and reports delegate
/// outcomes verbatim.
///
/// Threading: requests are submitted on the main queue (the queue passed
/// to `OSSystemExtensionRequest`), and `onStatusChange` is invoked on
/// that same queue. Retain this object for the lifetime of a request;
/// `OSSystemExtensionRequest.delegate` is weak.
@available(macOS 10.15, *)
public final class SystemExtensionManager: NSObject, OSSystemExtensionRequestDelegate {

    /// Must match, character for character:
    ///   * `CFBundleIdentifier` in
    ///     `com.kernlock.security.dext/Info.plist`
    ///   * `PRODUCT_BUNDLE_IDENTIFIER` in
    ///     `KernLockExtension.xcodeproj/project.pbxproj`
    ///   * the embedded bundle name
    ///     `com.kernlock.security.dext.systemextension`
    /// `scripts/check-macos-plists.py` enforces this in CI.
    public static let extensionBundleIdentifier = "com.kernlock.security.dext"

    /// Called on the main queue for every status transition.
    public var onStatusChange: ((SystemExtensionActivationStatus) -> Void)?

    public private(set) var status: SystemExtensionActivationStatus = .unknown {
        didSet { onStatusChange?(status) }
    }

    /// Which kind of request is in flight, so `didFinishWithResult`
    /// can be reported as activation vs. deactivation completion.
    private enum PendingRequest {
        case activation
        case deactivation
    }
    private var pending: PendingRequest?

    public override init() {
        super.init()
    }

    /// Ask macOS to activate (install/load) the embedded extension.
    ///
    /// This only submits the request. The outcome arrives via the
    /// delegate: `needsUserApproval`, `willCompleteAfterReboot`,
    /// `activationCompleted`, or `failed`. Callers must not treat
    /// submission as success.
    public func activate() {
        let request = OSSystemExtensionRequest.activationRequest(
            forExtensionWithIdentifier: Self.extensionBundleIdentifier,
            queue: .main
        )
        request.delegate = self
        pending = .activation
        status = .activationRequested
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    /// Ask macOS to deactivate (unload/uninstall) the extension.
    /// Same asynchronous contract as `activate()`.
    public func deactivate() {
        let request = OSSystemExtensionRequest.deactivationRequest(
            forExtensionWithIdentifier: Self.extensionBundleIdentifier,
            queue: .main
        )
        request.delegate = self
        pending = .deactivation
        status = .deactivationRequested
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    // MARK: - Replacement policy

    /// Decide whether `newVersion` may replace `existingVersion`.
    ///
    /// Pure and unit-testable in principle: replace only when the new
    /// bundle version is strictly greater, comparing dot-separated
    /// numeric components. Equal or older versions are declined so a
    /// stale host app cannot silently downgrade the ES client.
    /// Non-numeric components compare as 0, which fails closed
    /// (declines) for malformed versions rather than replacing blindly.
    public static func shouldReplace(existingVersion: String, newVersion: String) -> Bool {
        func components(_ version: String) -> [Int] {
            version.split(separator: ".").map { Int($0) ?? 0 }
        }
        let existing = components(existingVersion)
        let new = components(newVersion)
        for index in 0..<max(existing.count, new.count) {
            let e = index < existing.count ? existing[index] : 0
            let n = index < new.count ? new[index] : 0
            if n != e { return n > e }
        }
        return false
    }

    // MARK: - OSSystemExtensionRequestDelegate

    public func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension ext: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        // Defensive: never replace a different extension than ours,
        // even though macOS should only ask about our identifier.
        guard existing.bundleIdentifier == Self.extensionBundleIdentifier,
              ext.bundleIdentifier == Self.extensionBundleIdentifier else {
            status = .failed(
                message: "Replacement offered for unexpected bundle identifier "
                    + "\(existing.bundleIdentifier) -> \(ext.bundleIdentifier)",
                code: -1
            )
            return .cancel
        }
        if Self.shouldReplace(existingVersion: existing.bundleVersion,
                              newVersion: ext.bundleVersion) {
            return .replace
        }
        status = .replacementDeclined(
            existingVersion: existing.bundleVersion,
            newVersion: ext.bundleVersion
        )
        pending = nil
        return .cancel
    }

    public func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        // The user must approve in System Settings > Privacy & Security
        // (or an MDM `com.apple.system-extension.install` profile must
        // pre-approve). Until then the extension is NOT loaded and
        // protection is NOT active.
        status = .needsUserApproval
    }

    public func request(
        _ request: OSSystemExtensionRequest,
        didFinishWithResult result: OSSystemExtensionRequest.Result
    ) {
        switch result {
        case .completed:
            // Request completed — not proof of ES enforcement. The
            // daemon heartbeat remains the only Active signal.
            status = (pending == .deactivation)
                ? .deactivationCompleted
                : .activationCompleted
        case .willCompleteAfterReboot:
            status = .willCompleteAfterReboot
        @unknown default:
            status = .failed(
                message: "Unknown OSSystemExtensionRequest result: \(result.rawValue)",
                code: Int(result.rawValue)
            )
        }
        pending = nil
    }

    public func request(
        _ request: OSSystemExtensionRequest,
        didFailWithError error: Error
    ) {
        // Surface Apple's error verbatim (e.g. missing entitlement,
        // extension not found in the host bundle, user denial). Never
        // convert a failure into a success-like state.
        let nsError = error as NSError
        status = .failed(message: nsError.localizedDescription, code: nsError.code)
        pending = nil
    }
}
