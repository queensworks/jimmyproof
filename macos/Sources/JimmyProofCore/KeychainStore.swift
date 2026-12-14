import CryptoKit
import Darwin
import Foundation
import Security

public enum KeychainStore {
    private static let service = "com.jimmyproof.vpn"

    private static func tag(_ value: String) -> Data {
        Data(SHA256.hash(data: Data(value.utf8)))
    }

    /// Process-shared POSIX file lock coordinating Keychain writers across JimmyProofApp and TunnelExtension (JP-34).
    /// Fails closed on signed builds if the shared App Group container cannot be resolved (never falls back to per-container temp dirs).
    private static func withExclusiveLock<T>(for key: Key, _ body: () throws -> T) throws -> T {
        guard key.isSharedWithTunnel else { return try body() }
        let dir: URL
        if let group = resolvedAccessGroup {
            guard let shared = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) else {
                throw NSError(domain: NSOSStatusErrorDomain, code: Int(errSecNotAvailable))
            }
            dir = shared
        } else {
            dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        }
        let lockPath = dir.appendingPathComponent("jimmyproof-keychain.lock").path
        let fd = open(lockPath, O_CREAT | O_RDWR, 0o600)
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        defer { close(fd) }
        guard flock(fd, LOCK_EX) == 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        defer { _ = flock(fd, LOCK_UN) }
        return try body()
    }

    /// Resolves `$(AppIdentifierPrefix)group.com.jimmyproof.vpn` from the signed app/extension Info.plist.
    /// Returns `nil` in unsigned/unprovisioned builds so dev runs don't fail with `-34018`.
    private static var resolvedAccessGroup: String? {
        guard let g = Bundle.main.object(forInfoDictionaryKey: "KeychainAccessGroup") as? String,
              !g.isEmpty, !g.contains("$("), g != "group.com.jimmyproof.vpn",
              g.hasSuffix(".group.com.jimmyproof.vpn") else { return nil }
        return g
    }

    /// Least-privilege Keychain separation (JP-08):
    /// Only `clientProfileJson` is shared with `TunnelExtension`; all cloud/deployment credentials stay app-only.
    public enum Key: String {
        case doApiToken = "do_api_token"
        case releaseUrl = "release_url"
        case releaseSha512 = "release_sha512"
        case activeBoxJson = "active_box_json"
        case pendingBoxJson = "pending_box_json"
        case inventoryClearInProgress = "inventory_clear_in_progress"
        case clientProfileJson = "client_profile_json"

        var isSharedWithTunnel: Bool { self == .clientProfileJson }
    }

    private static func baseQuery(_ key: Key) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key.rawValue,
        ]
        if key.isSharedWithTunnel, let group = resolvedAccessGroup {
            q[kSecAttrAccessGroup as String] = group
            q[kSecUseDataProtectionKeychain as String] = true
        }
        return q
    }

    public static func save(_ value: String, for key: Key) throws {
        try withExclusiveLock(for: key) {
            let data = Data(value.utf8)
            let attrs: [String: Any] = [kSecValueData as String: data, kSecAttrGeneric as String: tag(value)]
            let q = baseQuery(key)
            let upd = SecItemUpdate(q as CFDictionary, attrs as CFDictionary)
            if upd == errSecSuccess { return }
            if upd != errSecItemNotFound { throw NSError(domain: NSOSStatusErrorDomain, code: Int(upd)) }
            var add = q
            add[kSecValueData as String] = data
            add[kSecAttrGeneric as String] = tag(value)
            add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            let st = SecItemAdd(add as CFDictionary, nil)
            guard st == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(st)) }
        }
    }

    /// Atomically updates an existing item in `securityd` ONLY if its `kSecAttrGeneric` SHA-256 tag still matches `expected`.
    /// Never calls `SecItemAdd`, eliminating TOCTOU against concurrent Burn or redeployment (JP-26 / JP-31).
    public static func updateIfMatching(expected: String, replacement: String, for key: Key) throws {
        try withExclusiveLock(for: key) {
            var q = baseQuery(key)
            q[kSecAttrGeneric as String] = tag(expected)
            let attrs: [String: Any] = [kSecValueData as String: Data(replacement.utf8), kSecAttrGeneric as String: tag(replacement)]
            let st = SecItemUpdate(q as CFDictionary, attrs as CFDictionary)
            guard st == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(st)) }
        }
    }

    /// Explicitly migrates a pre-d1e6fee untagged Keychain item under a process-shared `flock(LOCK_EX)` by attaching
    /// `kSecAttrGeneric = SHA256(value)` without modifying `kSecValueData` and without calling `SecItemAdd` (JP-34).
    /// Fails closed if an existing non-empty tag does not match the stored data.
    public static func migrateLegacyTagIfNeeded(for key: Key) throws {
        try withExclusiveLock(for: key) {
            var q = baseQuery(key)
            q[kSecReturnData as String] = true
            q[kSecReturnAttributes as String] = true
            q[kSecReturnPersistentRef as String] = true
            q[kSecMatchLimit as String] = kSecMatchLimitOne
            var out: AnyObject?
            let st = SecItemCopyMatching(q as CFDictionary, &out)
            if st == errSecItemNotFound { return }
            guard st == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(st)) }
            guard let dict = out as? [String: Any],
                  let d = dict[kSecValueData as String] as? Data,
                  let value = String(data: d, encoding: .utf8),
                  let pref = dict[kSecValuePersistentRef as String] as? Data else {
                throw NSError(domain: NSOSStatusErrorDomain, code: Int(errSecDecode))
            }
            let expectedTag = tag(value)
            if let existingTag = dict[kSecAttrGeneric as String] as? Data, !existingTag.isEmpty {
                guard existingTag == expectedTag else {
                    throw NSError(domain: NSOSStatusErrorDomain, code: Int(errSecVerifyFailed))
                }
                return
            }
            var updQuery: [String: Any] = [kSecValuePersistentRef as String: pref]
            if key.isSharedWithTunnel, resolvedAccessGroup != nil {
                updQuery[kSecUseDataProtectionKeychain as String] = true
            }
            let updAttrs: [String: Any] = [kSecAttrGeneric as String: expectedTag]
            let upd = SecItemUpdate(updQuery as CFDictionary, updAttrs as CFDictionary)
            guard upd == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(upd)) }
        }
    }

    public static func loadStrict(for key: Key) throws -> String? {
        var q = baseQuery(key)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: AnyObject?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        if st == errSecItemNotFound { return nil }
        guard st == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(st)) }
        guard let d = out as? Data, let s = String(data: d, encoding: .utf8) else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(errSecDecode))
        }
        return s
    }

    public static func load(for key: Key) -> String? {
        try? loadStrict(for: key)
    }

    public static func delete(for key: Key) throws {
        try withExclusiveLock(for: key) {
            let st = SecItemDelete(baseQuery(key) as CFDictionary)
            guard st == errSecSuccess || st == errSecItemNotFound else {
                throw NSError(domain: NSOSStatusErrorDomain, code: Int(st))
            }
        }
    }
}
