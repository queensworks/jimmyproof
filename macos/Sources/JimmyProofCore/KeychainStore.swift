import Foundation
import Security

public enum KeychainStore {
    private static let service = "com.jimmyproof.vpn"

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
        let data = Data(value.utf8)
        let q = baseQuery(key)
        let upd = SecItemUpdate(q as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if upd == errSecSuccess { return }
        if upd != errSecItemNotFound { throw NSError(domain: NSOSStatusErrorDomain, code: Int(upd)) }
        var add = q
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let st = SecItemAdd(add as CFDictionary, nil)
        guard st == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(st)) }
    }

    /// Atomically updates an existing item ONLY if it still exists and equals `expected` (never creates a new item).
    /// Prevents a stale handshake from resurrecting a burned profile or overwriting a newer deployment (JP-26 / JP-31).
    public static func updateIfMatching(expected: String, replacement: String, for key: Key) throws {
        guard let current = try loadStrict(for: key), current == expected else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(errSecItemNotFound),
                          userInfo: [NSLocalizedDescriptionKey: "Client profile was revoked or replaced during handshake"])
        }
        let st = SecItemUpdate(baseQuery(key) as CFDictionary, [kSecValueData as String: Data(replacement.utf8)] as CFDictionary)
        guard st == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(st)) }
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
        let st = SecItemDelete(baseQuery(key) as CFDictionary)
        guard st == errSecSuccess || st == errSecItemNotFound else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(st))
        }
    }
}
