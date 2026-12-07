import Foundation
import OSLog

public struct PendingBox: Codable, Sendable {
    public let boxTag: String
    public let dropletName: String?
    public let dropletId: UInt64?
    public let firewallId: String
    public let region: String
    public let accountUuid: String?
    public let teamUuid: String?
}

public struct DeployedBox: Codable, Sendable {
    public let dropletId: UInt64
    public let firewallId: String
    public let boxTag: String?
    public let dropletName: String?
    public let region: String
    public let publicIpv4: String
    public let accountUuid: String?
    public let teamUuid: String?
}

private struct DoAccountResp: Decodable {
    struct Team: Decodable { let uuid: String }
    struct A: Decodable { let uuid: String; let team: Team? }
    let account: A
}
private struct DoFirewallResp: Decodable { struct FW: Decodable { let id: String }; let firewall: FW }
private struct DoDropletCreateResp: Decodable { struct D: Decodable { let id: UInt64 }; let droplet: D }
private struct DoDropletGetResp: Decodable {
    struct V4: Decodable { let ip_address: String; let type: String }
    struct Nets: Decodable { let v4: [V4] }
    struct D: Decodable { let id: UInt64; let status: String; let networks: Nets }
    let droplet: D
}
private struct DoDropletListResp: Decodable {
    struct D: Decodable { let id: UInt64; let name: String }
    let droplets: [D]
}

/// Thin DigitalOcean REST v2 client with account binding, strict typed decoding, and recorded-ID-only destruction (JP-02/JP-14).
public struct DigitalOceanAPI: Sendable {
    private let token: String
    private let session = URLSession(configuration: .ephemeral)
    private let baseURL = URL(string: "https://api.digitalocean.com/v2")!
    private static let log = Logger(subsystem: "com.jimmyproof.vpn.app", category: "do-api")

    public init(token: String) { self.token = token }

    private func fetchAccount() async throws -> (user: String, team: String?) {
        let data = try await requestData("GET", "/account")
        let acct = try JSONDecoder().decode(DoAccountResp.self, from: data).account
        return (acct.uuid, acct.team?.uuid)
    }

    private func verifyAccount(expectedUser: String?, expectedTeam: String?) async throws {
        guard let expectedUser else { return }
        let actual = try await fetchAccount()
        guard actual.user == expectedUser else {
            throw NSError(domain: "DigitalOceanAPI", code: 403,
                          userInfo: [NSLocalizedDescriptionKey: "DO token belongs to a different user account; refusing to touch deployment"])
        }
        guard actual.team == expectedTeam else {
            throw NSError(domain: "DigitalOceanAPI", code: 403,
                          userInfo: [NSLocalizedDescriptionKey: "DO token belongs to a different team/personal context; refusing to touch deployment"])
        }
    }

    public func spinUpSealedBox(
        region: String,
        cloudInitYaml: String,
        onPending: @MainActor @Sendable (PendingBox) throws -> Void
    ) async throws -> DeployedBox {
        let acct = try await fetchAccount()
        let deployId = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let boxTag = "jp-\(deployId)"
        let dropletName = "jimmyproof-\(region)-\(deployId.prefix(12))"

        // 0. Create unique per-deployment tag first (DO /v2/firewalls requires pre-existing tags)
        _ = try await requestData("POST", "/tags", body: ["name": boxTag])

        // 1. Create Cloud Firewall FIRST (UDP/443 only, zero TCP, ICMP omits `ports`)
        let fwBody: [String: Any] = [
            "name": "jimmyproof-\(deployId.prefix(12))",
            "tags": [boxTag],
            "inbound_rules": [["protocol": "udp", "ports": "\(VerifiedPolicy.vpnPort)", "sources": ["addresses": ["0.0.0.0/0"]]]],
            "outbound_rules": [
                ["protocol": "tcp", "ports": "1-65535", "destinations": ["addresses": ["0.0.0.0/0"]]],
                ["protocol": "udp", "ports": "1-65535", "destinations": ["addresses": ["0.0.0.0/0"]]],
                ["protocol": "icmp", "destinations": ["addresses": ["0.0.0.0/0"]]],
            ],
        ]
        let fwData = try await requestData("POST", "/firewalls", body: fwBody)
        let firewallId = try JSONDecoder().decode(DoFirewallResp.self, from: fwData).firewall.id

        // Persist pending transaction (bound to user + team) BEFORE creating the Droplet.
        let pending = PendingBox(boxTag: boxTag, dropletName: dropletName, dropletId: nil, firewallId: firewallId, region: region, accountUuid: acct.user, teamUuid: acct.team)
        try await onPending(pending)

        // 2. Create sealed Droplet (zero SSH keys, ipv6=false, tagged to Firewall)
        var createdDropletId: UInt64?
        do {
            let dropBody: [String: Any] = [
                "name": dropletName, "region": region,
                "size": "s-1vcpu-512mb-10gb", "image": "ubuntu-24-04-x64",
                "ssh_keys": [], "backups": false, "ipv6": false, "monitoring": false,
                "user_data": cloudInitYaml, "tags": ["jimmyproof", "sealed", boxTag],
            ]
            let dData = try await requestData("POST", "/droplets", body: dropBody)
            let id = try JSONDecoder().decode(DoDropletCreateResp.self, from: dData).droplet.id
            createdDropletId = id
            // Persist the returned Droplet ID immediately before polling!
            try await onPending(PendingBox(boxTag: boxTag, dropletName: dropletName, dropletId: id, firewallId: firewallId, region: region, accountUuid: acct.user, teamUuid: acct.team))
            let ip = try await waitForActiveIPv4(dropletId: id)
            return DeployedBox(dropletId: id, firewallId: firewallId, boxTag: boxTag, dropletName: dropletName, region: region, publicIpv4: ip, accountUuid: acct.user, teamUuid: acct.team)
        } catch {
            if let id = createdDropletId {
                let partial = DeployedBox(dropletId: id, firewallId: firewallId, boxTag: boxTag, dropletName: dropletName, region: region, publicIpv4: "", accountUuid: acct.user, teamUuid: acct.team)
                _ = try? await destroyBox(partial)
            }
            throw error
        }
    }

    public func reconcileAndDestroy(_ pending: PendingBox) async throws {
        if let id = pending.dropletId {
            // Known ID persisted before polling: delete ONLY this exact ID!
            try await destroyBox(DeployedBox(dropletId: id, firewallId: pending.firewallId, boxTag: pending.boxTag, dropletName: pending.dropletName, region: pending.region, publicIpv4: "", accountUuid: pending.accountUuid, teamUuid: pending.teamUuid))
            return
        }
        try await verifyAccount(expectedUser: pending.accountUuid, expectedTeam: pending.teamUuid)
        let matches = try await listDroplets(tag: pending.boxTag)
        guard matches.count <= 1 else {
            throw NSError(domain: "DigitalOceanAPI", code: 409,
                          userInfo: [NSLocalizedDescriptionKey: "Multiple droplets matched tag \(pending.boxTag); refusing automatic delete and retaining firewall"])
        }
        if let d = matches.first {
            guard let expectedName = pending.dropletName, d.name == expectedName else {
                throw NSError(domain: "DigitalOceanAPI", code: 409,
                              userInfo: [NSLocalizedDescriptionKey: "Droplet name mismatch; refusing delete and retaining firewall"])
            }
            _ = try await requestData("DELETE", "/droplets/\(d.id)", allow404: true)
        }
        var remaining = try await listDroplets(tag: pending.boxTag)
        for _ in 0..<10 where !remaining.isEmpty {
            try await Task.sleep(nanoseconds: 1_000_000_000)
            remaining = try await listDroplets(tag: pending.boxTag)
        }
        guard remaining.isEmpty else {
            throw NSError(domain: "DigitalOceanAPI", code: 409,
                          userInfo: [NSLocalizedDescriptionKey: "Droplet still present for tag \(pending.boxTag); retaining firewall"])
        }
        _ = try await requestData("DELETE", "/firewalls/\(pending.firewallId)", allow404: true)
    }

    /// Destroys ONLY the recorded `dropletId` under the bound account/team, confirms 404, and only then deletes `firewallId`.
    public func destroyBox(_ box: DeployedBox) async throws {
        try await verifyAccount(expectedUser: box.accountUuid, expectedTeam: box.teamUuid)
        _ = try await requestData("DELETE", "/droplets/\(box.dropletId)", allow404: true)
        var checkStatus = 0
        for _ in 0..<10 {
            (_, checkStatus) = try await requestRaw("GET", "/droplets/\(box.dropletId)", allow404: true)
            if checkStatus == 404 { break }
            try await Task.sleep(nanoseconds: 1_000_000_000)
        }
        guard checkStatus == 404 else {
            throw NSError(domain: "DigitalOceanAPI", code: 409,
                          userInfo: [NSLocalizedDescriptionKey: "Droplet \(box.dropletId) still exists (HTTP \(checkStatus)); retaining firewall"])
        }
        _ = try await requestData("DELETE", "/firewalls/\(box.firewallId)", allow404: true)
    }

    private func listDroplets(tag: String) async throws -> [DoDropletListResp.D] {
        let data = try await requestData("GET", "/droplets", queryItems: [URLQueryItem(name: "tag_name", value: tag)])
        return try JSONDecoder().decode(DoDropletListResp.self, from: data).droplets
    }

    private func waitForActiveIPv4(dropletId: UInt64) async throws -> String {
        for _ in 0..<45 {
            let data = try await requestData("GET", "/droplets/\(dropletId)")
            let d = try JSONDecoder().decode(DoDropletGetResp.self, from: data).droplet
            if d.status == "active", let ip = d.networks.v4.first(where: { $0.type == "public" })?.ip_address {
                return ip
            }
            try await Task.sleep(nanoseconds: 2_000_000_000)
        }
        throw URLError(.timedOut)
    }

    @discardableResult
    private func requestData(
        _ method: String, _ path: String, queryItems: [URLQueryItem] = [],
        body: [String: Any]? = nil, allow404: Bool = false
    ) async throws -> Data {
        try await requestRaw(method, path, queryItems: queryItems, body: body, allow404: allow404).0
    }

    private func requestRaw(
        _ method: String, _ path: String, queryItems: [URLQueryItem] = [],
        body: [String: Any]? = nil, allow404: Bool = false
    ) async throws -> (Data, Int) {
        var comps = URLComponents(url: baseURL.appendingPathComponent(path), resolvingAgainstBaseURL: false)!
        if !queryItems.isEmpty { comps.queryItems = queryItems }
        var req = URLRequest(url: comps.url!)
        req.httpMethod = method
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let body { req.httpBody = try JSONSerialization.data(withJSONObject: body) }
        let start = Date()
        let (data, resp) = try await session.data(for: req)
        let ms = Int(Date().timeIntervalSince(start) * 1000)
        guard let http = resp as? HTTPURLResponse else { throw URLError(.badServerResponse) }
        guard (200..<300).contains(http.statusCode) || (allow404 && http.statusCode == 404) else {
            let detail = String(data: data.prefix(200), encoding: .utf8) ?? ""
            Self.log.error("DO \(method, privacy: .public) \(path, privacy: .private) -> HTTP \(http.statusCode) (\(ms)ms): \(detail, privacy: .private)")
            throw NSError(domain: "DigitalOceanAPI", code: http.statusCode,
                          userInfo: [NSLocalizedDescriptionKey: "DO API \(http.statusCode): \(detail)"])
        }
        Self.log.info("DO \(method, privacy: .public) \(path, privacy: .private) -> HTTP \(http.statusCode) (\(ms)ms)")
        return (data, http.statusCode)
    }
}
