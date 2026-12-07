import AppKit
import Foundation
import NetworkExtension
import OSLog
import SwiftUI
import JimmyProofCore
#if canImport(JimmyProofTunnel)
import JimmyProofTunnel
#endif

@MainActor
final class VPNViewModel: ObservableObject {
    @Published var isConnected = false
    @Published var isBusy = false
    @Published var statusText = "Unbolted · No Box"
    @Published var selectedRegion = "nyc3"
    @Published var activeBox: DeployedBox?
    @Published var pendingBox: PendingBox?
    @Published var doApiTokenInput = ""
    @Published var releaseUrlInput = ""
    @Published var releaseSha512Input = ""
    @Published var showSetup = false
    @Published var storageBlocked = false
    @Published var errorMessage: String?

    let regions = ["nyc3", "sfo3", "ams3", "fra1", "lon1", "sgp1"]
    private let log = Logger(subsystem: "com.jimmyproof.vpn.app", category: "app")
    private var vpnManager: NETunnelProviderManager?
    private var isBootRetrying = false

    var isConfigured: Bool {
        !doApiTokenInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
        !releaseUrlInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
        releaseSha512Input.trimmingCharacters(in: .whitespacesAndNewlines).count == 128
    }

    init() {
        doApiTokenInput = KeychainStore.load(for: .doApiToken) ?? ""
        releaseUrlInput = KeychainStore.load(for: .releaseUrl) ?? ""
        releaseSha512Input = KeychainStore.load(for: .releaseSha512) ?? ""
        showSetup = !isConfigured
        do {
            if let raw = try KeychainStore.loadStrict(for: .activeBoxJson) {
                activeBox = try JSONDecoder().decode(DeployedBox.self, from: Data(raw.utf8))
            }
        } catch {
            storageBlocked = true
            errorMessage = "Unreadable saved box record; refusing new deployment: \(error.localizedDescription)"
        }
        do {
            if let raw = try KeychainStore.loadStrict(for: .pendingBoxJson) {
                pendingBox = try JSONDecoder().decode(PendingBox.self, from: Data(raw.utf8))
            }
        } catch {
            storageBlocked = true
            errorMessage = "Unreadable pending box record; refusing new deployment: \(error.localizedDescription)"
        }
        _ = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.syncCurrentManagerStatus() }
        }
        log.info("JimmyProofApp init: configured=\(self.isConfigured) activeBox=\(self.activeBox?.dropletId ?? 0) pendingBox=\(self.pendingBox != nil)")
        Task { @MainActor in await self.loadManagerOnce() }
    }

    private func loadManagerOnce() async {
        vpnManager = (try? await NETunnelProviderManager.loadAllFromPreferences())?.first
        syncCurrentManagerStatus()
    }

    private func syncCurrentManagerStatus() {
        guard let conn = vpnManager?.connection else {
            isConnected = false
            statusText = activeBox == nil ? "Unbolted · No Box" : "Box Warm · Disconnected"
            return
        }
        syncStatus(conn.status, conn: conn)
    }

    private func syncStatus(_ status: NEVPNStatus, conn: NEVPNConnection) {
        log.info("VPN status changed: \(status.rawValue) (bootRetrying=\(self.isBootRetrying))")
        switch status {
        case .connected:
            isConnected = true
            errorMessage = nil
            statusText = activeBox.map { "Bolted (\($0.region) · \($0.publicIpv4))" } ?? "Bolted"
        case .connecting, .reasserting:
            isConnected = false
            statusText = "3/3 · MLKEM1024 + ML-DSA-87 handshake…"
        case .disconnecting:
            isConnected = false
            statusText = "Disconnecting…"
        default:
            isConnected = false
            if !isBootRetrying {
                statusText = activeBox == nil ? "Unbolted · No Box" : "Box Warm · Disconnected"
                conn.fetchLastDisconnectError { [weak self] err in
                    if let err {
                        Task { @MainActor in
                            self?.log.error("Tunnel disconnect error: \(err.localizedDescription, privacy: .public)")
                            if self?.isBootRetrying == false { self?.errorMessage = err.localizedDescription }
                        }
                    }
                }
            }
        }
    }

    func saveSettings() {
        let tok = doApiTokenInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let url = releaseUrlInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let sha = releaseSha512Input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !tok.isEmpty, url.hasPrefix("https://"), sha.count == 128 else {
            errorMessage = "Enter DO token, HTTPS release URL, and 128-hex SHA-512."
            return
        }
        do {
            try KeychainStore.save(tok, for: .doApiToken)
            try KeychainStore.save(url, for: .releaseUrl)
            try KeychainStore.save(sha, for: .releaseSha512)
            showSetup = false; errorMessage = nil
        } catch {
            errorMessage = "Keychain save failed: \(error.localizedDescription)"
        }
    }

    /// Mints a brand-new ephemeral P-384 + ML-DSA-87 identity in RAM per deployment (JP-01)
    /// and renders the Lean-verified `cloud-init.yaml` directly (JP-05).
    private func mintEphemeralDeployment(url: String, sha512: String) throws -> (clientJson: String, cloudInit: String) {
        #if canImport(JimmyProofTunnel)
        var outCli: UnsafeMutablePointer<CChar>?
        var outCi: UnsafeMutablePointer<CChar>?
        let rc = "macbook".withCString { p in
            url.withCString { u in
                sha512.withCString { s in
                    jp_mint_identity(p, u, s, &outCli, &outCi)
                }
            }
        }
        defer {
            if let outCli { jp_free_string(outCli) }
            if let outCi { jp_free_string(outCi) }
        }
        guard rc == 0, let outCli, let outCi else {
            throw NSError(domain: "JimmyProof", code: 10, userInfo: [NSLocalizedDescriptionKey: "Identity mint rejected by Lean verified_core (check release URL & 128-hex SHA-512)"])
        }
        return (String(cString: outCli), String(cString: outCi))
        #else
        throw NSError(domain: "JimmyProof", code: 11, userInfo: [NSLocalizedDescriptionKey: "Build via Xcode + build-xcframework.sh to enable in-app key minting"])
        #endif
    }

    func connectOrSpinUp() async {
        isBusy = true; errorMessage = nil
        do {
            let box: DeployedBox
            var freshlyCreated = false
            if let existing = activeBox {
                guard KeychainStore.load(for: .clientProfileJson) != nil else {
                    throw NSError(domain: "JimmyProof", code: 12, userInfo: [NSLocalizedDescriptionKey: "Client identity missing; burn box and spin up fresh."])
                }
                box = existing
            } else {
                guard pendingBox == nil else {
                    throw NSError(domain: "JimmyProof", code: 13, userInfo: [NSLocalizedDescriptionKey: "Reconcile and burn pending box before starting a new deployment."])
                }
                guard let token = KeychainStore.load(for: .doApiToken), !token.isEmpty,
                      let url = KeychainStore.load(for: .releaseUrl), !url.isEmpty,
                      let sha = KeychainStore.load(for: .releaseSha512), sha.count == 128
                else {
                    showSetup = true
                    throw NSError(domain: "JimmyProof", code: 14, userInfo: [NSLocalizedDescriptionKey: "Complete Setup (DO token, release URL, 128-hex SHA-512) first."])
                }

                statusText = "1/3 · Minting fresh ephemeral lock & booting \(selectedRegion)…"
                log.info("connectOrSpinUp: minting ephemeral identity for region \(self.selectedRegion, privacy: .public)")
                let (clientJson, cloudInit) = try mintEphemeralDeployment(url: url, sha512: sha)
                try KeychainStore.save(clientJson, for: .clientProfileJson)

                let spinStart = Date()
                box = try await DigitalOceanAPI(token: token).spinUpSealedBox(region: selectedRegion, cloudInitYaml: cloudInit) { [weak self] pending in
                    let data = try JSONEncoder().encode(pending)
                    try KeychainStore.save(String(decoding: data, as: UTF8.self), for: .pendingBoxJson)
                    self?.pendingBox = pending
                }
                let spinSec = Int(Date().timeIntervalSince(spinStart))
                log.info("connectOrSpinUp: Droplet \(box.dropletId) active at \(box.publicIpv4, privacy: .public) (fw=\(box.firewallId, privacy: .public)) in \(spinSec)s")
                let boxData = try JSONEncoder().encode(box)
                try KeychainStore.save(String(decoding: boxData, as: UTF8.self), for: .activeBoxJson)
                activeBox = box; freshlyCreated = true
                try KeychainStore.delete(for: .pendingBoxJson)
                pendingBox = nil
            }
            if freshlyCreated {
                statusText = "2/3 · Verifying SHA-512 & loading nftables on \(box.publicIpv4)…"
                try await Task.sleep(nanoseconds: 20_000_000_000)
                isBootRetrying = true
                defer { isBootRetrying = false }
                let maxAttempts = 6
                for attempt in 1...maxAttempts {
                    errorMessage = nil
                    statusText = "3/3 · MLKEM1024 + ML-DSA-87 handshake (\(attempt)/\(maxAttempts))…"
                    log.info("Cold-boot handshake attempt \(attempt)/\(maxAttempts) to \(box.publicIpv4, privacy: .public)")
                    try await startTunnel(box)
                    let outcome = await waitForTunnelOutcome(timeoutSeconds: 13)
                    log.info("Cold-boot handshake attempt \(attempt)/\(maxAttempts) outcome=\(outcome.rawValue)")
                    if outcome == .connected { break }
                    let lastErr = await fetchLastDisconnectError()
                    if let lastErr { log.warning("Attempt \(attempt)/\(maxAttempts) disconnect error: \(lastErr, privacy: .public)") }
                    if attempt == maxAttempts || (lastErr != nil && !(lastErr!.contains("deadline has elapsed"))) {
                        errorMessage = lastErr ?? "MLKEM1024 / ML-DSA-87 handshake failed"
                        statusText = "Box Warm · Disconnected"
                        break
                    }
                    try await Task.sleep(nanoseconds: 3_000_000_000)
                }
            } else {
                statusText = "3/3 · MLKEM1024 + ML-DSA-87 handshake…"
                log.info("Reconnecting to warm box \(box.dropletId) at \(box.publicIpv4, privacy: .public)")
                try await startTunnel(box)
            }
        } catch {
            log.error("connectOrSpinUp failed: \(error.localizedDescription, privacy: .public)")
            errorMessage = error.localizedDescription
            statusText = activeBox == nil ? "Unbolted · No Box" : "Box Warm · Disconnected"
        }
        isBusy = false
    }

    func disconnectOnly() async {
        for mgr in (try? await NETunnelProviderManager.loadAllFromPreferences()) ?? [] {
            mgr.connection.stopVPNTunnel()
        }
    }

    func disconnectAndDestroy() async {
        isBusy = true; errorMessage = nil; statusText = "Revoking identity & burning box…"
        log.info("disconnectAndDestroy: starting burn (activeBox=\(self.activeBox?.dropletId ?? 0), pendingBox=\(self.pendingBox != nil))")
        do {
            // 1. Revoke local identity & disable VPN manager FIRST so the old profile can never reconnect (JP-16)
            try KeychainStore.delete(for: .clientProfileJson)
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            for mgr in managers {
                mgr.connection.stopVPNTunnel()
                mgr.isEnabled = false
                try await mgr.saveToPreferences()
            }
            for _ in 0..<10 {
                let stillUp = ((try? await NETunnelProviderManager.loadAllFromPreferences()) ?? [])
                    .contains { $0.connection.status != .disconnected && $0.connection.status != .invalid }
                if !stillUp { break }
                try? await Task.sleep(nanoseconds: 250_000_000)
            }
            guard let token = KeychainStore.load(for: .doApiToken), !token.isEmpty else {
                errorMessage = "Identity revoked locally; save DO API token to burn remote box."; isBusy = false; return
            }
            // 2. Reconcile & destroy remote DigitalOcean resources; retain local records on failure.
            // If activeBox and pendingBox share a tag (crash during promotion), destroy ONLY the known activeBox ID.
            if let box = activeBox {
                try await DigitalOceanAPI(token: token).destroyBox(box)
                if let pending = pendingBox, pending.boxTag == box.boxTag {
                    try KeychainStore.delete(for: .pendingBoxJson)
                    pendingBox = nil
                }
                try KeychainStore.delete(for: .activeBoxJson)
                activeBox = nil
            }
            if let pending = pendingBox {
                try await DigitalOceanAPI(token: token).reconcileAndDestroy(pending)
                try KeychainStore.delete(for: .pendingBoxJson)
                pendingBox = nil
            }
            log.info("disconnectAndDestroy: completed cleanly")
            statusText = "Box burned · Identity revoked"
        } catch {
            log.error("disconnectAndDestroy failed: \(error.localizedDescription, privacy: .public)")
            errorMessage = "Burn incomplete: \(error.localizedDescription)"
        }
        isBusy = false
    }

    private func startTunnel(_ box: DeployedBox) async throws {
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        let mgr = managers.first ?? NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = "com.jimmyproof.vpn.tunnel"
        proto.serverAddress = box.publicIpv4
        proto.includeAllNetworks = true
        proto.providerConfiguration = ["mode": "cnsa-2.0"]
        mgr.protocolConfiguration = proto
        mgr.localizedDescription = "JimmyProof PQ VPN"
        mgr.isEnabled = true
        try await mgr.saveToPreferences()
        try await mgr.loadFromPreferences()
        vpnManager = mgr
        try mgr.connection.startVPNTunnel()
    }

    private func waitForTunnelOutcome(timeoutSeconds: Int) async -> NEVPNStatus {
        var sawConnecting = false
        for tick in 0..<(timeoutSeconds * 2) {
            let st = vpnManager?.connection.status ?? .disconnected
            if st == .connected { return .connected }
            if st == .connecting || st == .reasserting { sawConnecting = true }
            if (st == .disconnected || st == .invalid) && (sawConnecting || tick >= 4) { return st }
            try? await Task.sleep(nanoseconds: 500_000_000)
        }
        return vpnManager?.connection.status ?? .disconnected
    }

    private func fetchLastDisconnectError() async -> String? {
        guard let conn = vpnManager?.connection else { return nil }
        return await withCheckedContinuation { cont in
            conn.fetchLastDisconnectError { err in cont.resume(returning: err?.localizedDescription) }
        }
    }
}

@main
struct JimmyProofApp: App {
    @StateObject private var vm = VPNViewModel()

    var body: some Scene {
        MenuBarExtra {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Image(systemName: vm.isConnected ? "lock.shield.fill" : (vm.activeBox != nil || vm.pendingBox != nil ? "exclamationmark.shield" : "lock.open"))
                        .foregroundStyle(vm.isConnected ? .green : (vm.activeBox != nil || vm.pendingBox != nil ? .orange : .secondary))
                    Text("JimmyProof").font(.headline)
                    Spacer()
                    Text("MLKEM1024").font(.caption2.monospaced())
                        .padding(.horizontal, 6).padding(.vertical, 2)
                        .background(.quaternary, in: Capsule())
                    Button { vm.showSetup.toggle() } label: { Image(systemName: "gearshape") }.buttonStyle(.plain)
                }
                Text(vm.statusText).font(.caption).foregroundStyle(.secondary)
                Divider()

                Picker("Region", selection: $vm.selectedRegion) {
                    ForEach(vm.regions, id: \.self) { Text($0.uppercased()).tag($0) }
                }.disabled(vm.isBusy || vm.activeBox != nil || vm.pendingBox != nil)

                if !vm.isConnected {
                    Button { Task { await vm.connectOrSpinUp() } } label: {
                        Label(vm.activeBox == nil ? "Bolt Up & Connect (~45s)" : "Reconnect to Box", systemImage: "bolt.shield")
                            .frame(maxWidth: .infinity)
                    }.buttonStyle(.borderedProminent).disabled(vm.isBusy || !vm.isConfigured || vm.pendingBox != nil || vm.storageBlocked)
                } else {
                    Button { Task { await vm.disconnectOnly() } } label: {
                        Label("Pause Tunnel (Keep Box)", systemImage: "pause.circle").frame(maxWidth: .infinity)
                    }.disabled(vm.isBusy)
                }

                if vm.activeBox != nil || vm.pendingBox != nil {
                    Button(role: .destructive) { Task { await vm.disconnectAndDestroy() } } label: {
                        Label(vm.pendingBox != nil ? "Reconcile & Burn Pending Box" : "Burn Box & Revoke Keys (~2s)", systemImage: "flame.fill")
                            .frame(maxWidth: .infinity)
                    }.disabled(vm.isBusy)
                }

                if let err = vm.errorMessage {
                    Text(err).font(.caption2).foregroundStyle(.red)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                }

                if vm.showSetup {
                    Divider()
                    Text("Setup (Use Custom-Scoped DO Token: droplet, firewall, tag, account:read)").font(.caption2.bold())
                    SecureField("DigitalOcean Scoped API Token", text: $vm.doApiTokenInput).textFieldStyle(.roundedBorder)
                    TextField("Server Release HTTPS URL", text: $vm.releaseUrlInput).textFieldStyle(.roundedBorder)
                    TextField("Server Release SHA-512 (128 hex)", text: $vm.releaseSha512Input).textFieldStyle(.roundedBorder)
                    Button("Save Setup to Keychain") { vm.saveSettings() }.buttonStyle(.borderedProminent).font(.caption)
                }

                Divider()
                Button("Quit JimmyProof") { NSApplication.shared.terminate(nil) }
            }
            .padding(12).frame(width: 310)
        } label: {
            Image(systemName: vm.isConnected ? "lock.shield.fill" : "lock.shield")
        }
        .menuBarExtraStyle(.window)
    }
}
