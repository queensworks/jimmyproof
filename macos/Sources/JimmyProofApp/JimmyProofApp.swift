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
    @Published var activeBoxUnreadable = false
    @Published var pendingBoxUnreadable = false
    @Published var clearMarkerState: InventoryRetirement.ClearMarkerState = .absent
    @Published var confirmClearInventory = false
    @Published var requireFreshConflictConfirmation = false
    @Published var errorMessage: String?

    var inventoryConflict: InventoryRetirement.Conflict? {
        InventoryRetirement.preflight(
            activeBox: activeBox,
            pendingBox: pendingBox,
            activeBoxUnreadable: activeBoxUnreadable,
            clearMarker: clearMarkerState
        )
    }
    var storageBlocked: Bool { activeBoxUnreadable || pendingBoxUnreadable || clearMarkerState != .absent }
    var needsManualInventoryClear: Bool { storageBlocked || inventoryConflict != nil }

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
        activeBox = loadBox(.activeBoxJson, label: "saved box", unreadable: &activeBoxUnreadable)
        pendingBox = loadBox(.pendingBoxJson, label: "pending box", unreadable: &pendingBoxUnreadable)
        do {
            if let raw = try KeychainStore.loadStrict(for: .inventoryClearInProgress) {
                let plan = try JSONDecoder().decode(InventoryRetirement.ClearPlan.self, from: Data(raw.utf8))
                clearMarkerState = .inProgress(plan)
                errorMessage = "Previous inventory clearance did not finish; confirm DigitalOcean is empty and complete Clear Records."
            }
        } catch {
            clearMarkerState = .unreadable
            errorMessage = "Unreadable clearance marker; refusing automated deployment or deletion: \(error.localizedDescription)"
        }
        _ = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.syncCurrentManagerStatus() }
        }
        log.notice("JimmyProofApp init: configured=\(self.isConfigured) activeBox=\(self.activeBox != nil) pendingBox=\(self.pendingBox != nil) unreadable=\(self.storageBlocked)")
        Task { @MainActor in await self.loadManagerOnce() }
    }

    private func loadBox<T: Decodable>(_ key: KeychainStore.Key, label: String, unreadable: inout Bool) -> T? {
        do {
            guard let raw = try KeychainStore.loadStrict(for: key) else { return nil }
            return try JSONDecoder().decode(T.self, from: Data(raw.utf8))
        } catch {
            unreadable = true
            errorMessage = "Unreadable \(label) record; refusing new deployment: \(error.localizedDescription)"
            return nil
        }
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
                            self?.log.error("Tunnel disconnect error: \(err.localizedDescription, privacy: .private)")
                            if self?.isBootRetrying == false {
                                if self?.activeBox != nil && err.localizedDescription.contains("deadline has elapsed") {
                                    self?.errorMessage = "Handshake timed out (transient network drop or unreachable box). Retry connecting, or check DigitalOcean before replacing."
                                } else {
                                    self?.errorMessage = err.localizedDescription
                                }
                            }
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
                guard let _ = try KeychainStore.loadStrict(for: .clientProfileJson) else {
                    throw NSError(domain: "JimmyProof", code: 12, userInfo: [NSLocalizedDescriptionKey: "Client profile not found in Keychain; verify Keychain access or replace deployment."])
                }
                // JP-34: Explicitly migrate any pre-d1e6fee untagged Keychain profile before starting the tunnel.
                try KeychainStore.migrateLegacyTagIfNeeded(for: .clientProfileJson)
                box = existing
            } else {
                guard pendingBox == nil && !storageBlocked else {
                    throw NSError(domain: "JimmyProof", code: 13, userInfo: [NSLocalizedDescriptionKey: "Reconcile and burn pending/unreadable box records before starting a new deployment."])
                }
                guard let token = KeychainStore.load(for: .doApiToken), !token.isEmpty,
                      let url = KeychainStore.load(for: .releaseUrl), !url.isEmpty,
                      let sha = KeychainStore.load(for: .releaseSha512), sha.count == 128
                else {
                    showSetup = true
                    throw NSError(domain: "JimmyProof", code: 14, userInfo: [NSLocalizedDescriptionKey: "Complete Setup (DO token, release URL, 128-hex SHA-512) first."])
                }

                statusText = "1/3 · Minting fresh ephemeral lock & booting \(selectedRegion)…"
                let (clientJson, cloudInit) = try mintEphemeralDeployment(url: url, sha512: sha)
                // JP-30: Never log raw URLs; log only the validated 12-hex SHA-512 prefix after mint validation succeeds.
                let shaPrefix = String(sha.prefix(12))
                log.notice("connectOrSpinUp: minted ephemeral identity for region \(self.selectedRegion, privacy: .public) sha512=\(shaPrefix, privacy: .public)…")
                try KeychainStore.save(clientJson, for: .clientProfileJson)

                let spinStart = Date()
                box = try await DigitalOceanAPI(token: token).spinUpSealedBox(region: selectedRegion, cloudInitYaml: cloudInit) { [weak self] pending in
                    let data = try JSONEncoder().encode(pending)
                    try KeychainStore.save(String(decoding: data, as: UTF8.self), for: .pendingBoxJson)
                    self?.pendingBox = pending
                }
                let spinSec = Int(Date().timeIntervalSince(spinStart))
                log.info("connectOrSpinUp: Droplet \(box.dropletId, privacy: .private) active at \(box.publicIpv4, privacy: .private) (fw=\(box.firewallId, privacy: .private)) in \(spinSec)s")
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
                let maxAttempts = 10
                for attempt in 1...maxAttempts {
                    errorMessage = nil
                    statusText = "3/3 · MLKEM1024 + ML-DSA-87 handshake (\(attempt)/\(maxAttempts))…"
                    log.info("Cold-boot handshake attempt \(attempt)/\(maxAttempts) to \(box.publicIpv4, privacy: .private)")
                    try await startTunnel(box)
                    let outcome = await waitForTunnelOutcome(timeoutSeconds: 13)
                    log.info("Cold-boot handshake attempt \(attempt)/\(maxAttempts) outcome=\(outcome.rawValue)")
                    if outcome == .connected { break }
                    let lastErr = await fetchLastDisconnectError()
                    if let lastErr { log.warning("Attempt \(attempt)/\(maxAttempts) disconnect error: \(lastErr, privacy: .private)") }
                    if attempt == maxAttempts || (lastErr != nil && !(lastErr!.contains("deadline has elapsed"))) {
                        errorMessage = lastErr ?? "MLKEM1024 / ML-DSA-87 handshake failed"
                        statusText = "Box Warm · Disconnected"
                        break
                    }
                    try await Task.sleep(nanoseconds: 3_000_000_000)
                }
            } else {
                statusText = "3/3 · MLKEM1024 + ML-DSA-87 handshake…"
                log.info("Reconnecting to warm box \(box.dropletId, privacy: .private) at \(box.publicIpv4, privacy: .private)")
                try await startTunnel(box)
            }
        } catch {
            log.error("connectOrSpinUp failed: \(error.localizedDescription, privacy: .private)")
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

    /// Revokes local client credentials, stops & disables all tunnel managers, and confirms shutdown (JP-16).
    private func revokeLocalIdentityAndConfirmShutdown() async throws {
        try KeychainStore.delete(for: .clientProfileJson)
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        for mgr in managers {
            mgr.connection.stopVPNTunnel()
            mgr.isEnabled = false
            try await mgr.saveToPreferences()
        }
        var shutdownConfirmed = false
        for _ in 0..<20 {
            let current = try await NETunnelProviderManager.loadAllFromPreferences()
            let stillUp = current.contains { $0.connection.status != .disconnected && $0.connection.status != .invalid }
            if !stillUp { shutdownConfirmed = true; break }
            try await Task.sleep(nanoseconds: 250_000_000)
        }
        guard shutdownConfirmed else {
            throw NSError(domain: "JimmyProof", code: 15, userInfo: [NSLocalizedDescriptionKey: "Local VPN tunnel did not confirm shutdown; retry Burn Box."])
        }
    }

    func disconnectAndDestroy() async {
        isBusy = true; errorMessage = nil; statusText = "Revoking identity & burning box…"
        log.notice("disconnectAndDestroy: starting burn (activeBox=\(self.activeBox != nil), pendingBox=\(self.pendingBox != nil), unreadable=\(self.storageBlocked))")
        do {
            // 1. Revoke local identity & confirm tunnel shutdown FIRST so the old profile can never reconnect (JP-16)
            try await revokeLocalIdentityAndConfirmShutdown()
            guard let token = KeychainStore.load(for: .doApiToken), !token.isEmpty else {
                errorMessage = "Identity revoked locally; save DO API token to burn remote box."; isBusy = false; return
            }
            // 2. Pre-delete conflict & ambiguity checks BEFORE any provider deletion (zero provider deletes on conflict).
            if let conflict = InventoryRetirement.preflight(
                activeBox: activeBox,
                pendingBox: pendingBox,
                activeBoxUnreadable: activeBoxUnreadable,
                clearMarker: clearMarkerState
            ) {
                switch conflict {
                case .clearInProgress:
                    throw NSError(domain: "JimmyProof", code: 19, userInfo: [NSLocalizedDescriptionKey: "Previous inventory clearance did not finish; refusing automated deletion. Verify DigitalOcean is empty and complete Clear Records."])
                case .clearMarkerUnreadable:
                    throw NSError(domain: "JimmyProof", code: 20, userInfo: [NSLocalizedDescriptionKey: "Clearance marker is unreadable; refusing automated deletion. Verify DigitalOcean state and clear the unreadable marker."])
                case .conflictingSameTagIds:
                    throw NSError(domain: "JimmyProof", code: 18, userInfo: [NSLocalizedDescriptionKey: "Conflicting active and pending box IDs share the same tag; refusing automated deletion. Verify and delete in DigitalOcean before clearing."])
                case .unreadableActiveIdlessPending:
                    throw NSError(domain: "JimmyProof", code: 16, userInfo: [NSLocalizedDescriptionKey: "Saved active box record is unreadable and pending box has no authoritative Droplet ID; verify and delete in DigitalOcean before clearing."])
                }
            }
            // 3. Reconcile & destroy remote DigitalOcean resources; retain local/unreadable records on failure.
            if let box = activeBox {
                try await DigitalOceanAPI(token: token).destroyBox(box)
                if let pending = pendingBox, InventoryRetirement.canClearPendingAlongsideActive(active: box, pending: pending) {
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
            guard !activeBoxUnreadable && !pendingBoxUnreadable else {
                throw NSError(domain: "JimmyProof", code: 17, userInfo: [NSLocalizedDescriptionKey: "Unreadable saved box record retained; verify no Droplet/Firewall remains in DigitalOcean before clearing."])
            }
            log.notice("disconnectAndDestroy: completed cleanly")
            statusText = "Box burned · Identity revoked"
        } catch {
            log.error("disconnectAndDestroy failed: \(error.localizedDescription, privacy: .private)")
            errorMessage = "Burn incomplete: \(error.localizedDescription)"
        }
        isBusy = false
    }

    func clearConflictingOrUnreadableRecordsAfterConfirmation() async {
        guard confirmClearInventory else { return }
        isBusy = true; errorMessage = nil; statusText = "Clearing targeted inventory records…"
        do {
            let baseConflict = InventoryRetirement.preflight(
                activeBox: activeBox,
                pendingBox: pendingBox,
                activeBoxUnreadable: activeBoxUnreadable,
                clearMarker: .absent
            )
            let plan: InventoryRetirement.ClearPlan
            do {
                plan = try InventoryRetirement.resolveClearPlan(
                    clearMarker: clearMarkerState,
                    activeBoxUnreadable: activeBoxUnreadable,
                    pendingBoxUnreadable: pendingBoxUnreadable,
                    inventoryConflictWithoutMarker: baseConflict,
                    confirmedFreshConflictClear: requireFreshConflictConfirmation
                )
            } catch InventoryRetirement.ResumeError.stalePlanConflictsWithCurrentInventory {
                confirmClearInventory = false
                requireFreshConflictConfirmation = true
                throw NSError(domain: "JimmyProof", code: 21, userInfo: [NSLocalizedDescriptionKey: "Stored clearance plan conflicts with current inventory (would leave an ID-less or conflicting pending record). Verify DigitalOcean is empty and re-confirm to clear both records."])
            }
            // Revoke local credentials and confirm tunnel shutdown BEFORE clearing any active box record.
            if plan.clearActive {
                try await revokeLocalIdentityAndConfirmShutdown()
            }
            try InventoryRetirement.executeCrashSafeClear(
                plan: plan,
                saveMarker: { p in
                    let raw = String(decoding: try JSONEncoder().encode(p), as: UTF8.self)
                    try KeychainStore.save(raw, for: .inventoryClearInProgress)
                    self.clearMarkerState = .inProgress(p)
                },
                deletePending: {
                    try KeychainStore.delete(for: .pendingBoxJson)
                    self.pendingBox = nil
                    self.pendingBoxUnreadable = false
                },
                deleteActive: {
                    try KeychainStore.delete(for: .activeBoxJson)
                    self.activeBox = nil
                    self.activeBoxUnreadable = false
                },
                deleteMarker: {
                    try KeychainStore.delete(for: .inventoryClearInProgress)
                    self.clearMarkerState = .absent
                }
            )
            confirmClearInventory = false
            requireFreshConflictConfirmation = false
            errorMessage = nil
            statusText = activeBox == nil ? "Unbolted · No Box" : "Box Warm · Disconnected"
            log.notice("clearConflictingOrUnreadableRecordsAfterConfirmation: cleared targeted records (pending=\(plan.clearPending), active=\(plan.clearActive))")
        } catch {
            errorMessage = "Failed to clear inventory records: \(error.localizedDescription)"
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

                if vm.needsManualInventoryClear {
                    if !vm.confirmClearInventory {
                        Button(role: .destructive) { vm.confirmClearInventory = true } label: {
                            Label("Clear Conflicting/Unreadable Records…", systemImage: "exclamationmark.triangle")
                                .frame(maxWidth: .infinity)
                        }.disabled(vm.isBusy)
                    } else {
                        Button(role: .destructive) { Task { await vm.clearConflictingOrUnreadableRecordsAfterConfirmation() } } label: {
                            Label("Confirm: Verified DO Empty — Clear", systemImage: "trash.fill")
                                .frame(maxWidth: .infinity)
                        }.disabled(vm.isBusy)
                    }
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
