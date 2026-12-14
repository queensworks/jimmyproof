import Foundation
import Network
import NetworkExtension
import OSLog
import JimmyProofCore
import JimmyProofTunnel

/// Thin `NEPacketTunnelProvider` backed by Lean-generated `VerifiedPolicy` & generation-gated lifecycle control.
public final class PacketTunnelProvider: NEPacketTunnelProvider {
    private enum State { case idle, starting, running, failed }

    private let log = Logger(subsystem: "com.jimmyproof.vpn.tunnel", category: "tunnel")
    private let ctrlQueue = DispatchQueue(label: "com.jimmyproof.tunnel.ctrl")
    private let lock = NSLock()
    private let sendGroup = DispatchGroup()
    private var state: State = .idle
    private var startGeneration: UInt64 = 0
    private var tunnelHandle: OpaquePointer?

    public override func startTunnel(options: [String: NSObject]? = nil, completionHandler: @escaping (Error?) -> Void) {
        ctrlQueue.async { [weak self] in
            guard let self else { return }
            let gen: UInt64? = self.lock.withLock {
                guard self.state == .idle else { return nil }
                self.state = .starting
                self.startGeneration &+= 1
                return self.startGeneration
            }
            guard let gen else {
                completionHandler(self.err(3, "Tunnel already starting or running"))
                return
            }

            let placeholder = "REPLACE_WITH_DROPLET_IP:\(VerifiedPolicy.vpnPort)"
            guard let remoteIp = (self.protocolConfiguration as? NETunnelProviderProtocol)?.serverAddress?.split(separator: ":").first.map(String.init),
                  IPv4Address(remoteIp) != nil,
                  let template = KeychainStore.load(for: .clientProfileJson),
                  template.contains(placeholder)
            else {
                self.lock.withLock { if self.startGeneration == gen { self.state = .idle } }
                completionHandler(self.err(1, "Invalid server IP or missing/malformed Keychain profile"))
                return
            }

            let configJson = template.replacingOccurrences(of: placeholder, with: "\(remoteIp):\(VerifiedPolicy.vpnPort)")
            // Run blocking handshake off `ctrlQueue` so `stopTunnel` never stalls behind a 20s connect timeout.
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                guard let self else { completionHandler(NSError(domain: "com.jimmyproof.vpn", code: 5)); return }
                var ipBytes = [UInt8](repeating: 0, count: 4)
                var mtu: UInt16 = VerifiedPolicy.maxMtu
                var outErr: UnsafeMutablePointer<CChar>?
                let retainedCtx = Unmanaged.passRetained(TunnelCallbackCtx(provider: self, generation: gen)).toOpaque()
                let handle = configJson.withCString { cStr in
                    jp_tunnel_start(cStr, downstreamPacketCallback, disconnectedCallback, releaseCtxCallback, retainedCtx, &ipBytes, &mtu, &outErr)
                }
                let errDetail: String? = outErr.map { ptr in
                    defer { jp_free_string(ptr) }
                    return String(cString: ptr)
                }
                let resolvedIp = ipBytes
                let resolvedMtu = mtu
                self.ctrlQueue.async { [weak self] in
                    guard let self else { if let handle { jp_tunnel_stop(handle) }; completionHandler(NSError(domain: "com.jimmyproof.vpn", code: 5)); return }
                    guard let handle else {
                        self.lock.withLock { if self.state == .starting && self.startGeneration == gen { self.state = .idle } }
                        let msg = errDetail.map { "Handshake failed: \($0)" } ?? "MLKEM1024 / ML-DSA-87 handshake failed"
                        self.log.error("Handshake failed: \(msg, privacy: .private)")
                        completionHandler(self.err(2, msg))
                        return
                    }

                    let stillStarting = self.lock.withLock { self.state == .starting && self.startGeneration == gen }
                    guard stillStarting else {
                        jp_tunnel_stop(handle)
                        self.lock.withLock { if self.state == .failed && self.startGeneration == gen { self.state = .idle } }
                        completionHandler(self.err(4, "Tunnel dropped or stopped during startup"))
                        return
                    }

                    // JP-26 & JP-31: Persist pinned server boot keys ONLY if this generation is still active AND
                    // the unpinned profile in Keychain has not been burned or replaced; fail closed on any write error.
                    if let pinnedPtr = jp_tunnel_take_pinned_profile(handle) {
                        defer { jp_free_string(pinnedPtr) }
                        let pinnedJson = String(cString: pinnedPtr)
                        do {
                            try KeychainStore.migrateLegacyTagIfNeeded(for: .clientProfileJson)
                            try KeychainStore.updateIfMatching(expected: template, replacement: pinnedJson, for: .clientProfileJson)
                        } catch {
                            self.log.error("Refusing unpinned session; pin persistence failed: \(error.localizedDescription, privacy: .private)")
                            jp_tunnel_stop(handle)
                            self.lock.withLock { if self.startGeneration == gen { self.state = .idle } }
                            completionHandler(self.err(6, "Failed to persist pinned server keys: \(error.localizedDescription)"))
                            return
                        }
                    }

                    let committed = self.lock.withLock { () -> Bool in
                        guard self.state == .starting && self.startGeneration == gen else { return false }
                        self.tunnelHandle = handle
                        self.state = .running
                        return true
                    }
                    guard committed else {
                        jp_tunnel_stop(handle)
                        self.lock.withLock { if self.state == .failed && self.startGeneration == gen { self.state = .idle } }
                        completionHandler(self.err(4, "Tunnel stopped during pin persistence"))
                        return
                    }

                    let assignedIp = "\(resolvedIp[0]).\(resolvedIp[1]).\(resolvedIp[2]).\(resolvedIp[3])"
                    self.log.info("JimmyProof authenticated (MLKEM1024 + ML-DSA-87), IP: \(assignedIp, privacy: .private), MTU: \(resolvedMtu)")

                    let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remoteIp)
                    settings.mtu = NSNumber(value: resolvedMtu)
                    let ipv4 = NEIPv4Settings(addresses: [assignedIp], subnetMasks: [VerifiedPolicy.vpnSubnetMask])
                    ipv4.includedRoutes = [NEIPv4Route.default()]
                    settings.ipv4Settings = ipv4
                    let ipv6 = NEIPv6Settings(addresses: [VerifiedPolicy.ipv6Sinkhole], networkPrefixLengths: [128])
                    ipv6.includedRoutes = [NEIPv6Route.default()]
                    settings.ipv6Settings = ipv6
                    let dot = NEDNSOverTLSSettings(servers: [VerifiedPolicy.dotServerIp])
                    dot.serverName = VerifiedPolicy.dotHostname
                    dot.matchDomains = [""]
                    settings.dnsSettings = dot

                    self.setTunnelNetworkSettings(settings) { [weak self] error in
                        guard let self else { completionHandler(error); return }
                        self.ctrlQueue.async {
                            let stillRunning = self.lock.withLock { self.state == .running && self.startGeneration == gen }
                            if error != nil || !stillRunning {
                                if self.lock.withLock({ self.startGeneration == gen }) { self.teardownLocked() }
                                completionHandler(error ?? self.err(4, "Tunnel dropped before network settings applied"))
                                return
                            }
                            self.readOutboundLoop(generation: gen)
                            completionHandler(nil)
                        }
                    }
                }
            }
        }
    }

    public override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        ctrlQueue.async { [weak self] in
            self?.teardownLocked()
            completionHandler()
        }
    }

    fileprivate func writeDownstreamIfActive(generation: UInt64, data: UnsafePointer<UInt8>, len: Int) {
        let active: Bool = lock.withLock {
            guard state == .running, startGeneration == generation else { return false }
            sendGroup.enter()
            return true
        }
        guard active else { return }
        defer { sendGroup.leave() }
        autoreleasepool { _ = packetFlow.writePackets([Data(bytes: data, count: len)], withProtocols: [NSNumber(value: AF_INET)]) }
    }

    fileprivate func notifyDisconnected(generation: UInt64) {
        let shouldCancel = lock.withLock { () -> Bool in
            guard startGeneration == generation else { return false }
            let wasRunning = (state == .running)
            if state == .starting || state == .running { state = .failed }
            return wasRunning
        }
        if shouldCancel { cancelTunnelWithError(err(4, "QUIC connection dropped")) }
    }

    /// Always runs on `ctrlQueue`, guaranteeing strictly serialized teardown with zero concurrent `jp_tunnel_stop` races.
    private func teardownLocked() {
        let h: OpaquePointer? = lock.withLock {
            let old = tunnelHandle
            tunnelHandle = nil
            state = .failed
            return old
        }
        sendGroup.wait()
        if let h { jp_tunnel_stop(h) }
        lock.withLock { state = .idle }
    }

    private func readOutboundLoop(generation: UInt64) {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self else { return }
            let h: OpaquePointer? = self.lock.withLock {
                guard self.state == .running, self.startGeneration == generation, let handle = self.tunnelHandle else { return nil }
                self.sendGroup.enter()
                return handle
            }
            guard let h else { return }

            autoreleasepool {
                for (pkt, proto) in zip(packets, protocols) where proto.int32Value == AF_INET {
                    _ = pkt.withUnsafeBytes { rawBuf in
                        rawBuf.baseAddress.map { jp_tunnel_send_packet(h, $0.assumingMemoryBound(to: UInt8.self), rawBuf.count) }
                    }
                }
            }
            self.sendGroup.leave()
            self.readOutboundLoop(generation: generation)
        }
    }

    private func err(_ code: Int, _ msg: String) -> NSError {
        NSError(domain: "com.jimmyproof.vpn", code: code, userInfo: [NSLocalizedDescriptionKey: msg])
    }
}

private final class TunnelCallbackCtx {
    let provider: PacketTunnelProvider
    let generation: UInt64
    init(provider: PacketTunnelProvider, generation: UInt64) {
        self.provider = provider; self.generation = generation
    }
}

private func downstreamPacketCallback(ctx: UnsafeMutableRawPointer?, data: UnsafePointer<UInt8>?, len: Int) {
    guard let ctx, let data, len > 0 else { return }
    let box = Unmanaged<TunnelCallbackCtx>.fromOpaque(ctx).takeUnretainedValue()
    box.provider.writeDownstreamIfActive(generation: box.generation, data: data, len: len)
}

private func disconnectedCallback(ctx: UnsafeMutableRawPointer?) {
    guard let ctx else { return }
    let box = Unmanaged<TunnelCallbackCtx>.fromOpaque(ctx).takeUnretainedValue()
    box.provider.notifyDisconnected(generation: box.generation)
}

private func releaseCtxCallback(ctx: UnsafeMutableRawPointer?) {
    guard let ctx else { return }
    Unmanaged<TunnelCallbackCtx>.fromOpaque(ctx).release()
}
