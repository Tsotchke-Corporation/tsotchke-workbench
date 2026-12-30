import NetworkExtension
import QveilMobile

/// Unified Q-Veil Post-Quantum iOS NEPacketTunnelProvider.
/// Pumps all-app IPv4 L3 packets bidirectionally over Apple's NetworkExtension `packetFlow`
/// through the zero-CGO Go QIP-01 engine (X25519 + HQC-256 + ML-KEM-1024 / ChaCha20-Poly1305)
/// with MTU 1280, dual in-tunnel DNS, LAN preservation, and instant IPv6 fail-closed fallback.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var running = false

    override func startTunnel(options: [String : NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let cfg = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration ?? [:]
        let issuerURL = (cfg["issuerUrl"] as? String) ?? "https://vpn.tsotchke.net"
        let authorityId = (cfg["authorityId"] as? String) ?? "c7a70cf16dc10b25fdbb76e4c2c3858d47133f914412f640f5b3ae9428cd671c"
        let receipt = (cfg["receipt"] as? String) ?? ""
        let hops = (cfg["hops"] as? Int) ?? 2
        let daitaMs = (cfg["daitaMs"] as? Int) ?? 0

        // Bootstrap the Q-Veil circuit BEFORE applying tunnel network settings with
        // includeAllNetworks = true, otherwise the directory fetch and Guard handshake
        // would be routed into the unstarted TUN interface and deadlock.
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }

            var startErr: NSError?
            let statusJSON = MobileStartAutoVPN(issuerURL, authorityId, receipt, "127.0.0.1:1080", hops, daitaMs, &startErr)
            if let startErr = startErr {
                completionHandler(startErr)
                return
            }

            let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "10.77.0.1")
            let ipv4 = NEIPv4Settings(addresses: ["10.77.0.2"], subnetMasks: ["255.255.255.255"])
            ipv4.includedRoutes = [NEIPv4Route.default()]
            if let guardIP = self.extractGuardIPv4(from: statusJSON) {
                ipv4.excludedRoutes = [NEIPv4Route(destinationAddress: guardIP, subnetMask: "255.255.255.255")]
            }
            settings.ipv4Settings = ipv4
            // Omit IPv6 routes while tunnel is IPv4-only so dual-stack apps (Signal, FaceTime,
            // Safari) get instant ENETUNREACH on AAAA/IPv6 instead of blackholing, with zero leak.
            settings.dnsSettings = NEDNSSettings(servers: ["1.1.1.1", "1.0.0.1"])
            settings.mtu = 1280
            settings.includeAllNetworks = true
            if #available(iOS 14.2, macOS 11.0, *) {
                settings.excludeLocalNetworks = true
            }

            self.setTunnelNetworkSettings(settings) { [weak self] setErr in
                guard let self = self else { return }
                if let setErr = setErr {
                    MobileStopVPN()
                    completionHandler(setErr)
                    return
                }
                self.running = true
                self.pumpUplinkPackets()
                self.pumpDownlinkPackets()
                completionHandler(nil)
            }
        }
    }

    private func extractGuardIPv4(from statusJSON: String) -> String? {
        guard let data = statusJSON.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let guardObj = obj["guard"] as? [String: Any],
              let addr = guardObj["address"] as? String else {
            return nil
        }
        let host = addr.split(separator: ":").first.map(String.init) ?? addr
        var sin = in_addr()
        return inet_pton(AF_INET, host, &sin) == 1 ? host : nil
    }

    private func pumpDownlinkPackets() {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            while let self = self, self.running {
                var recvErr: NSError?
                guard let pkt = MobileRecvIPPacket(&recvErr), recvErr == nil else {
                    if !self.running { break }
                    Thread.sleep(forTimeInterval: 0.01)
                    continue
                }
                self.packetFlow.writePackets([pkt], withProtocols: [NSNumber(value: AF_INET)])
            }
        }
    }

    private func pumpUplinkPackets() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self = self, self.running else { return }
            for (idx, pkt) in packets.enumerated() {
                guard idx < protocols.count, protocols[idx].int32Value == AF_INET, pkt.count >= 20 else {
                    continue
                }
                var sendErr: NSError?
                MobileSendIPPacket(pkt, &sendErr)
            }
            self.pumpUplinkPackets()
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        running = false
        MobileStopVPN()
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let cmd = String(data: messageData, encoding: .utf8) ?? ""
        if cmd == "REKEY" {
            var err: NSError?
            MobileTriggerRekey(&err)
            let reply = err == nil ? "SPQR HQC-256 + ML-KEM-1024 Epoch Ratcheted!" : "Rekey error: \(err!.localizedDescription)"
            completionHandler?(reply.data(using: .utf8))
            return
        }
        completionHandler?(MobileStatusJSON().data(using: .utf8))
    }
}
