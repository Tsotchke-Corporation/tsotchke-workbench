import NetworkExtension
import QVeilMobile

/// Q-Veil Post-Quantum iOS NEPacketTunnelProvider
/// Bridges Apple's NetworkExtension TUN interface directly to the zero-CGO Go
/// QIP-01 post-quantum engine (X25519 + HQC-256 + ML-KEM-1024 / Pure Non-Lattice).
/// Enforces fail-closed IPv6 drop before packets ever leave the device.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var running = false

    override func startTunnel(options: [String : NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let cfg = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration ?? [:]
        let issuerURL = (cfg["issuerUrl"] as? String) ?? "https://vpn.tsotchke.net"
        let authorityId = (cfg["authorityId"] as? String) ?? "c7a70cf16dc10b25fdbb76e4c2c3858d47133f914412f640f5b3ae9428cd671c"
        let receipt = (cfg["receipt"] as? String) ?? ""
        let hops = (cfg["hops"] as? Int) ?? 2
        let daitaMs = (cfg["daitaMs"] as? Int) ?? 250

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "10.77.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["10.77.0.2"], subnetMasks: ["255.255.255.0"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4
        let ipv6 = NEIPv6Settings(addresses: ["fd77::2"], networkPrefixLengths: [64])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        settings.ipv6Settings = ipv6
        settings.dnsSettings = NEDNSSettings(servers: ["1.1.1.1", "8.8.8.8"])
        settings.mtu = 1380
        settings.includeAllNetworks = true

        setTunnelNetworkSettings(settings) { [weak self] err in
            guard let self = self else { return }
            if let err = err {
                completionHandler(err)
                return
            }
            var startErr: NSError?
            _ = MobileStartAutoVPN(issuerURL, authorityId, receipt, "127.0.0.1:1080", hops, daitaMs, &startErr)
            if let startErr = startErr {
                completionHandler(startErr)
                return
            }
            self.running = true
            self.pumpUplinkPackets()
            self.pumpDownlinkPackets()
            completionHandler(nil)
        }
    }

    private func pumpDownlinkPackets() {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            while let self = self, self.running {
                var recvErr: NSError?
                guard let pkt = MobileRecvIPPacket(&recvErr), recvErr == nil else {
                    if !self.running { break }
                    Thread.sleep(forTimeInterval: 0.05)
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
                // Fail-closed IPv6 leak barrier (AF_INET == 2 only)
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
}
