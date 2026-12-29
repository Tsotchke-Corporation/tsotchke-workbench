import NetworkExtension
import QveilMobile

/// NEPacketTunnelProvider embeds the zero-CGO Go Q-Veil engine (QveilMobile.xcframework)
/// inside iOS/iPadOS with full Zero-Lattice-SPOF PQC + Anti-DPI TLS 1.3 Stealth transport.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    override func startTunnel(options: [String : NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let cfg = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration ?? [:]
        let guardAddr = (cfg["guardAddr"] as? String) ?? ""
        let exitAddr = (cfg["exitAddr"] as? String) ?? ""
        let stealthEnabled = (cfg["stealthEnabled"] as? Bool) ?? true
        let stealthSNI = (cfg["stealthSNI"] as? String) ?? "vpn.tsotchke.net"
        let bridgeSecret = (cfg["bridgeSecret"] as? String) ?? ""
        let voucherJSON = (cfg["voucherJSON"] as? String) ?? ""

        var err: NSError?
        let socksAddr: String
        if stealthEnabled {
            socksAddr = MobileStartStealthVPN("127.0.0.1:0", guardAddr, stealthSNI, exitAddr, bridgeSecret, voucherJSON, false, &err)
        } else {
            socksAddr = MobileStartDirectVPN("127.0.0.1:0", guardAddr, exitAddr, true, &err)
        }
        if let err = err {
            completionHandler(err)
            return
        }

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "10.77.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["10.77.0.2"], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4
        // Omit IPv6 routes while tunnel is IPv4-only so dual-stack apps (Signal, FaceTime,
        // Safari) get instant ENETUNREACH on AAAA/IPv6 instead of blackholing, with zero leak.
        settings.dnsSettings = NEDNSSettings(servers: ["1.1.1.1", "1.0.0.1"])
        settings.mtu = 1280 // Fits 3x per 4008B Q-Veil cell + RFC 9221 QUIC DATAGRAM
        settings.includeAllNetworks = true
        if #available(iOS 14.2, macOS 11.0, *) {
            settings.excludeLocalNetworks = true // Preserve AirDrop, HomeKit, and local LAN
        }

        if let parts = socksAddr.split(separator: ":").last, let port = Int(parts) {
            let proxy = NEProxySettings()
            proxy.httpEnabled = false
            proxy.httpsEnabled = false
            proxy.matchDomains = [""]
            proxy.proxyAutoConfigurationJavaScript = "function FindProxyForURL(url, host) { return 'SOCKS5 127.0.0.1:\(port)'; }"
            settings.proxySettings = proxy
        }

        setTunnelNetworkSettings(settings) { setErr in
            completionHandler(setErr)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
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
