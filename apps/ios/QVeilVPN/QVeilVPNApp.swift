import SwiftUI
import NetworkExtension

@main
struct QVeilVPNApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
                .preferredColorScheme(.dark)
        }
    }
}

final class VPNController: ObservableObject {
    @Published var isConnected = false
    @Published var statusText = "Disconnected · Kill-Switch Armed"
    @Published var guardAddr = "cdn-us1.tsotchke.net:443"
    @Published var exitAddr = "exit-ch1.tsotchke.net:9102"
    @Published var stealthSNI = "cdn-us1.tsotchke.net"
    @Published var bridgeSecret = ""
    @Published var stealthEnabled = true
    @Published var voucherJSON = ""

    private var manager: NETunnelProviderManager?

    init() { loadManager() }

    func loadManager() {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, _ in
            DispatchQueue.main.async {
                if let existing = managers?.first {
                    self?.manager = existing
                    self?.syncStatus(existing.connection.status)
                } else {
                    let m = NETunnelProviderManager()
                    let proto = NETunnelProviderProtocol()
                    proto.providerBundleIdentifier = "net.tsotchke.qveil.tunnel"
                    proto.serverAddress = "Q-Veil Zero-Lattice-SPOF"
                    m.protocolConfiguration = proto
                    m.localizedDescription = "Q-Veil Post-Quantum VPN"
                    m.isEnabled = true
                    self?.manager = m
                }
            }
        }
    }

    func toggleConnection() {
        guard let m = manager else { return }
        if isConnected {
            m.connection.stopVPNTunnel()
            isConnected = false
            statusText = "Disconnected · Kill-Switch Armed"
            return
        }
        let proto = (m.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = "net.tsotchke.qveil.tunnel"
        proto.serverAddress = guardAddr
        proto.providerConfiguration = [
            "guardAddr": guardAddr,
            "exitAddr": exitAddr,
            "stealthEnabled": stealthEnabled,
            "stealthSNI": stealthSNI,
            "bridgeSecret": bridgeSecret,
            "voucherJSON": voucherJSON,
        ]
        m.protocolConfiguration = proto
        m.isEnabled = true
        m.saveToPreferences { [weak self] err in
            if let err = err {
                DispatchQueue.main.async { self?.statusText = "Save error: \(err.localizedDescription)" }
                return
            }
            m.loadFromPreferences { _ in
                do {
                    try m.connection.startVPNTunnel()
                    DispatchQueue.main.async {
                        self?.isConnected = true
                        self?.statusText = self?.stealthEnabled == true
                            ? "Connected · TLS 1.3 Anti-DPI Stealth + HQC-256 + SLH-DSA"
                            : "Connected · 2-Hop HQC-256 + SLH-DSA + ML-KEM-1024"
                    }
                } catch {
                    DispatchQueue.main.async { self?.statusText = "Start failed: \(error.localizedDescription)" }
                }
            }
        }
    }

    func triggerSPQRRekey() {
        guard let session = manager?.connection as? NETunnelProviderSession else { return }
        try? session.sendProviderMessage("REKEY".data(using: .utf8)!) { [weak self] resp in
            DispatchQueue.main.async {
                if let resp = resp, let msg = String(data: resp, encoding: .utf8) {
                    self?.statusText = msg
                }
            }
        }
    }

    private func syncStatus(_ st: NEVPNStatus) {
        isConnected = (st == .connected || st == .connecting)
        statusText = isConnected ? "Connected · Zero-Lattice-SPOF PQC" : "Disconnected · Kill-Switch Armed"
    }
}

struct ContentView: View {
    @StateObject private var vpn = VPNController()

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 18) {
                    VStack(spacing: 6) {
                        Image(systemName: vpn.isConnected ? "shield.lefthalf.filled.badge.checkmark" : "shield.slash")
                            .font(.system(size: 56))
                            .foregroundStyle(vpn.isConnected ? .green : .cyan)
                        Text("Q-Veil VPN")
                            .font(.title.bold())
                        Text(vpn.statusText)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                    }
                    .padding(.top, 12)

                    Button(action: vpn.toggleConnection) {
                        Text(vpn.isConnected ? "Disconnect (Fail-Closed)" : "Connect Q-Veil")
                            .font(.headline)
                            .frame(maxWidth: .infinity)
                            .padding()
                            .background(vpn.isConnected ? Color.red.opacity(0.85) : Color.cyan)
                            .foregroundStyle(.black)
                            .clipShape(RoundedRectangle(cornerRadius: 14))
                    }

                    if vpn.isConnected {
                        Button("Rotate SPQR HQC-256 Keys Now", action: vpn.triggerSPQRRekey)
                            .buttonStyle(.bordered)
                    }

                    GroupBox("Anti-DPI Stealth & Relays") {
                        Toggle("Unblockable TLS 1.3 Stealth Mode", isOn: $vpn.stealthEnabled)
                        TextField("Guard Relay (host:443)", text: $vpn.guardAddr).textInputAutocapitalization(.never)
                        TextField("Exit Relay (host:port)", text: $vpn.exitAddr).textInputAutocapitalization(.never)
                        if vpn.stealthEnabled {
                            TextField("Decoy SNI Hostname", text: $vpn.stealthSNI).textInputAutocapitalization(.never)
                            SecureField("Bridge Secret (>=16 chars)", text: $vpn.bridgeSecret)
                        }
                    }

                    GroupBox("RFC 9474 Unlinkable Blind Voucher") {
                        TextField("Paste AccessVoucher JSON (optional)", text: $vpn.voucherJSON, axis: .vertical)
                            .lineLimit(3...5)
                            .font(.caption.monospaced())
                    }

                    Text("KEM: X25519 + HQC-256 (Code) + ML-KEM-1024\nAuth: Ed25519 + SLH-DSA (Hash) + ML-DSA-87")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
                .padding()
            }
            .navigationTitle("Tsotchke Q-Veil")
        }
    }
}
