import SwiftUI
import NetworkExtension

@main
struct QVeilVPNApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
        }
    }
}

struct ContentView: View {
    @State private var connected = false
    @State private var statusText = "Disconnected · Zero-Lattice-SPOF PQC"
    @State private var receipt = ""
    @State private var pureNonLattice = false

    var body: some View {
        ZStack {
            Color(red: 0.03, green: 0.05, blue: 0.08).ignoresSafeArea()
            VStack(spacing: 20) {
                Text("Q-VEIL VPN")
                    .font(.system(size: 26, weight: .bold, design: .monospaced))
                    .foregroundColor(.cyan)
                Text(statusText)
                    .font(.footnote)
                    .foregroundColor(connected ? .green : .gray)
                    .multilineTextAlignment(.center)
                Button(action: toggleVPN) {
                    Text(connected ? "DISCONNECT" : "CONNECT")
                        .font(.headline)
                        .frame(width: 150, height: 150)
                        .background(connected ? Color.green.opacity(0.25) : Color.cyan.opacity(0.2))
                        .foregroundColor(.white)
                        .clipShape(Circle())
                        .overlay(Circle().stroke(connected ? Color.green : Color.cyan, lineWidth: 3))
                }
                Toggle("Pure Non-Lattice (HQC-256 + SLH-DSA)", isOn: $pureNonLattice)
                    .foregroundColor(.white)
                    .padding(.horizontal, 28)
                TextField("Optional Solana $TSOTCHKE tx or Stripe receipt", text: $receipt)
                    .textFieldStyle(.roundedBorder)
                    .padding(.horizontal, 28)
            }
            .padding()
        }
    }

    private func toggleVPN() {
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            let mgr = managers?.first ?? NETunnelProviderManager()
            if connected {
                mgr.connection.stopVPNTunnel()
                DispatchQueue.main.async {
                    connected = false
                    statusText = "Disconnected"
                }
                return
            }
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = "net.tsotchke.qveil.tunnel"
            proto.serverAddress = "vpn.tsotchke.net"
            proto.providerConfiguration = [
                "issuerUrl": "https://vpn.tsotchke.net",
                "receipt": receipt,
                "pureNonLattice": pureNonLattice,
            ]
            mgr.protocolConfiguration = proto
            mgr.localizedDescription = "Q-Veil Post-Quantum VPN"
            mgr.isEnabled = true
            mgr.saveToPreferences { saveErr in
                if let saveErr = saveErr {
                    DispatchQueue.main.async { statusText = "Save error: \(saveErr.localizedDescription)" }
                    return
                }
                do {
                    try mgr.connection.startVPNTunnel()
                    DispatchQueue.main.async {
                        connected = true
                        statusText = "Protected · HQC-256 + SLH-DSA + ML-KEM-1024"
                    }
                } catch {
                    DispatchQueue.main.async { statusText = "Start error: \(error.localizedDescription)" }
                }
            }
        }
    }
}
