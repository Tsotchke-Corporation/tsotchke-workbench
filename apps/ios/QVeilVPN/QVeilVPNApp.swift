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

final class QVeilTunnelObserver: ObservableObject {
    @Published var vpnStatus: NEVPNStatus = .disconnected
    @Published var statusText: String = "Disconnected · Zero-Lattice-SPOF PQC"
    private var observer: NSObjectProtocol?

    init() {
        refreshFromManager()
        observer = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] note in
            if let conn = note.object as? NEVPNConnection {
                self?.applyStatus(conn.status)
            }
        }
    }

    deinit {
        if let obs = observer {
            NotificationCenter.default.removeObserver(obs)
        }
    }

    func refreshFromManager() {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, _ in
            guard let mgr = managers?.first else { return }
            DispatchQueue.main.async {
                self?.applyStatus(mgr.connection.status)
            }
        }
    }

    private func applyStatus(_ st: NEVPNStatus) {
        vpnStatus = st
        switch st {
        case .connected:
            statusText = "Protected · ML-KEM-1024 + HQC-256 L3"
        case .connecting, .reasserting:
            statusText = "Establishing Post-Quantum 2-Hop Circuit..."
        case .disconnecting:
            statusText = "Disconnecting..."
        default:
            statusText = "Disconnected · Zero-Lattice-SPOF PQC"
        }
    }
}

struct ContentView: View {
    @StateObject private var observer = QVeilTunnelObserver()
    @State private var receipt = ""
    @State private var daitaStealth = false

    private var isConnected: Bool { observer.vpnStatus == .connected }
    private var isBusy: Bool { observer.vpnStatus == .connecting || observer.vpnStatus == .reasserting }

    var body: some View {
        ZStack {
            Color(red: 0.03, green: 0.05, blue: 0.08).ignoresSafeArea()
            VStack(spacing: 20) {
                Text("Q-VEIL VPN")
                    .font(.system(size: 26, weight: .bold, design: .monospaced))
                    .foregroundColor(.cyan)
                Text(observer.statusText)
                    .font(.footnote)
                    .foregroundColor(isConnected ? .green : (isBusy ? .orange : .gray))
                    .multilineTextAlignment(.center)
                Button(action: toggleVPN) {
                    Text(isConnected ? "DISCONNECT" : (isBusy ? "CONNECTING" : "CONNECT"))
                        .font(.headline)
                        .frame(width: 156, height: 156)
                        .background((isConnected ? Color.green : Color.cyan).opacity(0.22))
                        .foregroundColor(.white)
                        .clipShape(Circle())
                        .overlay(Circle().stroke(isConnected ? Color.green : Color.cyan, lineWidth: 3))
                }
                Toggle("Anti-DPI Stealth Padding (DAITA)", isOn: $daitaStealth)
                    .foregroundColor(.white)
                    .padding(.horizontal, 28)
                TextField("Optional Anonymous Pass / Receipt", text: $receipt)
                    .textFieldStyle(.roundedBorder)
                    .padding(.horizontal, 28)
            }
            .padding()
        }
    }

    private func toggleVPN() {
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            let mgr = managers?.first ?? NETunnelProviderManager()
            if isConnected || isBusy {
                mgr.connection.stopVPNTunnel()
                return
            }
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = "net.tsotchke.qveil.tunnel"
            proto.serverAddress = "vpn.tsotchke.net"
            proto.providerConfiguration = [
                "issuerUrl": "https://vpn.tsotchke.net",
                "authorityId": "c7a70cf16dc10b25fdbb76e4c2c3858d47133f914412f640f5b3ae9428cd671c",
                "receipt": receipt,
                "hops": 2,
                "daitaMs": daitaStealth ? 120 : 0,
            ]
            mgr.protocolConfiguration = proto
            mgr.localizedDescription = "Q-Veil Post-Quantum VPN"
            mgr.isEnabled = true
            mgr.saveToPreferences { saveErr in
                if let saveErr = saveErr {
                    DispatchQueue.main.async {
                        observer.statusText = "Save error: \(saveErr.localizedDescription)"
                    }
                    return
                }
                do {
                    try mgr.connection.startVPNTunnel()
                } catch {
                    DispatchQueue.main.async {
                        observer.statusText = "Start error: \(error.localizedDescription)"
                    }
                }
            }
        }
    }
}
