import Cocoa
import Security
import SwiftUI

struct MacCircuitPreset: Identifiable, Equatable {
    let id: String
    let label: String
    let subtitle: String
    let preferGuard: String
    let preferExit: String

    static let all: [MacCircuitPreset] = [
        MacCircuitPreset(id: "auto", label: "Fastest Auto", subtitle: "Parallel RTT-probed 2-hop", preferGuard: "", preferExit: ""),
        MacCircuitPreset(id: "us_ny", label: "New York (US East)", subtitle: "Stockholm Guard -> New York Exit", preferGuard: "SE", preferExit: "US-NY"),
        MacCircuitPreset(id: "us_west", label: "San Jose (US West)", subtitle: "Stockholm Guard -> San Jose Exit", preferGuard: "SE", preferExit: "US-WEST"),
        MacCircuitPreset(id: "se_sto", label: "Stockholm (Sweden)", subtitle: "San Jose Guard -> Stockholm Exit", preferGuard: "US-WEST", preferExit: "SE"),
        MacCircuitPreset(id: "se_ch", label: "Zurich (Switzerland)", subtitle: "Stockholm Guard -> Zurich Exit", preferGuard: "SE", preferExit: "CH"),
        MacCircuitPreset(id: "nl_ams", label: "Amsterdam (NL)", subtitle: "San Jose Guard -> Amsterdam Exit", preferGuard: "US-WEST", preferExit: "NL"),
        MacCircuitPreset(id: "ca_ymq", label: "Montreal (Canada)", subtitle: "San Jose Guard -> Montreal Exit", preferGuard: "US-WEST", preferExit: "CA"),
        MacCircuitPreset(id: "jp_tyo", label: "Tokyo (Japan)", subtitle: "San Jose Guard -> Tokyo Exit", preferGuard: "US-WEST", preferExit: "JP")
    ]
}

final class MacVpnModel: ObservableObject {
    @Published var connected = false
    @Published var connecting = false
    @Published var selectedPreset = MacCircuitPreset.all[0]
    @Published var routeLabel = "Standby"
    @Published var exitIp = ""
    @Published var transportLabel = "QUIC-PQ + Raw-UDP L3"
    @Published var spqrRekeys: Int = 0
    @Published var uptimeSeconds: Int = 0
    @Published var daitaStealth = false
    @Published var fullL3Tun = false
    @Published var l3TunDevice = ""
    @Published var autoRoute = true
    @Published var killSwitchArmed = false
    @Published var guardAddress = ""
    @Published var statusMessage = ""
    @Published var statusIsError = false
    @Published var relayRttMs: [String: Int] = [:]
    @Published var updateAvailableVersion: String = ""
    @Published var updateReleaseURL: String = ""

    var onConnect: ((MacCircuitPreset, Bool) -> Void)?
    var onDisconnect: (() -> Void)?
    var onRekey: (() -> Void)?
    var onAudit: (() -> Void)?
    var onBuyPass: (() -> Void)?
    var onExportVault: (() -> Void)?
    var onImportVault: (() -> Void)?
    var onElevateL3: (() -> Void)?
    var onToggleAutoRoute: ((Bool) -> Void)?
    var onToggleFullL3: ((Bool) -> Void)?
    var onToggleKillSwitch: ((Bool) -> Void)?
}

struct QVeilMacDashboardView: View {
    @ObservedObject var model: MacVpnModel

    private let bg = Color(red: 0.027, green: 0.043, blue: 0.071)
    private let card = Color(red: 0.059, green: 0.090, blue: 0.165)
    private let cyan = Color(red: 0.0, green: 0.898, blue: 1.0)
    private let emerald = Color(red: 0.063, green: 0.725, blue: 0.506)
    private let amber = Color(red: 0.961, green: 0.620, blue: 0.043)
    private let crimson = Color(red: 0.973, green: 0.443, blue: 0.443)

    private var accent: Color {
        if model.connected { return emerald }
        if model.connecting { return amber }
        return cyan
    }

    var body: some View {
        ZStack {
            bg.ignoresSafeArea()
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    // Header
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Q-VEIL VPN")
                                .font(.system(size: 20, weight: .heavy, design: .monospaced))
                                .foregroundColor(.white)
                            Text("ML-KEM-1024 + HQC-256 • Zero-Account")
                                .font(.system(size: 11))
                                .foregroundColor(.gray)
                        }
                        Spacer()
                        Text(model.connected ? "PROTECTED" : (model.connecting ? "CONNECTING" : "STANDBY"))
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundColor(accent)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 4)
                            .background(accent.opacity(0.16))
                            .clipShape(Capsule())
                    }

                    if !model.updateAvailableVersion.isEmpty {
                        Button(action: {
                            let urlStr = model.updateReleaseURL.isEmpty
                                ? "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/latest"
                                : model.updateReleaseURL
                            if urlStr.hasPrefix("https://"), let url = URL(string: urlStr) {
                                NSWorkspace.shared.open(url)
                            }
                        }) {
                            HStack {
                                Image(systemName: "arrow.down.circle.fill")
                                    .foregroundColor(cyan)
                                Text("Update \(model.updateAvailableVersion) available ->")
                                    .font(.system(size: 12, weight: .semibold, design: .monospaced))
                                    .foregroundColor(cyan)
                                Spacer()
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 8)
                            .background(cyan.opacity(0.12))
                            .overlay(RoundedRectangle(cornerRadius: 10).stroke(cyan.opacity(0.45), lineWidth: 1))
                            .cornerRadius(10)
                        }
                        .buttonStyle(.plain)
                    }

                    // Hero Power Card
                    HStack {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(model.connected ? "Protected" : (model.connecting ? "Handshaking..." : "Unprotected"))
                                .font(.system(size: 22, weight: .bold))
                                .foregroundColor(.white)
                            Text(model.connected
                                 ? (model.exitIp.isEmpty ? model.routeLabel : "Exit \(model.exitIp) • \(model.routeLabel)")
                                 : "Click power to route Mac through 2-hop PQ tunnel")
                                .font(.system(size: 12))
                                .foregroundColor(.gray)
                            if model.connected {
                                Text("\(model.transportLabel) • SPQR Rekeys: \(model.spqrRekeys) • Uptime: \(model.uptimeSeconds)s")
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundColor(emerald.opacity(0.9))
                            }
                        }
                        Spacer()
                        Button(action: {
                            if model.connected || model.connecting {
                                model.onDisconnect?()
                            } else {
                                model.onConnect?(model.selectedPreset, model.daitaStealth)
                            }
                        }) {
                            ZStack {
                                Circle()
                                    .fill(accent)
                                    .frame(width: 58, height: 58)
                                Image(systemName: model.connected ? "lock.fill" : "power")
                                    .font(.system(size: 22, weight: .bold))
                                    .foregroundColor(bg)
                            }
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(16)
                    .background(card)
                    .overlay(RoundedRectangle(cornerRadius: 16).stroke(accent.opacity(0.4), lineWidth: 1))
                    .cornerRadius(16)

                    // Circuit Route Picker with Live ms RTT badges
                    Text("2-HOP CIRCUIT ROUTE")
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .foregroundColor(.gray)

                    ForEach(MacCircuitPreset.all) { preset in
                        let selected = preset == model.selectedPreset
                        Button(action: {
                            model.selectedPreset = preset
                            if model.connected {
                                model.onConnect?(preset, model.daitaStealth)
                            }
                        }) {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(preset.label)
                                        .font(.system(size: 13, weight: .semibold))
                                        .foregroundColor(.white)
                                    Text(preset.subtitle)
                                        .font(.system(size: 11))
                                        .foregroundColor(.gray)
                                }
                                Spacer()
                                if let ms = preset.preferExit.isEmpty ? model.relayRttMs.values.min() : model.relayRttMs[preset.preferExit] {
                                    Text("\(ms) ms")
                                        .font(.system(size: 11, weight: .bold, design: .monospaced))
                                        .foregroundColor(ms <= 70 ? emerald : amber)
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 3)
                                        .background((ms <= 70 ? emerald : amber).opacity(0.14))
                                        .clipShape(Capsule())
                                }
                                if selected {
                                    Image(systemName: "checkmark.circle.fill")
                                        .foregroundColor(cyan)
                                }
                            }
                            .padding(.horizontal, 14)
                            .padding(.vertical, 10)
                            .background(selected ? cyan.opacity(0.12) : card)
                            .overlay(RoundedRectangle(cornerRadius: 12).stroke(selected ? cyan : Color.white.opacity(0.08), lineWidth: 1))
                            .cornerRadius(12)
                        }
                        .buttonStyle(.plain)
                    }

                    // Controls
                    VStack(spacing: 10) {
                        Toggle("Auto-Route All Mac Traffic (System Proxy)", isOn: Binding(
                            get: { model.autoRoute },
                            set: { val in
                                model.autoRoute = val
                                model.onToggleAutoRoute?(val)
                            }
                        ))
                        .foregroundColor(.white)
                        Toggle("Anti-DPI Stealth Padding (DAITA)", isOn: $model.daitaStealth)
                            .foregroundColor(.white)
                        Toggle("Full-Device L3 Tunnel (utun, requires admin)", isOn: Binding(
                            get: { model.fullL3Tun },
                            set: { val in
                                model.fullL3Tun = val
                                model.onToggleFullL3?(val)
                            }
                        ))
                            .foregroundColor(.white)
                        Toggle("Fail-Closed OS Kill-Switch (pf firewall)", isOn: Binding(
                            get: { model.killSwitchArmed },
                            set: { val in
                                model.onToggleKillSwitch?(val)
                            }
                        ))
                            .foregroundColor(.white)
                        if model.killSwitchArmed {
                            Text("Kill-Switch ARMED — non-VPN egress blocked")
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundColor(amber)
                        }
                        if model.fullL3Tun && geteuid() != 0 {
                            Button("Enable Admin L3 Helper (Touch ID / Password)") {
                                model.onElevateL3?()
                            }
                            .font(.system(size: 11, weight: .semibold))
                        }
                        if !model.l3TunDevice.isEmpty {
                            Text("Kernel L3 active on \(model.l3TunDevice) (all TCP + UDP apps)")
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundColor(emerald)
                        }
                    }
                    .padding(14)
                    .background(card)
                    .cornerRadius(14)

                    HStack(spacing: 10) {
                        Button("Buy 60 Passes ($5)") { model.onBuyPass?() }
                        Button("Force SPQR Rekey") { model.onRekey?() }
                            .disabled(!model.connected)
                        Button("Verify Exit IP") { model.onAudit?() }
                            .disabled(!model.connected)
                    }

                    HStack(spacing: 10) {
                        Button("Export Encrypted Vault") { model.onExportVault?() }
                        Button("Import Vault Backup") { model.onImportVault?() }
                    }

                    if !model.statusMessage.isEmpty {
                        Text(model.statusMessage)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundColor(model.statusIsError ? crimson : emerald)
                    }
                }
                .padding(18)
            }
        }
        .frame(minWidth: 460, minHeight: 620)
    }
}

final class QVeilAppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    private var window: NSWindow!
    private var statusItem: NSStatusItem!
    private var daemonProcess: Process?
    private var statusTimer: Timer?
    private var proxyCurrentlyApplied = false
    private var proxyApplyFailedForSession = false
    private var statusMenuItem: NSMenuItem!
    private var connectMenuItem: NSMenuItem!
    private var rekeyMenuItem: NSMenuItem!
    private var autoRouteMenuItem: NSMenuItem!
    private var isCheckingOut = false
    private let model = MacVpnModel()
    private let fullL3DefaultsKey = "qveil.fullL3Tun"

    private let listenAddr = "127.0.0.1:9099"
    private let socksHost = "127.0.0.1"
    private let socksPort = "1080"
    private lazy var authToken: String = {
        var bytes = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        return bytes.map { String(format: "%02x", $0) }.joined()
    }()

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.appearance = NSAppearance(named: .darkAqua)

        // Restore persisted Full-Device L3 TUN preference (including across admin relaunch via --l3-tun)
        let cliL3 = CommandLine.arguments.contains("--l3-tun")
        let savedL3 = UserDefaults.standard.bool(forKey: fullL3DefaultsKey)
        if cliL3 {
            UserDefaults.standard.set(true, forKey: fullL3DefaultsKey)
            model.fullL3Tun = true
            model.statusIsError = false
            model.statusMessage = (geteuid() == 0)
                ? "Admin L3 Helper active — Full-Device L3 Tunnel enabled"
                : "Full-Device L3 Tunnel enabled"
        } else {
            model.fullL3Tun = savedL3
        }

        // Crash-safe recovery: clear any stale SOCKS proxy left by a prior crash or power loss
        disableSystemProxy(reportErrors: false)

        // Automatically trigger QUIC + Raw-UDP network migration when Mac wakes from sleep
        NSWorkspace.shared.notificationCenter.addObserver(
            self,
            selector: #selector(handleSystemWake),
            name: NSWorkspace.didWakeNotification,
            object: nil
        )

        wireModelCallbacks()
        startEmbeddedDaemon()
        setupStatusBar()
        setupMainWindow()
        startStatusPolling()
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 1.0) { [weak self] in
            self?.fetchRelayRtts()
            self?.checkForClientUpdate()
        }
    }

    private func wireModelCallbacks() {
        model.onConnect = { [weak self] preset, daita in
            self?.connectWithPreset(preset, daita: daita)
        }
        model.onDisconnect = { [weak self] in
            self?.disconnectTunnel()
        }
        model.onBuyPass = { [weak self] in
            self?.startStripeCheckout()
        }
        model.onExportVault = { [weak self] in
            self?.promptExportEncryptedVault()
        }
        model.onImportVault = { [weak self] in
            self?.promptImportEncryptedVault()
        }
        model.onElevateL3 = { [weak self] in
            self?.relaunchElevatedForL3()
        }
        model.onRekey = { [weak self] in
            self?.triggerRekey()
        }
        model.onAudit = { [weak self] in
            self?.runInTunnelAudit()
        }
        model.onToggleAutoRoute = { [weak self] enabled in
            guard let self = self else { return }
            self.autoRouteMenuItem.state = enabled ? .on : .off
            self.proxyApplyFailedForSession = false
            if !enabled && self.proxyCurrentlyApplied {
                self.disableSystemProxy(reportErrors: true)
            } else if enabled && self.model.connected && !self.proxyCurrentlyApplied {
                self.enableSystemProxy()
            }
        }
        model.onToggleFullL3 = { [weak self] enabled in
            guard let self = self else { return }
            UserDefaults.standard.set(enabled, forKey: self.fullL3DefaultsKey)
        }
        model.onToggleKillSwitch = { [weak self] enabled in
            self?.setKillSwitch(enabled: enabled)
        }
    }

    @objc private func handleSystemWake() {
        if model.connected {
            postEngineAPI(path: "/api/network/migrate", body: nil)
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showMainWindow()
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        statusTimer?.invalidate()
        // Synchronously release Kill-Switch if armed so quitting never blocks Mac internet egress.
        if model.killSwitchArmed, let ksUrl = URL(string: "http://\(listenAddr)/api/killswitch/release") {
            var ksReq = URLRequest(url: ksUrl)
            ksReq.httpMethod = "POST"
            ksReq.timeoutInterval = 1.5
            ksReq.setValue(authToken, forHTTPHeaderField: "X-QVeil-Token")
            let ksSem = DispatchSemaphore(value: 0)
            URLSession.shared.dataTask(with: ksReq) { _, _, _ in ksSem.signal() }.resume()
            _ = ksSem.wait(timeout: .now() + 1.5)
        }
        // Synchronously ask daemon to disconnect & tear down L3 utun routes/DNS before terminating.
        if let url = URL(string: "http://\(listenAddr)/api/disconnect") {
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.timeoutInterval = 1.5
            req.setValue(authToken, forHTTPHeaderField: "X-QVeil-Token")
            let sem = DispatchSemaphore(value: 0)
            URLSession.shared.dataTask(with: req) { _, _, _ in sem.signal() }.resume()
            _ = sem.wait(timeout: .now() + 1.5)
        }
        disableSystemProxy(reportErrors: false)
        stopEmbeddedDaemon()
    }

    private func startEmbeddedDaemon() {
        guard let binPath = Bundle.main.path(forResource: "qveil-ui", ofType: nil) else { return }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: binPath)
        proc.arguments = ["-no-open", "-listen", listenAddr]
        var env = ProcessInfo.processInfo.environment
        env["QVEIL_AUTH_TOKEN"] = authToken
        proc.environment = env
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            daemonProcess = proc
        } catch {
            NSLog("Q-Veil daemon start failed: %@", error.localizedDescription)
        }
    }

    private func stopEmbeddedDaemon() {
        if let proc = daemonProcess, proc.isRunning {
            proc.terminate()
            proc.waitUntilExit()
        }
        daemonProcess = nil
    }

    private func makeMenuBarTemplateIcon(connected: Bool) -> NSImage {
        let size = NSSize(width: 18, height: 18)
        let img = NSImage(size: size, flipped: false) { _ in
            NSColor.black.setStroke()
            NSColor.black.setFill()
            let shield = NSBezierPath()
            shield.move(to: NSPoint(x: 9.0, y: 15.8))
            shield.line(to: NSPoint(x: 14.4, y: 13.4))
            shield.curve(to: NSPoint(x: 9.0, y: 2.6), controlPoint1: NSPoint(x: 14.4, y: 7.4), controlPoint2: NSPoint(x: 12.2, y: 4.1))
            shield.curve(to: NSPoint(x: 3.6, y: 13.4), controlPoint1: NSPoint(x: 5.8, y: 4.1), controlPoint2: NSPoint(x: 3.6, y: 7.4))
            shield.close()
            shield.lineWidth = 1.55
            shield.lineJoinStyle = .round
            if connected { shield.fill() } else { shield.stroke() }
            return true
        }
        img.isTemplate = true
        return img
    }

    private func setupStatusBar() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        statusItem.isVisible = true
        if let btn = statusItem.button {
            btn.image = makeMenuBarTemplateIcon(connected: false)
            btn.imagePosition = .imageOnly
            btn.toolTip = "Q-Veil Post-Quantum VPN (Disconnected)"
        }
        let menu = NSMenu()
        statusMenuItem = NSMenuItem(title: "Status: Disconnected", action: nil, keyEquivalent: "")
        statusMenuItem.isEnabled = false
        menu.addItem(statusMenuItem)
        menu.addItem(NSMenuItem.separator())

        connectMenuItem = NSMenuItem(title: "Connect (Fastest Auto · PQ)", action: #selector(toggleConnection), keyEquivalent: "c")
        connectMenuItem.target = self
        menu.addItem(connectMenuItem)

        rekeyMenuItem = NSMenuItem(title: "Force SPQR Post-Quantum Rekey", action: #selector(triggerRekey), keyEquivalent: "r")
        rekeyMenuItem.target = self
        rekeyMenuItem.isEnabled = false
        menu.addItem(rekeyMenuItem)

        let openItem = NSMenuItem(title: "Open Q-Veil VPN", action: #selector(showMainWindow), keyEquivalent: "o")
        openItem.target = self
        menu.addItem(openItem)

        menu.addItem(NSMenuItem.separator())
        autoRouteMenuItem = NSMenuItem(title: "Auto-Route All Mac Traffic (System Proxy)", action: #selector(toggleAutoRoute), keyEquivalent: "")
        autoRouteMenuItem.target = self
        autoRouteMenuItem.state = .on
        menu.addItem(autoRouteMenuItem)

        let restoreItem = NSMenuItem(title: "Restore Normal Network (Disable Proxy)", action: #selector(manualDisableProxy), keyEquivalent: "")
        restoreItem.target = self
        menu.addItem(restoreItem)

        menu.addItem(NSMenuItem.separator())
        let quitItem = NSMenuItem(title: "Quit Q-Veil VPN", action: #selector(quitApp), keyEquivalent: "q")
        quitItem.target = self
        menu.addItem(quitItem)
        statusItem.menu = menu
    }

    private func setupMainWindow() {
        let rect = NSRect(x: 0, y: 0, width: 500, height: 660)
        window = NSWindow(
            contentRect: rect,
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "Q-Veil VPN — Zero-Lattice-SPOF Post-Quantum Privacy"
        window.titlebarAppearsTransparent = true
        window.backgroundColor = NSColor(red: 0.027, green: 0.043, blue: 0.071, alpha: 1.0)
        window.minSize = NSSize(width: 460, height: 600)
        window.isReleasedWhenClosed = false
        window.center()
        window.delegate = self
        window.contentView = NSHostingView(rootView: QVeilMacDashboardView(model: model))
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    private func startStatusPolling() {
        statusTimer = Timer.scheduledTimer(withTimeInterval: 1.5, repeats: true) { [weak self] _ in
            self?.pollDaemonStatus()
        }
    }

    private func pollDaemonStatus() {
        guard let url = URL(string: "http://\(listenAddr)/api/status") else { return }
        URLSession.shared.dataTask(with: url) { [weak self] data, _, _ in
            guard let self = self, let data = data,
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
            let connected = (json["connected"] as? Bool) ?? false
            let guardObj = json["guard"] as? [String: Any]
            let exitObj = json["exit"] as? [String: Any]
            let g = (guardObj?["jurisdiction"] as? String) ?? ""
            let x = (exitObj?["jurisdiction"] as? String) ?? ""
            let gAddr = (guardObj?["address"] as? String) ?? (guardObj?["addr"] as? String) ?? ""
            let route = (!g.isEmpty && !x.isEmpty) ? "\(g) -> \(x)" : "PQ 2-Hop"
            let rekeys = (json["spqrRekeys"] as? Int) ?? 0
            let uptime = (json["uptimeSeconds"] as? Int) ?? 0
            let udpFast = (json["udpFastPathActive"] as? Bool) ?? false
            let l3Dev = (json["l3TunDevice"] as? String) ?? ""
            let l3Err = (json["l3Error"] as? String) ?? ""

            DispatchQueue.main.async {
                let becameConnected = connected && !self.model.connected
                self.model.connected = connected
                if connected { self.model.connecting = false }
                self.model.routeLabel = route
                self.model.guardAddress = connected ? gAddr : ""
                self.model.spqrRekeys = rekeys
                self.model.uptimeSeconds = uptime
                self.model.l3TunDevice = connected ? l3Dev : ""
                if !l3Dev.isEmpty {
                    self.model.transportLabel = "Kernel L3 (\(l3Dev)) + Raw-UDP :8444"
                } else {
                    self.model.transportLabel = udpFast ? "Raw-UDP L3 :8444" : "QUIC-PQ :8443"
                }
                if connected && !l3Err.isEmpty && self.model.statusMessage.isEmpty {
                    self.model.statusIsError = true
                    self.model.statusMessage = "L3 utun requires root (\(l3Err)); using system proxy"
                }
                self.rekeyMenuItem.isEnabled = connected

                if connected {
                    self.statusMenuItem.title = "Status: Protected (\(route))"
                    self.connectMenuItem.title = "Disconnect Q-Veil VPN"
                    self.statusItem.button?.image = self.makeMenuBarTemplateIcon(connected: true)
                    self.statusItem.button?.toolTip = "Q-Veil VPN — Protected (\(route))"
                    if l3Dev.isEmpty && self.model.autoRoute && !self.proxyCurrentlyApplied && !self.proxyApplyFailedForSession {
                        self.enableSystemProxy()
                    }
                    if becameConnected {
                        self.runInTunnelAudit()
                    }
                } else {
                    self.model.exitIp = ""
                    self.proxyApplyFailedForSession = false
                    self.statusMenuItem.title = "Status: Disconnected"
                    self.connectMenuItem.title = "Connect (Fastest Auto · PQ)"
                    self.statusItem.button?.image = self.makeMenuBarTemplateIcon(connected: false)
                    self.statusItem.button?.toolTip = "Q-Veil VPN — Disconnected"
                    if self.proxyCurrentlyApplied {
                        self.disableSystemProxy(reportErrors: true)
                    }
                }
            }
        }.resume()
    }

    private func fetchRelayRtts() {
        guard let url = URL(string: "http://\(listenAddr)/api/directory/relays") else { return }
        URLSession.shared.dataTask(with: url) { [weak self] data, _, _ in
            guard let self = self, let data = data,
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let arr = json["relays"] as? [[String: Any]] else { return }
            var rtts: [String: Int] = [:]
            for item in arr {
                if let j = item["jurisdiction"] as? String, let ms = item["rttMs"] as? Int, ms > 0 {
                    if let prev = rtts[j] { rtts[j] = min(prev, ms) } else { rtts[j] = ms }
                }
            }
            DispatchQueue.main.async { self.model.relayRttMs = rtts }
        }.resume()
    }

    private func checkForClientUpdate() {
        guard let url = URL(string: "http://\(listenAddr)/api/update/check") else { return }
        URLSession.shared.dataTask(with: url) { [weak self] data, _, _ in
            guard let self = self, let data = data,
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
            let available = (json["updateAvailable"] as? Bool) ?? false
            let latest = (json["latestVersion"] as? String) ?? ""
            let releaseUrl = (json["releaseUrl"] as? String) ?? ""
            if available && !latest.isEmpty {
                DispatchQueue.main.async {
                    self.model.updateAvailableVersion = latest
                    self.model.updateReleaseURL = releaseUrl
                }
            }
        }.resume()
    }

    private func runInTunnelAudit() {
        guard let url = URL(string: "http://\(listenAddr)/api/audit") else { return }
        URLSession.shared.dataTask(with: url) { [weak self] data, _, _ in
            guard let self = self, let data = data,
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
            let ip = (json["exitIp"] as? String) ?? ""
            let sig = (json["signalOk"] as? Bool) ?? false
            DispatchQueue.main.async {
                if !ip.isEmpty {
                    self.model.exitIp = ip
                    if !self.proxyApplyFailedForSession {
                        self.model.statusIsError = false
                        self.model.statusMessage = "Verified in-tunnel Exit IP \(ip) • Signal \(sig ? "OK" : "check")"
                    }
                }
            }
        }.resume()
    }

    private func extractBackendError(data: Data?, statusCode: Int) -> String {
        if let data = data, !data.isEmpty {
            if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let msg = obj["error"] as? String, !msg.isEmpty {
                return msg
            }
            if let raw = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty {
                return raw
            }
        }
        return "HTTP \(statusCode)"
    }

    private func connectWithPreset(_ preset: MacCircuitPreset, daita: Bool) {
        DispatchQueue.main.async {
            self.model.connecting = true
            self.model.statusIsError = false
            self.model.statusMessage = ""
            self.proxyApplyFailedForSession = false
        }
        let payload: [String: Any] = [
            "mode": "auto",
            "issuerUrl": "https://vpn.tsotchke.net",
            "authorityId": "c7a70cf16dc10b25fdbb76e4c2c3858d47133f914412f640f5b3ae9428cd671c",
            "preferGuard": preset.preferGuard,
            "preferExit": preset.preferExit,
            "padCells": true,
            "daitaMs": daita ? 120 : 0,
            "fullL3Tun": model.fullL3Tun
        ]
        postEngineAPI(path: "/api/connect", body: payload, timeout: 45) { [weak self] data, response, error in
            guard let self = self else { return }
            if let error = error {
                DispatchQueue.main.async {
                    self.model.connecting = false
                    self.model.statusIsError = true
                    self.model.statusMessage = "Connect failed: \(error.localizedDescription)"
                }
                return
            }
            guard let http = response as? HTTPURLResponse else {
                DispatchQueue.main.async {
                    self.model.connecting = false
                    self.model.statusIsError = true
                    self.model.statusMessage = "Connect failed: invalid response from local engine"
                }
                return
            }
            guard (200...299).contains(http.statusCode) else {
                let errMsg = self.extractBackendError(data: data, statusCode: http.statusCode)
                DispatchQueue.main.async {
                    self.model.connecting = false
                    self.model.statusIsError = true
                    self.model.statusMessage = "Connect failed (\(http.statusCode)): \(errMsg)"
                }
                return
            }
            guard let data = data,
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                DispatchQueue.main.async {
                    self.model.connecting = false
                    self.model.statusIsError = true
                    self.model.statusMessage = "Connect failed: malformed JSON status from engine"
                }
                return
            }
            let isConn = (json["connected"] as? Bool) ?? false
            if !isConn {
                DispatchQueue.main.async {
                    self.model.connecting = false
                    self.model.statusIsError = true
                    self.model.statusMessage = "Connect failed: tunnel did not enter connected state"
                }
            }
            self.pollDaemonStatus()
        }
    }

    private func disconnectTunnel() {
        DispatchQueue.main.async {
            self.model.connecting = false
        }
        postEngineAPI(path: "/api/disconnect", body: nil) { [weak self] data, response, error in
            guard let self = self else { return }
            if let error = error {
                DispatchQueue.main.async {
                    self.model.connecting = false
                    self.model.statusIsError = true
                    self.model.statusMessage = "Disconnect failed: \(error.localizedDescription)"
                }
            } else if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                let errMsg = self.extractBackendError(data: data, statusCode: http.statusCode)
                DispatchQueue.main.async {
                    self.model.connecting = false
                    self.model.statusIsError = true
                    self.model.statusMessage = "Disconnect failed (\(http.statusCode)): \(errMsg)"
                }
            }
            self.pollDaemonStatus()
        }
    }

    private func parseHostPort(_ raw: String) -> (String, Int) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return ("", 8443) }
        if let colon = trimmed.lastIndex(of: ":") {
            let host = String(trimmed[..<colon]).trimmingCharacters(in: CharacterSet(charactersIn: "[] "))
            let portStr = String(trimmed[trimmed.index(after: colon)...])
            let port = Int(portStr) ?? 8443
            return (host, port > 0 ? port : 8443)
        }
        return (trimmed, 8443)
    }

    private func setKillSwitch(enabled: Bool) {
        if enabled {
            let (guardIp, guardPort) = parseHostPort(model.guardAddress)
            let lower = guardIp.lowercased()
            if lower.isEmpty || lower == "127.0.0.1" || lower == "localhost" || lower == "::1" {
                DispatchQueue.main.async {
                    self.model.killSwitchArmed = false
                    self.model.statusIsError = true
                    self.model.statusMessage = "Connect to a live Q-Veil relay before arming the OS Kill-Switch."
                }
                return
            }
            let body: [String: Any] = ["guardIp": guardIp, "guardPort": guardPort]
            postEngineAPI(path: "/api/killswitch/apply", body: body) { [weak self] data, response, error in
                guard let self = self else { return }
                if let error = error {
                    DispatchQueue.main.async {
                        self.model.killSwitchArmed = false
                        self.model.statusIsError = true
                        self.model.statusMessage = "Kill-Switch apply failed: \(error.localizedDescription)"
                    }
                    return
                }
                guard let http = response as? HTTPURLResponse else {
                    DispatchQueue.main.async {
                        self.model.killSwitchArmed = false
                        self.model.statusIsError = true
                        self.model.statusMessage = "Kill-Switch apply failed: invalid engine response"
                    }
                    return
                }
                guard (200...299).contains(http.statusCode),
                      let data = data,
                      let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                    let errMsg = self.extractBackendError(data: data, statusCode: http.statusCode)
                    DispatchQueue.main.async {
                        self.model.killSwitchArmed = false
                        self.model.statusIsError = true
                        self.model.statusMessage = "Kill-Switch apply failed (\(http.statusCode)): \(errMsg)"
                    }
                    return
                }
                let applied = (obj["applied"] as? Bool) ?? false
                let errText = (obj["error"] as? String) ?? ""
                DispatchQueue.main.async {
                    self.model.killSwitchArmed = applied
                    self.model.statusIsError = !applied
                    if applied {
                        self.model.statusMessage = "OS Kill-Switch ARMED (only \(guardIp):\(guardPort) allowed)"
                    } else {
                        let detail = errText.isEmpty ? "requires qveil-killswitch helper or Admin elevation" : errText
                        self.model.statusMessage = "Kill-Switch not armed: \(detail)"
                    }
                }
            }
        } else {
            postEngineAPI(path: "/api/killswitch/release", body: nil) { [weak self] data, response, error in
                guard let self = self else { return }
                if let error = error {
                    DispatchQueue.main.async {
                        self.model.killSwitchArmed = true
                        self.model.statusIsError = true
                        self.model.statusMessage = "Kill-Switch release failed: \(error.localizedDescription)"
                    }
                    return
                }
                guard let http = response as? HTTPURLResponse else {
                    DispatchQueue.main.async {
                        self.model.killSwitchArmed = true
                        self.model.statusIsError = true
                        self.model.statusMessage = "Kill-Switch release failed: invalid engine response"
                    }
                    return
                }
                guard (200...299).contains(http.statusCode),
                      let data = data,
                      let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                    let errMsg = self.extractBackendError(data: data, statusCode: http.statusCode)
                    DispatchQueue.main.async {
                        self.model.killSwitchArmed = true
                        self.model.statusIsError = true
                        self.model.statusMessage = "Kill-Switch release failed (\(http.statusCode)): \(errMsg)"
                    }
                    return
                }
                let released = (obj["released"] as? Bool) ?? (obj["removed"] as? Bool) ?? false
                let errText = (obj["error"] as? String) ?? ""
                DispatchQueue.main.async {
                    self.model.killSwitchArmed = !released
                    self.model.statusIsError = !released
                    if released {
                        self.model.statusMessage = "OS Kill-Switch released."
                    } else {
                        let detail = errText.isEmpty ? "requires qveil-killswitch helper or Admin elevation" : errText
                        self.model.statusMessage = "Kill-Switch release failed: \(detail)"
                    }
                }
            }
        }
    }

    @objc private func toggleConnection() {
        if model.connected || model.connecting {
            disconnectTunnel()
        } else {
            connectWithPreset(model.selectedPreset, daita: model.daitaStealth)
        }
    }

    @objc private func triggerRekey() {
        postEngineAPI(path: "/api/rekey", body: nil) { [weak self] data, response, error in
            guard let self = self else { return }
            if let error = error {
                DispatchQueue.main.async {
                    self.model.statusIsError = true
                    self.model.statusMessage = "Rekey failed: \(error.localizedDescription)"
                }
            } else if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                let errMsg = self.extractBackendError(data: data, statusCode: http.statusCode)
                DispatchQueue.main.async {
                    self.model.statusIsError = true
                    self.model.statusMessage = "Rekey failed (\(http.statusCode)): \(errMsg)"
                }
            } else {
                DispatchQueue.main.async {
                    self.model.statusIsError = false
                    self.model.statusMessage = "SPQR post-quantum ratchet triggered"
                }
            }
            self.pollDaemonStatus()
        }
    }

    private func postEngineAPI(
        path: String,
        body: [String: Any]?,
        timeout: TimeInterval = 15,
        completion: ((Data?, URLResponse?, Error?) -> Void)? = nil
    ) {
        guard let url = URL(string: "http://\(listenAddr)\(path)") else {
            completion?(nil, nil, URLError(.badURL))
            return
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.timeoutInterval = timeout
        req.setValue(authToken, forHTTPHeaderField: "X-QVeil-Token")
        if let body = body, let data = try? JSONSerialization.data(withJSONObject: body) {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = data
        }
        URLSession.shared.dataTask(with: req) { [weak self] data, resp, err in
            if let completion = completion {
                completion(data, resp, err)
            } else {
                self?.pollDaemonStatus()
            }
        }.resume()
    }

    private func activeMacNetworkServices() -> [String] {
        let proc = Process()
        let pipe = Pipe()
        proc.executableURL = URL(fileURLWithPath: "/usr/sbin/networksetup")
        proc.arguments = ["-listallnetworkservices"]
        proc.standardOutput = pipe
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            proc.waitUntilExit()
            let out = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            return out.split(separator: "\n")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty && !$0.hasPrefix("An asterisk") && !$0.hasPrefix("*") }
                .filter { !$0.contains("Bluetooth") && !$0.contains("FireWire") }
        } catch {
            return ["Wi-Fi"]
        }
    }

    private func runNetworkSetup(_ args: [String]) -> (Bool, String) {
        let proc = Process()
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.executableURL = URL(fileURLWithPath: "/usr/sbin/networksetup")
        proc.arguments = args
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        do {
            try proc.run()
            proc.waitUntilExit()
            let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
            let errStr = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let outStr = String(data: outData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let detail = !errStr.isEmpty ? errStr : outStr
            return (proc.terminationStatus == 0, detail)
        } catch {
            return (false, error.localizedDescription)
        }
    }

    private func enableSystemProxy() {
        let services = activeMacNetworkServices()
        var appliedAny = false
        var failures: [String] = []
        for svc in services {
            let (okSet, errSet) = runNetworkSetup(["-setsocksfirewallproxy", svc, socksHost, socksPort])
            if !okSet {
                failures.append("\(svc): \(errSet.isEmpty ? "setsocksfirewallproxy failed" : errSet)")
                continue
            }
            let (okOn, errOn) = runNetworkSetup(["-setsocksfirewallproxystate", svc, "on"])
            if !okOn {
                failures.append("\(svc): \(errOn.isEmpty ? "setsocksfirewallproxystate on failed" : errOn)")
                continue
            }
            appliedAny = true
        }
        proxyCurrentlyApplied = appliedAny
        if !failures.isEmpty {
            proxyApplyFailedForSession = !appliedAny
            let summary = failures.joined(separator: "; ")
            DispatchQueue.main.async {
                self.model.statusIsError = true
                self.model.statusMessage = appliedAny
                    ? "System proxy partially applied (\(summary))"
                    : "System proxy failed — traffic NOT routed via macOS proxy (\(summary)). Grant permissions or enable Admin L3 Helper."
            }
        }
    }

    private func disableSystemProxy(reportErrors: Bool = false) {
        let services = activeMacNetworkServices()
        var failures: [String] = []
        for svc in services {
            let (okOff, errOff) = runNetworkSetup(["-setsocksfirewallproxystate", svc, "off"])
            if !okOff {
                failures.append("\(svc): \(errOff.isEmpty ? "setsocksfirewallproxystate off failed" : errOff)")
            }
        }
        proxyCurrentlyApplied = !failures.isEmpty && proxyCurrentlyApplied
        if reportErrors && !failures.isEmpty {
            let summary = failures.joined(separator: "; ")
            DispatchQueue.main.async {
                self.model.statusIsError = true
                self.model.statusMessage = "Failed to disable macOS system proxy: \(summary)"
            }
        }
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        sender.orderOut(nil)
        return false
    }

    @objc private func showMainWindow() {
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func toggleAutoRoute() {
        model.autoRoute.toggle()
        autoRouteMenuItem.state = model.autoRoute ? .on : .off
        proxyApplyFailedForSession = false
        if !model.autoRoute && proxyCurrentlyApplied {
            disableSystemProxy(reportErrors: true)
        } else if model.autoRoute && model.connected && !proxyCurrentlyApplied {
            enableSystemProxy()
        }
    }

    private func startStripeCheckout() {
        if isCheckingOut { return }
        isCheckingOut = true
        DispatchQueue.main.async { self.model.statusMessage = "Opening Stripe Checkout..." }
        DispatchQueue.global(qos: .userInitiated).async {
            defer { self.isCheckingOut = false }
            guard let url = URL(string: "http://\(self.listenAddr)/api/wallet/stripe-checkout") else { return }
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.setValue(self.authToken, forHTTPHeaderField: "X-QVeil-Token")
            req.httpBody = try? JSONSerialization.data(withJSONObject: ["issuerUrl": "https://vpn.tsotchke.net", "planId": "vpn_monthly"])
            let sem = DispatchSemaphore(value: 0)
            var sessionId: String?
            var checkoutURL: String?
            URLSession.shared.dataTask(with: req) { data, _, _ in
                if let d = data,
                   let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
                    sessionId = obj["sessionId"] as? String
                    checkoutURL = obj["url"] as? String
                }
                sem.signal()
            }.resume()
            _ = sem.wait(timeout: .now() + 15)
            guard let sid = sessionId, let curlStr = checkoutURL,
                  curlStr.hasPrefix("https://checkout.stripe.com/"),
                  let openUrl = URL(string: curlStr) else {
                DispatchQueue.main.async { self.model.statusMessage = "Could not start Stripe Checkout" }
                return
            }
            DispatchQueue.main.async {
                NSWorkspace.shared.open(openUrl)
                self.model.statusMessage = "Complete checkout in browser — auto-minting 60 blind passes..."
            }
            guard let mintUrl = URL(string: "http://\(self.listenAddr)/api/wallet/mint-stripe") else { return }
            for _ in 0..<100 {
                Thread.sleep(forTimeInterval: 3.0)
                var mReq = URLRequest(url: mintUrl)
                mReq.httpMethod = "POST"
                mReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
                mReq.setValue(self.authToken, forHTTPHeaderField: "X-QVeil-Token")
                mReq.httpBody = try? JSONSerialization.data(withJSONObject: ["issuerUrl": "https://vpn.tsotchke.net", "sessionId": sid])
                let mSem = DispatchSemaphore(value: 0)
                var paid = false
                var minted = 0
                URLSession.shared.dataTask(with: mReq) { data, _, _ in
                    if let d = data,
                       let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
                        paid = obj["paid"] as? Bool ?? false
                        minted = obj["minted"] as? Int ?? 0
                    }
                    mSem.signal()
                }.resume()
                _ = mSem.wait(timeout: .now() + 25)
                if paid {
                    DispatchQueue.main.async {
                        self.model.statusMessage = "Minted \(minted) anonymous RFC 9474 passes into encrypted wallet!"
                    }
                    return
                }
            }
        }
    }

    private func promptExportEncryptedVault() {
        let alert = NSAlert()
        alert.messageText = "Q-Veil Encrypted Pass Vault"
        alert.informativeText = "Enter a passphrase (min 8 characters) to seal your anonymous passes with Argon2id + ChaCha20-Poly1305."
        let pwField = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        alert.accessoryView = pwField
        alert.addButton(withTitle: "Export & Copy")
        alert.addButton(withTitle: "Cancel")
        if alert.runModal() != .alertFirstButtonReturn { return }
        let passphrase = pwField.stringValue
        guard passphrase.count >= 8 else {
            model.statusMessage = "Passphrase must be at least 8 characters"
            return
        }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self,
                  let vUrl = URL(string: "http://\(self.listenAddr)/api/wallet/vouchers"),
                  let eUrl = URL(string: "http://\(self.listenAddr)/api/vault/export") else { return }
            URLSession.shared.dataTask(with: vUrl) { data, _, _ in
                guard let data = data,
                      let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                      let vouchers = obj["vouchers"] as? [[String: Any]], !vouchers.isEmpty else {
                    DispatchQueue.main.async { self.model.statusMessage = "No unused passes in wallet to export" }
                    return
                }
                var req = URLRequest(url: eUrl)
                req.httpMethod = "POST"
                req.setValue("application/json", forHTTPHeaderField: "Content-Type")
                req.setValue(self.authToken, forHTTPHeaderField: "X-QVeil-Token")
                req.httpBody = try? JSONSerialization.data(withJSONObject: ["vouchers": vouchers, "passphrase": passphrase])
                URLSession.shared.dataTask(with: req) { eData, eResp, _ in
                    guard let http = eResp as? HTTPURLResponse, (200...299).contains(http.statusCode),
                          let eData = eData,
                          let eObj = try? JSONSerialization.jsonObject(with: eData) as? [String: Any],
                          let blob = eObj["blob"] as? String else {
                        DispatchQueue.main.async { self.model.statusMessage = "Vault export failed" }
                        return
                    }
                    let count = eObj["count"] as? Int ?? vouchers.count
                    DispatchQueue.main.async {
                        let pb = NSPasteboard.general
                        pb.clearContents()
                        pb.setString("QVEIL-VAULT-V1:\(blob)", forType: .string)
                        self.model.statusMessage = "Encrypted \(count) passes copied to clipboard!"
                    }
                }.resume()
            }.resume()
        }
    }

    private func promptImportEncryptedVault() {
        let alert = NSAlert()
        alert.messageText = "Restore Encrypted Pass Vault"
        alert.informativeText = "Paste your QVEIL-VAULT-V1:... backup and enter its passphrase."
        let container = NSView(frame: NSRect(x: 0, y: 0, width: 320, height: 64))
        let blobField = NSTextField(frame: NSRect(x: 0, y: 34, width: 320, height: 24))
        blobField.placeholderString = "QVEIL-VAULT-V1:..."
        if let clip = NSPasteboard.general.string(forType: .string), clip.hasPrefix("QVEIL-VAULT-V1:") {
            blobField.stringValue = clip
        }
        let pwField = NSSecureTextField(frame: NSRect(x: 0, y: 4, width: 320, height: 24))
        pwField.placeholderString = "Vault passphrase"
        container.addSubview(blobField)
        container.addSubview(pwField)
        alert.accessoryView = container
        alert.addButton(withTitle: "Restore")
        alert.addButton(withTitle: "Cancel")
        if alert.runModal() != .alertFirstButtonReturn { return }
        var blob = blobField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        if blob.hasPrefix("QVEIL-VAULT-V1:") { blob = String(blob.dropFirst("QVEIL-VAULT-V1:".count)) }
        let passphrase = pwField.stringValue
        guard !blob.isEmpty, !passphrase.isEmpty else {
            model.statusMessage = "Vault backup and passphrase are required"
            return
        }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self,
                  let oUrl = URL(string: "http://\(self.listenAddr)/api/vault/import"),
                  let iUrl = URL(string: "http://\(self.listenAddr)/api/wallet/import") else { return }
            var req = URLRequest(url: oUrl)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.setValue(self.authToken, forHTTPHeaderField: "X-QVeil-Token")
            req.httpBody = try? JSONSerialization.data(withJSONObject: ["blob": blob, "passphrase": passphrase])
            URLSession.shared.dataTask(with: req) { oData, oResp, _ in
                guard let http = oResp as? HTTPURLResponse, (200...299).contains(http.statusCode),
                      let oData = oData,
                      let oObj = try? JSONSerialization.jsonObject(with: oData) as? [String: Any],
                      let vouchers = oObj["vouchers"] as? [[String: Any]] else {
                    DispatchQueue.main.async { self.model.statusMessage = "Wrong passphrase or corrupt vault backup" }
                    return
                }
                var impReq = URLRequest(url: iUrl)
                impReq.httpMethod = "POST"
                impReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
                impReq.setValue(self.authToken, forHTTPHeaderField: "X-QVeil-Token")
                impReq.httpBody = try? JSONSerialization.data(withJSONObject: ["vouchers": vouchers])
                URLSession.shared.dataTask(with: impReq) { iData, iResp, _ in
                    guard let iHttp = iResp as? HTTPURLResponse, (200...299).contains(iHttp.statusCode),
                          let iData = iData,
                          let iObj = try? JSONSerialization.jsonObject(with: iData) as? [String: Any] else {
                        DispatchQueue.main.async { self.model.statusMessage = "Wallet import failed" }
                        return
                    }
                    let added = iObj["added"] as? Int ?? vouchers.count
                    DispatchQueue.main.async {
                        self.model.statusMessage = "Restored \(added) anonymous passes into encrypted wallet!"
                    }
                }.resume()
            }.resume()
        }
    }

    private func relaunchElevatedForL3() {
        UserDefaults.standard.set(true, forKey: fullL3DefaultsKey)
        let exe = Bundle.main.executablePath ?? CommandLine.arguments[0]
        let existingWalletDir = ProcessInfo.processInfo.environment["QVEIL_WALLET_DIR"] ?? ""
        let walletDir = existingWalletDir.isEmpty
            ? (FileManager.default.homeDirectoryForCurrentUser.path + "/Library/Application Support/qveil")
            : existingWalletDir
        // Single-quote shell escaping prevents $(), backticks, and backslash expansion as root.
        let singleQuote: (String) -> String = { s in
            "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
        }
        let uid = getuid()
        let gid = getgid()
        let shellCmd = "QVEIL_WALLET_DIR=\(singleQuote(walletDir)) QVEIL_WALLET_UID=\(uid) QVEIL_WALLET_GID=\(gid) \(singleQuote(exe)) --l3-tun >/dev/null 2>&1 &"
        let appleEscaped = shellCmd.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        let script = "do shell script \"\(appleEscaped)\" with administrator privileges"
        let proc = Process()
        let errPipe = Pipe()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        proc.arguments = ["-e", script]
        proc.standardError = errPipe
        do {
            try proc.run()
            proc.waitUntilExit()
            if proc.terminationStatus == 0 {
                NSApp.terminate(nil)
            } else {
                let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                let errStr = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                DispatchQueue.main.async {
                    self.model.statusIsError = true
                    self.model.statusMessage = errStr.isEmpty ? "Admin elevation canceled" : "Admin elevation failed: \(errStr)"
                }
            }
        } catch {
            DispatchQueue.main.async {
                self.model.statusIsError = true
                self.model.statusMessage = "Admin elevation failed: \(error.localizedDescription)"
            }
        }
    }

    @objc private func manualDisableProxy() { disableSystemProxy(reportErrors: true) }
    @objc private func quitApp() { NSApp.terminate(nil) }
}

let app = NSApplication.shared
let delegate = QVeilAppDelegate()
app.delegate = delegate
app.run()
