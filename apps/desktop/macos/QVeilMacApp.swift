import Cocoa
import Security
import WebKit

final class QVeilAppDelegate: NSObject, NSApplicationDelegate, WKNavigationDelegate, NSWindowDelegate {
    private var window: NSWindow!
    private var webView: WKWebView!
    private var statusItem: NSStatusItem!
    private var daemonProcess: Process?
    private var statusTimer: Timer?
    private var autoRouteSystemTraffic = true
    private var proxyCurrentlyApplied = false
    private var currentlyConnected = false
    private var statusMenuItem: NSMenuItem!
    private var connectMenuItem: NSMenuItem!
    private var rekeyMenuItem: NSMenuItem!
    private var autoRouteMenuItem: NSMenuItem!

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

        // Crash-safe recovery: clear any stale SOCKS proxy left by a prior crash or power loss
        disableSystemProxy()

        // Automatically trigger QUIC + Raw-UDP network migration when Mac wakes from sleep
        NSWorkspace.shared.notificationCenter.addObserver(
            self,
            selector: #selector(handleSystemWake),
            name: NSWorkspace.didWakeNotification,
            object: nil
        )

        startEmbeddedDaemon()
        setupStatusBar()
        setupMainWindow()
        startStatusPolling()
    }

    @objc private func handleSystemWake() {
        if currentlyConnected {
            postEngineAPI(path: "/api/network/migrate", body: nil)
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return false // Stay alive in menu bar when window is closed
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showMainWindow()
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        statusTimer?.invalidate()
        disableSystemProxy()
        stopEmbeddedDaemon()
    }

    private func startEmbeddedDaemon() {
        guard let binPath = Bundle.main.path(forResource: "qveil-ui", ofType: nil) else {
            return
        }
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
            shield.curve(to: NSPoint(x: 9.0, y: 2.6),
                         controlPoint1: NSPoint(x: 14.4, y: 7.4),
                         controlPoint2: NSPoint(x: 12.2, y: 4.1))
            shield.curve(to: NSPoint(x: 3.6, y: 13.4),
                         controlPoint1: NSPoint(x: 5.8, y: 4.1),
                         controlPoint2: NSPoint(x: 3.6, y: 7.4))
            shield.close()
            shield.lineWidth = 1.55
            shield.lineJoinStyle = .round
            if connected {
                shield.fill()
            } else {
                shield.stroke()
            }

            let slash = NSBezierPath()
            slash.move(to: NSPoint(x: 2.2, y: 6.4))
            slash.curve(to: NSPoint(x: 15.8, y: 11.8),
                        controlPoint1: NSPoint(x: 6.0, y: 4.2),
                        controlPoint2: NSPoint(x: 12.4, y: 8.6))
            slash.lineWidth = 1.65
            slash.lineCapStyle = .round
            if connected {
                NSGraphicsContext.current?.compositingOperation = .clear
                slash.stroke()
                NSGraphicsContext.current?.compositingOperation = .sourceOver
            } else {
                slash.stroke()
            }

            let tail = NSBezierPath()
            tail.move(to: NSPoint(x: 11.8, y: 7.4))
            tail.line(to: NSPoint(x: 15.0, y: 3.6))
            tail.lineWidth = 1.75
            tail.lineCapStyle = .round
            tail.stroke()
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
            btn.title = ""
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

        let openItem = NSMenuItem(title: "Open Q-Veil Dashboard", action: #selector(showMainWindow), keyEquivalent: "o")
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
        let rect = NSRect(x: 0, y: 0, width: 560, height: 740)
        window = NSWindow(
            contentRect: rect,
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "Q-Veil VPN — Zero-Lattice-SPOF Post-Quantum Privacy"
        window.titlebarAppearsTransparent = true
        window.backgroundColor = NSColor(red: 0.031, green: 0.047, blue: 0.078, alpha: 1.0)
        window.minSize = NSSize(width: 440, height: 580)
        window.isReleasedWhenClosed = false
        window.center()
        window.delegate = self

        let cfg = WKWebViewConfiguration()
        cfg.websiteDataStore = .nonPersistent() // RAM-only WebView (zero disk cache/cookies)
        webView = WKWebView(frame: window.contentView!.bounds, configuration: cfg)
        webView.autoresizingMask = [.width, .height]
        webView.navigationDelegate = self
        webView.setValue(false, forKey: "drawsBackground")
        window.contentView?.addSubview(webView)

        loadDashboardWithRetry(attemptsLeft: 20)
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    private func loadDashboardWithRetry(attemptsLeft: Int) {
        guard let url = URL(string: "http://\(listenAddr)/") else { return }
        var req = URLRequest(url: url)
        req.timeoutInterval = 1.5
        URLSession.shared.dataTask(with: req) { [weak self] _, resp, _ in
            if let http = resp as? HTTPURLResponse, http.statusCode == 200 {
                DispatchQueue.main.async {
                    self?.webView.load(URLRequest(url: url))
                }
            } else if attemptsLeft > 0 {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) {
                    self?.loadDashboardWithRetry(attemptsLeft: attemptsLeft - 1)
                }
            }
        }.resume()
    }

    func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        if let url = navigationAction.request.url,
           let host = url.host,
           host != "127.0.0.1" && host != "localhost" {
            NSWorkspace.shared.open(url)
            decisionHandler(.cancel)
            return
        }
        decisionHandler(.allow)
    }

    private func startStatusPolling() {
        statusTimer = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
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
            let g = (guardObj?["jurisdiction"] as? String) ?? (guardObj?["id"] as? String) ?? ""
            let x = (exitObj?["jurisdiction"] as? String) ?? (exitObj?["id"] as? String) ?? ""
            let route = (!g.isEmpty && !x.isEmpty) ? "\(g) -> \(x)" : "PQ 2-Hop"
            DispatchQueue.main.async {
                self.currentlyConnected = connected
                self.rekeyMenuItem.isEnabled = connected
                if connected {
                    self.statusMenuItem.title = "Status: Protected (\(route))"
                    self.connectMenuItem.title = "Disconnect Q-Veil VPN"
                    self.statusItem.button?.image = self.makeMenuBarTemplateIcon(connected: true)
                    self.statusItem.button?.toolTip = "Q-Veil VPN — Protected (\(route))"
                    if self.autoRouteSystemTraffic && !self.proxyCurrentlyApplied {
                        self.enableSystemProxy()
                    }
                } else {
                    self.statusMenuItem.title = "Status: Disconnected"
                    self.connectMenuItem.title = "Connect (Fastest Auto · PQ)"
                    self.statusItem.button?.image = self.makeMenuBarTemplateIcon(connected: false)
                    self.statusItem.button?.toolTip = "Q-Veil VPN — Disconnected"
                    if self.proxyCurrentlyApplied {
                        self.disableSystemProxy()
                    }
                }
            }
        }.resume()
    }

    @objc private func toggleConnection() {
        if currentlyConnected {
            postEngineAPI(path: "/api/disconnect", body: nil)
        } else {
            let payload: [String: Any] = [
                "mode": "auto",
                "issuerUrl": "https://vpn.tsotchke.net",
                "authorityId": "c7a70cf16dc10b25fdbb76e4c2c3858d47133f914412f640f5b3ae9428cd671c",
                "padCells": true,
                "daitaMs": 0
            ]
            postEngineAPI(path: "/api/connect", body: payload)
        }
    }

    @objc private func triggerRekey() {
        postEngineAPI(path: "/api/rekey", body: nil)
    }

    private func postEngineAPI(path: String, body: [String: Any]?) {
        guard let url = URL(string: "http://\(listenAddr)\(path)") else { return }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.timeoutInterval = 15
        req.setValue(authToken, forHTTPHeaderField: "X-QVeil-Token")
        if let body = body, let data = try? JSONSerialization.data(withJSONObject: body) {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = data
        }
        URLSession.shared.dataTask(with: req) { [weak self] _, _, _ in
            self?.pollDaemonStatus()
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
                .filter { !$0.contains("Bluetooth") && !$0.contains("FireWire") && !$0.contains("iPhone") }
        } catch {
            return ["Wi-Fi"]
        }
    }

    private func runNetworkSetup(_ args: [String]) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/sbin/networksetup")
        proc.arguments = args
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        try? proc.run()
        proc.waitUntilExit()
    }

    private func enableSystemProxy() {
        for svc in activeMacNetworkServices() {
            runNetworkSetup(["-setsocksfirewallproxy", svc, socksHost, socksPort])
            runNetworkSetup(["-setsocksfirewallproxystate", svc, "on"])
        }
        proxyCurrentlyApplied = true
    }

    private func disableSystemProxy() {
        for svc in activeMacNetworkServices() {
            runNetworkSetup(["-setsocksfirewallproxystate", svc, "off"])
        }
        proxyCurrentlyApplied = false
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
        autoRouteSystemTraffic.toggle()
        autoRouteMenuItem.state = autoRouteSystemTraffic ? .on : .off
        if !autoRouteSystemTraffic && proxyCurrentlyApplied {
            disableSystemProxy()
        }
    }

    @objc private func manualDisableProxy() {
        disableSystemProxy()
    }

    @objc private func quitApp() {
        NSApp.terminate(nil)
    }
}

let app = NSApplication.shared
let delegate = QVeilAppDelegate()
app.delegate = delegate
app.run()
