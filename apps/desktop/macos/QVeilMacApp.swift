import Cocoa
import WebKit

final class QVeilAppDelegate: NSObject, NSApplicationDelegate, WKNavigationDelegate, NSWindowDelegate {
    private var window: NSWindow!
    private var webView: WKWebView!
    private var statusItem: NSStatusItem!
    private var daemonProcess: Process?
    private var statusTimer: Timer?
    private var autoRouteSystemTraffic = true
    private var proxyCurrentlyApplied = false
    private var statusMenuItem: NSMenuItem!
    private var autoRouteMenuItem: NSMenuItem!

    private let listenAddr = "127.0.0.1:9099"
    private let socksHost = "127.0.0.1"
    private let socksPort = "1080"

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.appearance = NSAppearance(named: .darkAqua)

        startEmbeddedDaemon()
        setupStatusBar()
        setupMainWindow()
        startStatusPolling()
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

    private func setupStatusBar() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let btn = statusItem.button {
            btn.title = "🛡️ Q-Veil"
            btn.font = NSFont.systemFont(ofSize: 12, weight: .semibold)
        }
        let menu = NSMenu()
        statusMenuItem = NSMenuItem(title: "Status: Disconnected", action: nil, keyEquivalent: "")
        statusMenuItem.isEnabled = false
        menu.addItem(statusMenuItem)
        menu.addItem(NSMenuItem.separator())

        let openItem = NSMenuItem(title: "Open Q-Veil VPN", action: #selector(showMainWindow), keyEquivalent: "o")
        openItem.target = self
        menu.addItem(openItem)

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
            DispatchQueue.main.async {
                if connected {
                    self.statusMenuItem.title = "Status: Connected (Switzerland · PQ)"
                    self.statusItem.button?.title = "🟢 Q-Veil"
                    if self.autoRouteSystemTraffic && !self.proxyCurrentlyApplied {
                        self.enableSystemProxy()
                    }
                } else {
                    self.statusMenuItem.title = "Status: Disconnected"
                    self.statusItem.button?.title = "🛡️ Q-Veil"
                    if self.proxyCurrentlyApplied {
                        self.disableSystemProxy()
                    }
                }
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
                .filter { $0 == "Wi-Fi" || $0 == "Ethernet" || $0.contains("USB") }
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
