import AppKit
import Darwin
import Foundation
import Security
import UserNotifications
@preconcurrency import WebKit

private func findFreeLoopbackPort() -> UInt16 {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { return 9098 }
    defer { close(fd) }

    var reuse: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = in_port_t(0).bigEndian
    addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

    let bindResult = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
            bind(fd, saPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard bindResult == 0 else { return 9098 }

    var boundAddr = sockaddr_in()
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    let nameResult = withUnsafeMutablePointer(to: &boundAddr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
            getsockname(fd, saPtr, &len)
        }
    }
    guard nameResult == 0 else { return 9098 }
    return UInt16(bigEndian: boundAddr.sin_port)
}

private func generateWhisperAuthToken(byteCount: Int = 32) -> String {
    var bytes = [UInt8](repeating: 0, count: byteCount)
    let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    if status != errSecSuccess {
        for i in 0..<bytes.count {
            bytes[i] = UInt8.random(in: 0...255)
        }
    }
    return bytes.map { String(format: "%02x", $0) }.joined()
}

final class QVeilWhisperAppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate, WKUIDelegate, WKDownloadDelegate, WKScriptMessageHandler, UNUserNotificationCenterDelegate {
    private var window: NSWindow!
    private var webView: WKWebView!
    private var statusItem: NSStatusItem!
    private var daemonProcess: Process?
    private var listenPort: UInt16 = 9098
    private var whisperToken: String = ""
    private var healthProbeURL: URL!
    private var bootstrapURL: URL!
    private var isShuttingDown = false
    private var daemonGeneration: UInt64 = 0
    private var restartAttempts: Int = 0
    private let maxRestartAttempts: Int = 5
    private var lastDaemonStartTime: Date = .distantPast
    private var downloadDestinations: [ObjectIdentifier: URL] = [:]
    private var unreadBadgeCount: Int = 0
    private var notificationsAuthorized: Bool = false

    private let obsidianBg = NSColor(red: 0.027, green: 0.043, blue: 0.071, alpha: 1.0)

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.appearance = NSAppearance(named: .darkAqua)

        prepareDaemonSession()

        setupMainMenu()
        setupStatusBar()
        setupUserNotifications()
        setupMainWindow()
        startWhisperDaemon()
        waitForServerAndLoad(generation: daemonGeneration)
    }

    func applicationDidBecomeActive(_ notification: Notification) {
        clearUnreadBadge()
    }

    private func canUseUserNotifications() -> Bool {
        guard let bundleID = Bundle.main.bundleIdentifier, !bundleID.isEmpty else {
            return false
        }
        return Bundle.main.bundleURL.pathExtension.lowercased() == "app"
    }

    private func setupUserNotifications() {
        guard canUseUserNotifications() else { return }
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        center.requestAuthorization(options: [.alert, .sound, .badge]) { [weak self] granted, err in
            if let err = err {
                NSLog("Q-Veil Whisper notification authorization error: %@", err.localizedDescription)
            }
            DispatchQueue.main.async {
                self?.notificationsAuthorized = granted
            }
        }
    }

    private func clearUnreadBadge() {
        unreadBadgeCount = 0
        NSApp.dockTile.badgeLabel = nil
    }

    private func prepareDaemonSession() {
        listenPort = findFreeLoopbackPort()
        whisperToken = generateWhisperAuthToken(byteCount: 32)
        healthProbeURL = URL(string: "http://127.0.0.1:\(listenPort)/")!
        bootstrapURL = URL(string: "http://127.0.0.1:\(listenPort)/?token=\(whisperToken)")!
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return false
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showMainWindow()
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        isShuttingDown = true
        webView?.configuration.userContentController.removeScriptMessageHandler(forName: "qveilNotify")
        stopWhisperDaemon()
    }

    // MARK: - Embedded Go Daemon Lifecycle

    private func whisperStorePath() -> String {
        let appSupport = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/Q-Veil Whisper", isDirectory: true)
        try? FileManager.default.createDirectory(
            at: appSupport,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        return appSupport.appendingPathComponent("whisper-store.enc").path
    }

    private func startWhisperDaemon() {
        let binPath = Bundle.main.bundlePath + "/Contents/Resources/qveil-whisper"
        guard FileManager.default.isExecutableFile(atPath: binPath) else {
            showStartupError("Bundled qveil-whisper binary not found at:\n\(binPath)")
            return
        }

        daemonGeneration &+= 1
        let gen = daemonGeneration
        lastDaemonStartTime = Date()

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: binPath)
        proc.arguments = [
            "-listen", "127.0.0.1:\(listenPort)",
            "-no-open",
            "-store", whisperStorePath()
        ]
        var env = ProcessInfo.processInfo.environment
        env["QVEIL_WHISPER_TOKEN"] = whisperToken
        proc.environment = env
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        proc.terminationHandler = { [weak self] p in
            guard let self = self else { return }
            DispatchQueue.main.async {
                guard !self.isShuttingDown, self.daemonGeneration == gen else { return }
                NSLog("qveil-whisper exited unexpectedly (status=%d, reason=%ld)", p.terminationStatus, p.terminationReason.rawValue)
                self.daemonProcess = nil
                self.handleUnexpectedDaemonExit(exitStatus: p.terminationStatus)
            }
        }

        do {
            try proc.run()
            daemonProcess = proc
        } catch {
            showStartupError("Failed to start qveil-whisper daemon:\n\(error.localizedDescription)")
        }
    }

    private func handleUnexpectedDaemonExit(exitStatus: Int32) {
        if Date().timeIntervalSince(lastDaemonStartTime) >= 60.0 {
            restartAttempts = 0
        }
        restartAttempts += 1
        if restartAttempts > maxRestartAttempts {
            showStartupError(
                "Q-Veil Whisper local engine crashed repeatedly (last exit status \(exitStatus)) " +
                "after \(maxRestartAttempts) restart attempts.\nPlease quit and relaunch Q-Veil Whisper."
            )
            return
        }

        let backoffSeconds = min(0.5 * pow(2.0, Double(restartAttempts - 1)), 8.0)
        NSLog("Restarting qveil-whisper (attempt %d/%d) in %.1fs", restartAttempts, maxRestartAttempts, backoffSeconds)

        DispatchQueue.main.asyncAfter(deadline: .now() + backoffSeconds) { [weak self] in
            guard let self = self, !self.isShuttingDown else { return }
            self.prepareDaemonSession()
            self.startWhisperDaemon()
            self.waitForServerAndLoad(generation: self.daemonGeneration)
        }
    }

    private func stopWhisperDaemon() {
        guard let proc = daemonProcess else { return }
        daemonProcess = nil
        if proc.isRunning {
            proc.terminate()
            let deadline = Date().addingTimeInterval(2.0)
            while proc.isRunning && Date() < deadline {
                Thread.sleep(forTimeInterval: 0.05)
            }
            if proc.isRunning {
                kill(proc.processIdentifier, SIGKILL)
            }
        }
    }

    private func waitForServerAndLoad(generation: UInt64) {
        let probeURL = healthProbeURL!
        let targetURL = bootstrapURL!
        let expectedPort = listenPort
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 0.5
        config.timeoutIntervalForResource = 0.5
        let session = URLSession(configuration: config)

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let deadline = Date().addingTimeInterval(15.0)
            while Date() < deadline {
                guard let self = self, !self.isShuttingDown else { return }
                let stillCurrent: Bool = DispatchQueue.main.sync {
                    return !self.isShuttingDown && self.daemonGeneration == generation
                }
                if !stillCurrent { return }

                let sem = DispatchSemaphore(value: 0)
                var ready = false
                var req = URLRequest(url: probeURL)
                req.httpMethod = "GET"
                session.dataTask(with: req) { _, resp, _ in
                    if let http = resp as? HTTPURLResponse, (200...499).contains(http.statusCode) {
                        ready = true
                    }
                    sem.signal()
                }.resume()
                _ = sem.wait(timeout: .now() + 0.6)
                if ready {
                    DispatchQueue.main.async {
                        guard !self.isShuttingDown, self.daemonGeneration == generation else { return }
                        self.webView.load(URLRequest(url: targetURL))
                    }
                    return
                }
                Thread.sleep(forTimeInterval: 0.08)
            }
            DispatchQueue.main.async {
                guard let self = self, !self.isShuttingDown, self.daemonGeneration == generation else { return }
                self.showStartupError("Timed out waiting for Q-Veil Whisper local engine on 127.0.0.1:\(expectedPort).")
            }
        }
    }

    private func showStartupError(_ message: String) {
        let escaped = message
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\n", with: "<br>")
        let html = """
        <!doctype html>
        <html><head><meta charset="utf-8"><style>
        body { margin:0; height:100vh; display:flex; align-items:center; justify-content:center;
               background:#070b12; color:#e2e8f0; font-family:-apple-system,BlinkMacSystemFont,sans-serif; }
        .card { max-width:460px; padding:24px; border-radius:14px; background:#0f172a;
                border:1px solid rgba(248,113,113,0.4); }
        h2 { margin:0 0 10px 0; color:#f87171; font-size:16px; }
        p { margin:0; font-size:13px; line-height:1.5; color:#94a3b8; }
        </style></head><body><div class="card">
        <h2>Q-Veil Whisper Startup Error</h2><p>\(escaped)</p>
        </div></body></html>
        """
        webView?.loadHTMLString(html, baseURL: nil)
    }

    // MARK: - Window & WebView Setup

    private func setupMainWindow() {
        let rect = NSRect(x: 0, y: 0, width: 1220, height: 800)
        window = NSWindow(
            contentRect: rect,
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "Q-Veil Whisper"
        window.titlebarAppearsTransparent = true
        window.appearance = NSAppearance(named: .darkAqua)
        window.backgroundColor = obsidianBg
        window.minSize = NSSize(width: 900, height: 600)
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.center()

        let webConfig = WKWebViewConfiguration()
        webConfig.userContentController.add(self, name: "qveilNotify")
        let debugEnabled = ProcessInfo.processInfo.environment["QVEIL_DEBUG"] == "1"
        webConfig.preferences.setValue(debugEnabled, forKey: "developerExtrasEnabled")
        webView = WKWebView(frame: window.contentView?.bounds ?? rect, configuration: webConfig)
        webView.autoresizingMask = [.width, .height]
        webView.navigationDelegate = self
        webView.uiDelegate = self
        webView.setValue(false, forKey: "drawsBackground")

        let splashHTML = """
        <!doctype html>
        <html><head><meta charset="utf-8"><style>
        body { margin:0; height:100vh; display:flex; flex-direction:column; align-items:center;
               justify-content:center; background:#070b12; color:#94a3b8;
               font-family:-apple-system,BlinkMacSystemFont,sans-serif; }
        .brand { color:#00e5ff; font-family:ui-monospace,SFMono-Regular,Menlo,monospace;
                 font-size:18px; font-weight:700; letter-spacing:0.12em; margin-bottom:10px; }
        .sub { font-size:12px; opacity:0.8; }
        </style></head><body>
        <div class="brand">Q-VEIL WHISPER</div>
        <div class="sub">Initializing post-quantum encrypted store…</div>
        </body></html>
        """
        webView.loadHTMLString(splashHTML, baseURL: nil)

        window.contentView = webView
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    // MARK: - Native Menu Bar Icon (NSStatusItem)

    private func makeMenuBarTemplateIcon() -> NSImage {
        let size = NSSize(width: 18, height: 18)
        let img = NSImage(size: size, flipped: false) { _ in
            NSColor.black.setStroke()
            NSColor.black.setFill()
            // Speech bubble silhouette representing encrypted Whisper messaging
            let bubble = NSBezierPath()
            bubble.move(to: NSPoint(x: 9.0, y: 15.5))
            bubble.curve(to: NSPoint(x: 16.0, y: 10.0), controlPoint1: NSPoint(x: 13.2, y: 15.5), controlPoint2: NSPoint(x: 16.0, y: 13.2))
            bubble.curve(to: NSPoint(x: 9.0, y: 4.5), controlPoint1: NSPoint(x: 16.0, y: 6.8), controlPoint2: NSPoint(x: 13.2, y: 4.5))
            bubble.line(to: NSPoint(x: 6.5, y: 4.5))
            bubble.line(to: NSPoint(x: 3.0, y: 2.5))
            bubble.line(to: NSPoint(x: 4.2, y: 5.7))
            bubble.curve(to: NSPoint(x: 2.0, y: 10.0), controlPoint1: NSPoint(x: 2.8, y: 6.8), controlPoint2: NSPoint(x: 2.0, y: 8.3))
            bubble.curve(to: NSPoint(x: 9.0, y: 15.5), controlPoint1: NSPoint(x: 2.0, y: 13.2), controlPoint2: NSPoint(x: 4.8, y: 15.5))
            bubble.close()
            bubble.lineWidth = 1.5
            bubble.lineJoinStyle = .round
            bubble.stroke()

            // Inner lock dot
            let dot = NSBezierPath(ovalIn: NSRect(x: 7.5, y: 8.5, width: 3.0, height: 3.0))
            dot.fill()
            return true
        }
        img.isTemplate = true
        return img
    }

    private func setupStatusBar() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        statusItem.isVisible = true
        if let btn = statusItem.button {
            btn.image = makeMenuBarTemplateIcon()
            btn.imagePosition = .imageOnly
            btn.toolTip = "Q-Veil Whisper — Post-Quantum Encrypted Messenger"
        }

        let menu = NSMenu()
        let headerItem = NSMenuItem(title: "Q-Veil Whisper (PQ E2EE)", action: nil, keyEquivalent: "")
        headerItem.isEnabled = false
        menu.addItem(headerItem)
        menu.addItem(NSMenuItem.separator())

        let quickOpenItem = NSMenuItem(title: "Quick Open", action: #selector(showMainWindow), keyEquivalent: "o")
        quickOpenItem.target = self
        menu.addItem(quickOpenItem)

        let showWindowItem = NSMenuItem(title: "Show Window", action: #selector(showMainWindow), keyEquivalent: "")
        showWindowItem.target = self
        menu.addItem(showWindowItem)

        menu.addItem(NSMenuItem.separator())

        let quitItem = NSMenuItem(title: "Quit Q-Veil Whisper", action: #selector(quitApp), keyEquivalent: "q")
        quitItem.target = self
        menu.addItem(quitItem)

        statusItem.menu = menu
    }

    // MARK: - Application Main Menu (Cmd+C/V/X/A/Z/W/Q/R support)

    private func setupMainMenu() {
        let mainMenu = NSMenu()

        // App Menu
        let appMenuItem = NSMenuItem()
        let appMenu = NSMenu(title: "Q-Veil Whisper")
        let hideItem = NSMenuItem(title: "Hide Q-Veil Whisper", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        let quitItem = NSMenuItem(title: "Quit Q-Veil Whisper", action: #selector(quitApp), keyEquivalent: "q")
        quitItem.target = self
        appMenu.addItem(hideItem)
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(quitItem)
        appMenuItem.submenu = appMenu
        mainMenu.addItem(appMenuItem)

        // Edit Menu (enables standard clipboard & undo shortcuts in WKWebView)
        let editMenuItem = NSMenuItem()
        let editMenu = NSMenu(title: "Edit")
        editMenu.addItem(withTitle: "Undo", action: Selector(("undo:")), keyEquivalent: "z")
        editMenu.addItem(withTitle: "Redo", action: Selector(("redo:")), keyEquivalent: "Z")
        editMenu.addItem(NSMenuItem.separator())
        editMenu.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu
        mainMenu.addItem(editMenuItem)

        // View Menu
        let viewMenuItem = NSMenuItem()
        let viewMenu = NSMenu(title: "View")
        let reloadItem = NSMenuItem(title: "Reload", action: #selector(reloadWebView), keyEquivalent: "r")
        reloadItem.target = self
        viewMenu.addItem(reloadItem)
        viewMenuItem.submenu = viewMenu
        mainMenu.addItem(viewMenuItem)

        // Window Menu
        let windowMenuItem = NSMenuItem()
        let windowMenu = NSMenu(title: "Window")
        windowMenu.addItem(withTitle: "Close Window", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        windowMenu.addItem(withTitle: "Minimize", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        windowMenuItem.submenu = windowMenu
        mainMenu.addItem(windowMenuItem)

        NSApp.mainMenu = mainMenu
    }

    // MARK: - Window Actions

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        sender.orderOut(nil)
        return false
    }

    func windowDidBecomeKey(_ notification: Notification) {
        clearUnreadBadge()
    }

    @objc private func showMainWindow() {
        clearUnreadBadge()
        if window.isMiniaturized {
            window.deminiaturize(nil)
        }
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func reloadWebView() {
        if let current = webView?.url, isLocalAppURL(current), current.scheme?.lowercased() == "http" {
            webView?.reload()
        } else if let target = bootstrapURL {
            webView?.load(URLRequest(url: target))
        }
    }

    @objc private func quitApp() {
        NSApp.terminate(nil)
    }

    // MARK: - WKNavigationDelegate

    private func isLocalAppURL(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased() else { return false }
        if scheme == "about" || scheme == "data" || scheme == "blob" {
            return true
        }
        guard scheme == "http" else { return false }
        let host = (url.host ?? "").lowercased()
        let isLoopback = (host == "127.0.0.1" || host == "localhost" || host == "::1")
        let portMatches = (url.port == nil || url.port == Int(listenPort))
        return isLoopback && portMatches
    }

    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
    ) {
        guard let url = navigationAction.request.url else {
            decisionHandler(.allow)
            return
        }
        if isLocalAppURL(url) {
            if navigationAction.shouldPerformDownload {
                decisionHandler(.download)
            } else {
                decisionHandler(.allow)
            }
            return
        }
        if let scheme = url.scheme?.lowercased(), (scheme == "https" || scheme == "http" || scheme == "mailto") {
            NSWorkspace.shared.open(url)
            decisionHandler(.cancel)
            return
        }
        decisionHandler(.cancel)
    }

    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationResponse: WKNavigationResponse,
        decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void
    ) {
        var isAttachment = false
        if let httpResp = navigationResponse.response as? HTTPURLResponse,
           let disp = httpResp.value(forHTTPHeaderField: "Content-Disposition") {
            isAttachment = disp.lowercased().contains("attachment")
        }
        if isAttachment || !navigationResponse.canShowMIMEType {
            decisionHandler(.download)
        } else {
            decisionHandler(.allow)
        }
    }

    func webView(_ webView: WKWebView, navigationAction: WKNavigationAction, didBecome download: WKDownload) {
        download.delegate = self
    }

    func webView(_ webView: WKWebView, navigationResponse: WKNavigationResponse, didBecome download: WKDownload) {
        download.delegate = self
    }

    // MARK: - WKDownloadDelegate

    private func sanitizeDownloadFilename(_ raw: String) -> String {
        let base = URL(fileURLWithPath: raw).lastPathComponent
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: ":", with: "_")
        if base.isEmpty || base == "." || base == ".." || base.hasPrefix(".") {
            return "whisper-attachment"
        }
        return base
    }

    private func uniqueDownloadDestination(for suggestedFilename: String) -> URL {
        let fm = FileManager.default
        let downloadsDir = fm.urls(for: .downloadsDirectory, in: .userDomainMask).first
            ?? fm.homeDirectoryForCurrentUser.appendingPathComponent("Downloads", isDirectory: true)
        try? fm.createDirectory(at: downloadsDir, withIntermediateDirectories: true)

        let cleanName = sanitizeDownloadFilename(suggestedFilename)
        let direct = downloadsDir.appendingPathComponent(cleanName)
        if !fm.fileExists(atPath: direct.path) {
            return direct
        }

        let ext = direct.pathExtension
        let stem = direct.deletingPathExtension().lastPathComponent
        for i in 1...9999 {
            let candidateName = ext.isEmpty ? "\(stem) (\(i))" : "\(stem) (\(i)).\(ext)"
            let candidate = downloadsDir.appendingPathComponent(candidateName)
            if !fm.fileExists(atPath: candidate.path) {
                return candidate
            }
        }
        return downloadsDir.appendingPathComponent("\(UUID().uuidString)-\(cleanName)")
    }

    func download(
        _ download: WKDownload,
        decideDestinationUsing response: URLResponse,
        suggestedFilename: String,
        completionHandler: @escaping (URL?) -> Void
    ) {
        let dest = uniqueDownloadDestination(for: suggestedFilename)
        downloadDestinations[ObjectIdentifier(download)] = dest
        completionHandler(dest)
    }

    func downloadDidFinish(_ download: WKDownload) {
        let key = ObjectIdentifier(download)
        guard let dest = downloadDestinations.removeValue(forKey: key) else { return }
        DispatchQueue.main.async {
            NSWorkspace.shared.activateFileViewerSelecting([dest])
        }
    }

    func download(_ download: WKDownload, didFailWithError error: Error, resumeData: Data?) {
        downloadDestinations.removeValue(forKey: ObjectIdentifier(download))
        NSLog("Q-Veil Whisper download failed: %@", error.localizedDescription)
        DispatchQueue.main.async { [weak self] in
            guard let self = self, let win = self.window else { return }
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = "Download Failed"
            alert.informativeText = error.localizedDescription
            alert.addButton(withTitle: "OK")
            alert.beginSheetModal(for: win) { _ in }
        }
    }

    // MARK: - WKUIDelegate

    func webView(
        _ webView: WKWebView,
        createWebViewWith configuration: WKWebViewConfiguration,
        for navigationAction: WKNavigationAction,
        windowFeatures: WKWindowFeatures
    ) -> WKWebView? {
        if let url = navigationAction.request.url {
            if isLocalAppURL(url) {
                webView.load(navigationAction.request)
            } else if let scheme = url.scheme?.lowercased(), (scheme == "https" || scheme == "http") {
                NSWorkspace.shared.open(url)
            }
        }
        return nil
    }

    func webView(
        _ webView: WKWebView,
        runOpenPanelWith parameters: WKOpenPanelParameters,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping ([URL]?) -> Void
    ) {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = parameters.allowsDirectories
        panel.allowsMultipleSelection = parameters.allowsMultipleSelection
        panel.beginSheetModal(for: window) { response in
            if response == .OK {
                completionHandler(panel.urls)
            } else {
                completionHandler(nil)
            }
        }
    }

    func webView(
        _ webView: WKWebView,
        runJavaScriptAlertPanelWithMessage message: String,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping () -> Void
    ) {
        let alert = NSAlert()
        alert.messageText = "Q-Veil Whisper"
        alert.informativeText = message
        alert.addButton(withTitle: "OK")
        alert.beginSheetModal(for: window) { _ in completionHandler() }
    }

    func webView(
        _ webView: WKWebView,
        runJavaScriptConfirmPanelWithMessage message: String,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping (Bool) -> Void
    ) {
        let alert = NSAlert()
        alert.messageText = "Q-Veil Whisper"
        alert.informativeText = message
        alert.addButton(withTitle: "OK")
        alert.addButton(withTitle: "Cancel")
        alert.beginSheetModal(for: window) { resp in
            completionHandler(resp == .alertFirstButtonReturn)
        }
    }

    func webView(
        _ webView: WKWebView,
        runJavaScriptTextInputPanelWithPrompt prompt: String,
        defaultText: String?,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping (String?) -> Void
    ) {
        let alert = NSAlert()
        alert.messageText = "Q-Veil Whisper"
        alert.informativeText = prompt
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 280, height: 24))
        field.stringValue = defaultText ?? ""
        alert.accessoryView = field
        alert.addButton(withTitle: "OK")
        alert.addButton(withTitle: "Cancel")
        alert.beginSheetModal(for: window) { resp in
            completionHandler(resp == .alertFirstButtonReturn ? field.stringValue : nil)
        }
    }

    @available(macOS 12.0, *)
    func webView(
        _ webView: WKWebView,
        requestMediaCapturePermissionFor origin: WKSecurityOrigin,
        initiatedByFrame frame: WKFrameInfo,
        type: WKMediaCaptureType,
        decisionHandler: @escaping (WKPermissionDecision) -> Void
    ) {
        let host = origin.host.lowercased()
        let proto = origin.protocol.lowercased()
        let isLocal = proto == "http"
            && (host == "127.0.0.1" || host == "localhost" || host == "::1")
            && (origin.port == Int(listenPort) || origin.port == 0)
        if isLocal && (type == .microphone || type == .camera || type == .cameraAndMicrophone) {
            decisionHandler(.grant)
        } else {
            decisionHandler(.deny)
        }
    }

    // MARK: - WKScriptMessageHandler & Native Notifications (qveilNotify)

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.name == "qveilNotify" else { return }
        guard let frameURL = message.frameInfo.request.url, isLocalAppURL(frameURL) else {
            return
        }
        let payload = message.body as? [String: Any] ?? [:]
        let rawTitle = (payload["title"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let rawBody = (payload["body"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let isCall = (payload["isCall"] as? Bool) ?? false

        let title = rawTitle.isEmpty ? "Q-Veil Whisper" : String(rawTitle.prefix(120))
        let body = rawBody.isEmpty ? (isCall ? "Incoming encrypted Whisper call" : "New encrypted Whisper message") : String(rawBody.prefix(240))

        let windowInactive = !NSApp.isActive || window == nil || !window.isKeyWindow || !window.isVisible
        guard windowInactive || isCall else { return }

        if windowInactive {
            unreadBadgeCount += 1
            NSApp.dockTile.badgeLabel = "\(unreadBadgeCount)"
            NSApp.requestUserAttention(isCall ? .criticalRequest : .informationalRequest)
        }

        if canUseUserNotifications() {
            let content = UNMutableNotificationContent()
            content.title = title
            content.body = body
            content.sound = .default
            let req = UNNotificationRequest(
                identifier: "qveil-whisper-\(UUID().uuidString)",
                content: content,
                trigger: nil
            )
            UNUserNotificationCenter.current().add(req) { err in
                if let err = err {
                    NSLog("Q-Veil Whisper UNNotification fallback: %@", err.localizedDescription)
                    DispatchQueue.main.async {
                        NSSound.beep()
                    }
                }
            }
        } else {
            NSSound.beep()
        }
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        if #available(macOS 11.0, *) {
            completionHandler([.banner, .sound, .badge])
        } else {
            completionHandler([.sound, .badge])
        }
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        DispatchQueue.main.async { [weak self] in
            self?.showMainWindow()
        }
        completionHandler()
    }
}

let app = NSApplication.shared
let delegate = QVeilWhisperAppDelegate()
app.delegate = delegate
app.run()
