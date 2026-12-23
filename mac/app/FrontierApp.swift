// Frontier macOS Menu Bar App (`Frontier.app` 0.1.0, LSUIElement = true)
// Native AppKit companion for remote Claude Code on Linux:
//   * Apple SF Symbol template status icon (adapts to Light/Dark mode)
//   * Clean menu with Projects submenu + native NSOpenPanel folder picker
//   * CoreImage QR popover with managed LAN preview tunnel (getifaddrs)
//   * Live Mac Quarantine toggle, zero-TCC global hotkeys (Ctrl+Option+V / Ctrl+Option+D)
//   * Wake/roaming tunnel healing (NSWorkspace.didWakeNotification + Network.NWPathMonitor)
//   * Image-only screenshot mirroring to VPS :99 and Finder drag-and-drop onto menu bar icon
//   * Native voice dictation (AVAudioRecorder -> VPS Whisper -> clipboard + tmux)
import AVFoundation
import AppKit
import Carbon.HIToolbox
import CoreImage
import Darwin
import Foundation
import Network
import UserNotifications

struct FrontierStatus: Codable {
    var online: Bool
    var rttMs: Int?
    var targetIp: String
    var targetLoc: String
    var hygieneOk: Bool
    var hygieneSummary: String
    var mutagenStatus: String
    var quarantineActive: Bool
    var mirroredPorts: [Int]
    var vpsAgentsCount: Int
    var claudeProcesses: Int?
    var tmuxSessions: [String]?
    var architectState: String?
    var tgProxyState: String?
    var diskFreeGb: Double?
    var load1: Double?
    var updatedAt: String
    var updatedEpoch: Int?
}

struct FrontierProject: Codable {
    var name: String
    var local: String
    var remote: String
    var mutagen: String?
}

struct FrontierProjectsFile: Codable {
    var projects: [FrontierProject]
}

struct FrontierPrefs: Codable {
    var autoMirrorScreenshots: Bool
    var enableGlobalHotkeys: Bool?

    var globalHotkeysEnabled: Bool {
        return enableGlobalHotkeys ?? true
    }
}

private var gHotKeyDelegate: AppDelegate?

private func frontierHotKeyHandler(
    _ nextHandler: EventHandlerCallRef?,
    _ event: EventRef?,
    _ userData: UnsafeMutableRawPointer?
) -> OSStatus {
    guard let event = event else { return OSStatus(eventNotHandledErr) }
    var hkID = EventHotKeyID()
    let status = GetEventParameter(
        event,
        EventParamName(kEventParamDirectObject),
        EventParamType(typeEventHotKeyID),
        nil,
        MemoryLayout<EventHotKeyID>.size,
        nil,
        &hkID
    )
    guard status == noErr else { return status }
    DispatchQueue.main.async {
        guard let del = gHotKeyDelegate else { return }
        if hkID.id == 1 {
            del.smartPasteToVPS()
        } else if hkID.id == 2 {
            del.toggleVoiceDictation()
        }
    }
    return noErr
}

let HOME = FileManager.default.homeDirectoryForCurrentUser.path
let BIN_DIR = "\(HOME)/.frontier/bin"
let PATH_ENV = "\(BIN_DIR):\(HOME)/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
let RUNTIME_JSON = "\(HOME)/.frontier/runtime-status.json"
let PROJECTS_JSON = "\(HOME)/.frontier/projects.json"
let PREFS_JSON = "\(HOME)/.frontier/prefs.json"
let TARGET_ENV_FILE = "\(HOME)/.frontier/target.env"

func resolveHelper(_ name: String) -> String {
    let tccSafe = "\(BIN_DIR)/\(name)"
    if FileManager.default.isExecutableFile(atPath: tccSafe) {
        return tccSafe
    }
    return "\(HOME)/.local/bin/\(name)"
}

func unquoteShellValue(_ raw: String) -> String {
    let s = raw.trimmingCharacters(in: .whitespaces)
    if s.count >= 2 && s.hasPrefix("'") && s.hasSuffix("'") {
        let inner = String(s.dropFirst().dropLast())
        return inner.replacingOccurrences(of: "'\"'\"'", with: "'")
            .replacingOccurrences(of: "'\\''", with: "'")
    }
    if s.count >= 2 && s.hasPrefix("\"") && s.hasSuffix("\"") {
        let inner = String(s.dropFirst().dropLast())
        return inner.replacingOccurrences(of: "\\\"", with: "\"")
            .replacingOccurrences(of: "\\\\", with: "\\")
    }
    return s
}

func readTargetEnv() -> [String: String] {
    guard let text = try? String(contentsOfFile: TARGET_ENV_FILE, encoding: .utf8) else { return [:] }
    var out: [String: String] = [:]
    for line in text.split(separator: "\n") {
        let s = line.trimmingCharacters(in: .whitespaces)
        if s.isEmpty || s.hasPrefix("#") { continue }
        let parts = s.split(separator: "=", maxSplits: 1)
        if parts.count == 2 {
            let k = String(parts[0]).trimmingCharacters(in: .whitespaces)
            out[k] = unquoteShellValue(String(parts[1]))
        }
    }
    return out
}

func loadProjects() -> [FrontierProject] {
    guard let data = try? Data(contentsOf: URL(fileURLWithPath: PROJECTS_JSON)),
          let pf = try? JSONDecoder().decode(FrontierProjectsFile.self, from: data) else {
        return []
    }
    return pf.projects
}

func isRu() -> Bool {
    let env = readTargetEnv()
    if let l = env["FRONTIER_LANG"]?.lowercased(), !l.isEmpty {
        return l == "ru"
    }
    return Locale.preferredLanguages.first?.lowercased().hasPrefix("ru") ?? false
}

func tr(_ ru: String, _ en: String) -> String {
    return isRu() ? ru : en
}

func localizeSyncStatus(_ raw: String) -> String {
    let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    let low = s.lowercased()
    if low.contains("[conflict]") || low.contains("conflict") {
        return tr("Конфликт файлов", "Sync conflict")
    }
    if low.contains("watching") {
        return tr("Синк активен", "Sync active")
    }
    if low.contains("scanning") || low.contains("staging") || low.contains("reconcil") || low.contains("saving") {
        return tr("Синхронизация…", "Syncing…")
    }
    if low.contains("stopped") || low.contains("paused") {
        return tr("Синк остановлен", "Sync stopped")
    }
    if low.contains("disconnected") || low.contains("connecting") || low.contains("halted") {
        return tr("Синк переподключается", "Sync reconnecting")
    }
    if low.contains("no synced") || low.contains("not configured") || s.isEmpty || s == "—" {
        return tr("Папки не подключены", "No synced folders")
    }
    return s
}

func shellQuote(_ s: String) -> String {
    return "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
}

func detectLanIPv4() -> String? {
    var ifaddr: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return nil }
    defer { freeifaddrs(ifaddr) }
    var preferred: String?
    var fallback: String?
    var ptr: UnsafeMutablePointer<ifaddrs>? = first
    while let cur = ptr {
        let flags = Int32(cur.pointee.ifa_flags)
        let up = (flags & IFF_UP) != 0 && (flags & IFF_RUNNING) != 0
        let loopback = (flags & IFF_LOOPBACK) != 0
        if up && !loopback,
           let addr = cur.pointee.ifa_addr,
           addr.pointee.sa_family == UInt8(AF_INET) {
            let name = String(cString: cur.pointee.ifa_name)
            if !name.hasPrefix("utun") && !name.hasPrefix("awdl") &&
               !name.hasPrefix("llw") && !name.hasPrefix("bridge") {
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(addr, socklen_t(addr.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let ip = String(cString: host)
                    if !ip.hasPrefix("169.254.") {
                        if name == "en0" {
                            preferred = ip
                        } else if fallback == nil {
                            fallback = ip
                        }
                    }
                }
            }
        }
        ptr = cur.pointee.ifa_next
    }
    return preferred ?? fallback
}

func makeQRCodeImage(from text: String, size: CGFloat = 200) -> NSImage? {
    guard let data = text.data(using: .utf8),
          let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
    filter.setValue(data, forKey: "inputMessage")
    filter.setValue("M", forKey: "inputCorrectionLevel")
    guard let output = filter.outputImage, output.extent.width > 0 else { return nil }
    let scale = max(1.0, floor((size * 2.0) / output.extent.width))
    let scaled = output.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
    let ctx = CIContext(options: [.useSoftwareRenderer: false])
    guard let cgImage = ctx.createCGImage(scaled, from: scaled.extent) else { return nil }
    return NSImage(cgImage: cgImage, size: NSSize(width: size, height: size))
}

func runProcess(_ executable: String, args: [String], timeoutSec: Double = 8.0) -> (Int32, String) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: executable)
    p.arguments = args
    var env = ProcessInfo.processInfo.environment
    env["PATH"] = PATH_ENV
    env["HOME"] = HOME
    p.environment = env
    let out = Pipe()
    p.standardOutput = out
    p.standardError = out
    do {
        try p.run()
    } catch {
        return (127, "")
    }
    let lock = NSLock()
    var captured = Data()
    let readDone = DispatchSemaphore(value: 0)
    DispatchQueue.global(qos: .utility).async {
        let buf = out.fileHandleForReading.readDataToEndOfFile()
        lock.lock()
        captured = buf
        lock.unlock()
        readDone.signal()
    }
    let deadline = Date().addingTimeInterval(timeoutSec)
    while p.isRunning && Date() < deadline {
        Thread.sleep(forTimeInterval: 0.05)
    }
    if p.isRunning {
        p.terminate()
        let killAt = Date().addingTimeInterval(0.5)
        while p.isRunning && Date() < killAt {
            Thread.sleep(forTimeInterval: 0.05)
        }
        if p.isRunning {
            kill(p.processIdentifier, SIGKILL)
        }
        p.waitUntilExit()
        return (124, "timeout")
    }
    p.waitUntilExit()
    guard readDone.wait(timeout: .now() + 1.0) == .success else {
        return (p.terminationStatus, "")
    }
    lock.lock()
    let copy = captured
    lock.unlock()
    return (p.terminationStatus, String(data: copy, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "")
}

func runAppleScript(_ script: String, args: [String], timeoutSec: Double = 5.0) {
    var argv = ["-e", script, "--"]
    argv.append(contentsOf: args)
    _ = runProcess("/usr/bin/osascript", args: argv, timeoutSec: timeoutSec)
}

func resolveCodeCLI() -> String? {
    let fm = FileManager.default
    let candidates = [
        "\(HOME)/.local/bin/code",
        "/usr/local/bin/code",
        "/opt/homebrew/bin/code",
        "/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code",
        "\(HOME)/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code",
        "\(HOME)/Downloads/Visual Studio Code.app/Contents/Resources/app/bin/code",
    ]
    for c in candidates where fm.isExecutableFile(atPath: c) {
        return c
    }
    return nil
}

func resolveCursorCLI() -> String? {
    let fm = FileManager.default
    let candidates = [
        "\(HOME)/.local/bin/cursor",
        "/usr/local/bin/cursor",
        "/opt/homebrew/bin/cursor",
        "/Applications/Cursor.app/Contents/Resources/app/bin/cursor",
    ]
    for c in candidates where fm.isExecutableFile(atPath: c) {
        return c
    }
    return nil
}

func appExists(_ name: String) -> Bool {
    let fm = FileManager.default
    return fm.fileExists(atPath: "/Applications/\(name).app") || fm.fileExists(atPath: "\(HOME)/Applications/\(name).app")
}

func spawnDetached(_ executable: String, args: [String]) -> Bool {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: executable)
    p.arguments = args
    var env = ProcessInfo.processInfo.environment
    env["PATH"] = PATH_ENV
    env["HOME"] = HOME
    p.environment = env
    p.standardOutput = FileHandle.nullDevice
    p.standardError = FileHandle.nullDevice
    do {
        try p.run()
        return true
    } catch {
        return false
    }
}

func openCommandInTerminal(_ command: String, cwd: String? = nil) {
    let cdPrefix = cwd.map { "cd \(shellQuote($0)) && " } ?? ""
    let fullCmd = "\(cdPrefix)\(command)"
    if appExists("WezTerm") {
        var args = ["start"]
        if let dir = cwd {
            args.append(contentsOf: ["--cwd", dir])
        }
        args.append(contentsOf: ["--", "/bin/bash", "-lc", fullCmd])
        let wezCandidates = [
            "/opt/homebrew/bin/wezterm",
            "/usr/local/bin/wezterm",
            "/Applications/WezTerm.app/Contents/MacOS/wezterm",
            "\(HOME)/Applications/WezTerm.app/Contents/MacOS/wezterm",
        ]
        if let wezBin = wezCandidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) {
            // Launch detached: when no GUI window exists yet, `wezterm start` stays alive for the window lifetime
            if spawnDetached(wezBin, args: args) { return }
        }
    }
    if appExists("Ghostty") {
        let (rc, _) = runProcess("/usr/bin/open", args: ["-na", "Ghostty", "--args", "-e", "/bin/bash", "-lc", fullCmd], timeoutSec: 5.0)
        if rc == 0 { return }
    }
    if appExists("iTerm") {
        let script = """
        on run argv
            tell application "iTerm" to create window with default profile command (item 1 of argv)
        end run
        """
        runAppleScript(script, args: [fullCmd], timeoutSec: 5.0)
        return
    }
    let script = """
    on run argv
        tell application "Terminal"
            activate
            do script (item 1 of argv)
        end tell
    end run
    """
    runAppleScript(script, args: [fullCmd], timeoutSec: 5.0)
}

func loadPrefs() -> FrontierPrefs {
    if let data = try? Data(contentsOf: URL(fileURLWithPath: PREFS_JSON)),
       let p = try? JSONDecoder().decode(FrontierPrefs.self, from: data) {
        return p
    }
    return FrontierPrefs(autoMirrorScreenshots: true, enableGlobalHotkeys: true)
}

func savePrefs(_ prefs: FrontierPrefs) {
    let dir = URL(fileURLWithPath: PREFS_JSON).deletingLastPathComponent()
    try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    if let data = try? JSONEncoder().encode(prefs) {
        try? data.write(to: URL(fileURLWithPath: PREFS_JSON), options: .atomic)
    }
}

func loadCachedStatus(maxAgeSec: Int = 20) -> FrontierStatus? {
    guard let data = try? Data(contentsOf: URL(fileURLWithPath: RUNTIME_JSON)),
          let st = try? JSONDecoder().decode(FrontierStatus.self, from: data) else {
        return nil
    }
    if let ep = st.updatedEpoch {
        let age = Int(Date().timeIntervalSince1970) - ep
        if age > maxAgeSec { return nil }
    }
    return st
}

func loadOrProbeStatus() -> FrontierStatus {
    if let cached = loadCachedStatus(maxAgeSec: 15) {
        return cached
    }
    _ = runProcess("/usr/bin/python3", args: [resolveHelper("cc-port-watcher.py"), "--once"], timeoutSec: 8.0)
    if let fresh = loadCachedStatus(maxAgeSec: 60) {
        return fresh
    }
    let env = readTargetEnv()
    return FrontierStatus(
        online: false,
        rttMs: nil,
        targetIp: env["CC_EXPECTED_IPV4"] ?? "—",
        targetLoc: env["CC_EXPECTED_CF_LOC"] ?? "VPS",
        hygieneOk: false,
        hygieneSummary: tr("Сервер недоступен", "Server unreachable"),
        mutagenStatus: tr("Нет данных", "No data"),
        quarantineActive: false,
        mirroredPorts: [],
        vpsAgentsCount: 0,
        tmuxSessions: [],
        architectState: "offline",
        tgProxyState: "offline",
        diskFreeGb: nil,
        load1: nil,
        updatedAt: "--:--:--",
        updatedEpoch: nil
    )
}

if CommandLine.arguments.contains("--cli-status") {
    let st = loadOrProbeStatus()
    let enc = JSONEncoder()
    enc.outputFormatting = [.prettyPrinted, .sortedKeys]
    if let data = try? enc.encode(st), let s = String(data: data, encoding: .utf8) {
        print(s)
    }
    exit(st.online ? 0 : 1)
}

class StatusDropOverlayView: NSView {
    var onFilesDropped: (([URL]) -> Void)?
    weak var highlightButton: NSStatusBarButton?

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        registerForDraggedTypes([.fileURL])
    }

    required init?(coder: NSCoder) {
        super.init(coder: coder)
        registerForDraggedTypes([.fileURL])
    }

    override func hitTest(_ point: NSPoint) -> NSView? {
        if let t = NSApp.currentEvent?.type,
           t == .leftMouseDown || t == .rightMouseDown || t == .leftMouseUp || t == .rightMouseUp {
            return nil
        }
        return super.hitTest(point)
    }

    override func draggingEntered(_ sender: NSDraggingInfo) -> NSDragOperation {
        highlightButton?.highlight(true)
        return .copy
    }

    override func draggingExited(_ sender: NSDraggingInfo?) {
        highlightButton?.highlight(false)
    }

    override func draggingEnded(_ sender: NSDraggingInfo) {
        highlightButton?.highlight(false)
    }

    override func performDragOperation(_ sender: NSDraggingInfo) -> Bool {
        highlightButton?.highlight(false)
        let pb = sender.draggingPasteboard
        let opts: [NSPasteboard.ReadingOptionKey: Any] = [.urlReadingFileURLsOnly: true]
        guard let urls = pb.readObjects(forClasses: [NSURL.self], options: opts) as? [URL], !urls.isEmpty else {
            return false
        }
        onFilesDropped?(urls.filter { $0.isFileURL })
        return true
    }
}

class QRPreviewViewController: NSViewController {
    let port: Int
    let lanIP: String
    let urlString: String
    var onCopy: ((String) -> Void)?
    var onClose: (() -> Void)?

    init(port: Int, lanIP: String) {
        self.port = port
        self.lanIP = lanIP
        self.urlString = "http://\(lanIP):\(port)"
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) not supported")
    }

    override func loadView() {
        let root = NSView(frame: NSRect(x: 0, y: 0, width: 268, height: 326))

        let title = NSTextField(labelWithString: tr("Порт :\(port) на телефоне", "Port :\(port) on Phone"))
        title.font = NSFont.systemFont(ofSize: 13, weight: .semibold)
        title.alignment = .center
        title.frame = NSRect(x: 14, y: 294, width: 240, height: 20)
        root.addSubview(title)

        // White quiet-zone card so phones scan cleanly in macOS Dark Mode
        let qrCard = NSView(frame: NSRect(x: 34, y: 84, width: 200, height: 200))
        qrCard.wantsLayer = true
        qrCard.layer?.backgroundColor = NSColor.white.cgColor
        qrCard.layer?.cornerRadius = 10
        root.addSubview(qrCard)

        let qrView = NSImageView(frame: NSRect(x: 10, y: 10, width: 180, height: 180))
        qrView.imageScaling = .scaleProportionallyUpOrDown
        qrView.image = makeQRCodeImage(from: urlString, size: 180)
        qrCard.addSubview(qrView)

        let urlField = NSTextField(labelWithString: urlString)
        urlField.font = NSFont.monospacedSystemFont(ofSize: 11.5, weight: .medium)
        urlField.alignment = .center
        urlField.isSelectable = true
        urlField.frame = NSRect(x: 12, y: 58, width: 244, height: 18)
        root.addSubview(urlField)

        let note = NSTextField(labelWithString: tr("Только ваш Wi-Fi · закроется с окном", "Local Wi-Fi only · stops when closed"))
        note.font = NSFont.systemFont(ofSize: 10.5)
        note.textColor = .secondaryLabelColor
        note.alignment = .center
        note.frame = NSRect(x: 12, y: 40, width: 244, height: 15)
        root.addSubview(note)

        let copyBtn = NSButton(title: tr("Скопировать URL", "Copy URL"), target: self, action: #selector(handleCopy))
        copyBtn.bezelStyle = .rounded
        copyBtn.frame = NSRect(x: 18, y: 10, width: 122, height: 24)
        root.addSubview(copyBtn)

        let closeBtn = NSButton(title: tr("Закрыть", "Done"), target: self, action: #selector(handleClose))
        closeBtn.bezelStyle = .rounded
        closeBtn.keyEquivalent = "\u{1b}"
        closeBtn.frame = NSRect(x: 148, y: 10, width: 102, height: 24)
        root.addSubview(closeBtn)

        self.view = root
    }

    @objc func handleCopy() {
        onCopy?(urlString)
    }

    @objc func handleClose() {
        onClose?()
    }
}

class AppDelegate: NSObject, NSApplicationDelegate, NSPopoverDelegate, NSMenuDelegate {
    var statusItem: NSStatusItem!
    var uiTimer: Timer?
    var clipTimer: Timer?
    var recTimer: Timer?
    var lastChangeCount: Int = NSPasteboard.general.changeCount
    var isMirroringImage = false
    var prefs: FrontierPrefs = loadPrefs()
    var latest: FrontierStatus?
    var isProbing = false
    var isMenuOpen = false
    var pendingMenuStatus: FrontierStatus?

    // Wake & network roaming monitor (all mutable state accessed strictly on netQueue)
    let pathMonitor = NWPathMonitor()
    let netQueue = DispatchQueue(label: "com.frontier.netmonitor", qos: .utility)
    var lastNetSignature: String?
    var pendingHealWork: DispatchWorkItem?
    var lastHealTime: Date = .distantPast

    // Voice dictation state
    var audioRecorder: AVAudioRecorder?
    var recordingURL: URL?
    var recordingStart: Date?
    var isTranscribing = false

    // Zero-TCC Carbon global hotkeys (Ctrl+Option+V smart paste, Ctrl+Option+D voice dictation)
    var hotKeyEventHandler: EventHandlerRef?
    var pasteHotKeyRef: EventHotKeyRef?
    var dictateHotKeyRef: EventHotKeyRef?

    // Managed in-app QR phone preview popover + LAN ssh -L tunnel
    var qrPopover: NSPopover?
    var qrTunnelProcess: Process?

    func applicationDidFinishLaunching(_ notification: Notification) {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        updateStatusBarAppearance()

        if let btn = statusItem.button {
            let dropView = StatusDropOverlayView(frame: btn.bounds)
            dropView.autoresizingMask = [.width, .height]
            dropView.highlightButton = btn
            dropView.onFilesDropped = { [weak self] urls in
                self?.handleDroppedFiles(urls)
            }
            btn.addSubview(dropView)
        }

        setupWakeAndNetworkHealing()
        gHotKeyDelegate = self
        if prefs.globalHotkeysEnabled {
            registerGlobalHotKeys()
        }
        rebuildMenu(status: loadCachedStatus(maxAgeSec: 60))
        refreshUI()

        uiTimer = Timer.scheduledTimer(withTimeInterval: 4.0, repeats: true) { [weak self] _ in
            self?.refreshUI()
        }

        clipTimer = Timer.scheduledTimer(withTimeInterval: 0.25, repeats: true) { [weak self] _ in
            self?.pollPasteboardForScreenshot()
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        stopQrTunnel()
        unregisterGlobalHotKeys()
        pathMonitor.cancel()
    }

    func setupWakeAndNetworkHealing() {
        NSWorkspace.shared.notificationCenter.addObserver(
            self,
            selector: #selector(handleSystemWake),
            name: NSWorkspace.didWakeNotification,
            object: nil
        )

        pathMonitor.pathUpdateHandler = { [weak self] path in
            guard let self = self else { return }
            let ifaces = path.availableInterfaces.map { $0.name }.sorted().joined(separator: ",")
            let sig = "\(path.status):\(ifaces)"
            if self.lastNetSignature == nil {
                self.lastNetSignature = sig
                return
            }
            if sig != self.lastNetSignature {
                self.lastNetSignature = sig
                if path.status == .satisfied {
                    self.scheduleAutoReconnectOnNetQueue(force: false)
                }
            }
        }
        pathMonitor.start(queue: netQueue)
    }

    @objc func handleSystemWake() {
        netQueue.async { [weak self] in
            self?.scheduleAutoReconnectOnNetQueue(force: false)
        }
    }

    func scheduleAutoReconnectOnNetQueue(force: Bool) {
        pendingHealWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self = self else { return }
            if !force && Date().timeIntervalSince(self.lastHealTime) < 6.0 {
                return
            }
            self.lastHealTime = Date()
            let args = force ? ["--reconnect", "--force"] : ["--reconnect"]
            _ = runProcess(resolveHelper("frontier-shell"), args: args, timeoutSec: 12.0)
            DispatchQueue.main.async { self.refreshUI() }
        }
        pendingHealWork = work
        netQueue.asyncAfter(deadline: .now() + 1.5, execute: work)
    }

    func symbolImage(_ name: String, tinted: NSColor? = nil) -> NSImage? {
        guard let base = NSImage(systemSymbolName: name, accessibilityDescription: "Frontier") else {
            return nil
        }
        if let color = tinted {
            let cfg = NSImage.SymbolConfiguration(paletteColors: [color])
            let img = base.withSymbolConfiguration(cfg) ?? base
            img.isTemplate = false
            return img
        }
        let cfg = NSImage.SymbolConfiguration(pointSize: 13, weight: .medium)
        let img = base.withSymbolConfiguration(cfg) ?? base
        img.isTemplate = true
        return img
    }

    func updateStatusBarAppearance() {
        guard let btn = statusItem.button else { return }
        btn.imagePosition = .imageLeading
        if let start = recordingStart {
            let secs = max(0, Int(Date().timeIntervalSince(start)))
            btn.image = symbolImage("waveform.circle.fill", tinted: .systemRed)
            btn.title = String(format: " %d:%02d", secs / 60, secs % 60)
            let label = tr("Frontier: идёт запись голоса", "Frontier: recording voice")
            btn.toolTip = label
            btn.setAccessibilityLabel(label)
            return
        }
        if isTranscribing {
            btn.image = symbolImage("ellipsis.circle")
            btn.title = " …"
            let label = tr("Frontier: распознавание речи", "Frontier: transcribing speech")
            btn.toolTip = label
            btn.setAccessibilityLabel(label)
            return
        }
        if let st = latest {
            if st.online && st.hygieneOk {
                btn.image = symbolImage("terminal.fill")
                btn.title = " \(st.targetLoc)"
                let rtt = st.rttMs.map { " · \($0) \(tr("мс", "ms"))" } ?? ""
                let label = "Frontier (\(st.targetLoc)\(rtt))"
                btn.toolTip = label
                btn.setAccessibilityLabel(label)
            } else if st.online {
                btn.image = symbolImage("exclamationmark.triangle.fill")
                btn.title = " \(st.targetLoc)"
                let label = tr("Frontier: проверьте IP сервера", "Frontier: check server IP")
                btn.toolTip = label
                btn.setAccessibilityLabel(label)
            } else {
                btn.image = symbolImage("bolt.slash")
                btn.title = " \(st.targetLoc)"
                let label = tr("Frontier: нет связи с сервером", "Frontier: server unreachable")
                btn.toolTip = label
                btn.setAccessibilityLabel(label)
            }
        } else {
            btn.image = symbolImage("terminal")
            btn.title = ""
            btn.toolTip = "Frontier"
            btn.setAccessibilityLabel("Frontier")
        }
    }

    func refreshUI() {
        if let st = loadCachedStatus(maxAgeSec: 20) {
            self.latest = st
            self.rebuildMenu(status: st)
            return
        }
        guard !isProbing else { return }
        isProbing = true
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let st = loadOrProbeStatus()
            DispatchQueue.main.async {
                self?.isProbing = false
                self?.latest = st
                self?.rebuildMenu(status: st)
            }
        }
    }

    func pollPasteboardForScreenshot() {
        guard prefs.autoMirrorScreenshots, !isMirroringImage else { return }
        let pb = NSPasteboard.general
        let current = pb.changeCount
        guard current != lastChangeCount else { return }
        lastChangeCount = current

        // Mirror image copies (screenshots, CleanShot, browser "Copy Image") while NEVER uploading
        // concealed/transient password-manager items, plain text, or Finder file URLs.
        let types = pb.types ?? []
        let sensitiveTypes: Set<NSPasteboard.PasteboardType> = [
            NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"),
            NSPasteboard.PasteboardType("org.nspasteboard.TransientType"),
            NSPasteboard.PasteboardType("org.nspasteboard.AutoGeneratedType"),
        ]
        if types.contains(.fileURL) || types.contains(where: { sensitiveTypes.contains($0) }) {
            return
        }
        let imgIdx = types.firstIndex(where: { $0 == .png || $0 == .tiff })
        guard let iIdx = imgIdx else { return }
        if let strIdx = types.firstIndex(of: .string), strIdx < iIdx {
            return
        }

        var pngData: Data? = pb.data(forType: .png)
        if pngData == nil, let tiff = pb.data(forType: .tiff),
           let rep = NSBitmapImageRep(data: tiff) {
            pngData = rep.representation(using: .png, properties: [:])
        }
        guard let finalPng = pngData, !finalPng.isEmpty else { return }

        isMirroringImage = true
        DispatchQueue.global(qos: .utility).async { [weak self] in
            defer {
                DispatchQueue.main.async { self?.isMirroringImage = false }
            }
            let tmp = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("cc-auto-\(UUID().uuidString).png")
            defer { try? FileManager.default.removeItem(at: tmp) }
            if (try? finalPng.write(to: tmp, options: .atomic)) != nil {
                _ = runProcess(resolveHelper("cc-push-clip-image"), args: [tmp.path], timeoutSec: 8.0)
            }
        }
    }

    func handleDroppedFiles(_ urls: [URL]) {
        DispatchQueue.global(qos: .userInitiated).async {
            var remotePaths: [String] = []
            for u in urls {
                var isDir: ObjCBool = false
                guard FileManager.default.fileExists(atPath: u.path, isDirectory: &isDir), !isDir.boolValue else { continue }
                let (rc, out) = runProcess(resolveHelper("cc-push-drop-file"), args: ["--paste", "--", u.path], timeoutSec: 30.0)
                if rc == 0 && !out.isEmpty {
                    remotePaths.append(out)
                }
            }
            if !remotePaths.isEmpty {
                let joined = remotePaths.joined(separator: " ")
                DispatchQueue.main.async {
                    let pb = NSPasteboard.general
                    pb.clearContents()
                    pb.setString(joined, forType: .string)
                    self.lastChangeCount = pb.changeCount
                }
                self.notify("Frontier", tr("Файл передан на сервер (\(remotePaths.count)) и вставлен в сессию", "Uploaded (\(remotePaths.count)) and pasted into session"))
            } else {
                self.notify("Frontier", tr("Не удалось передать файл на сервер", "Could not upload file to server"))
            }
        }
    }

    func menuWillOpen(_ menu: NSMenu) {
        isMenuOpen = true
    }

    func menuDidClose(_ menu: NSMenu) {
        isMenuOpen = false
        if let deferred = pendingMenuStatus {
            pendingMenuStatus = nil
            rebuildMenu(status: deferred)
        }
    }

    func rebuildMenu(status: FrontierStatus?) {
        updateStatusBarAppearance()
        if isMenuOpen {
            pendingMenuStatus = status
            return
        }
        let menu = NSMenu()
        menu.delegate = self

        // Status header (compact, pure single-language, zero internal jargon)
        if let st = status {
            let rttText = st.rttMs.map { "\($0) \(tr("мс", "ms"))" } ?? "—"
            let diskText = st.diskFreeGb.map { String(format: " · %.0f %@", $0, tr("ГБ своб.", "GB free")) } ?? ""
            let stateText = st.online
                ? "\(st.targetLoc) · \(rttText)\(diskText)"
                : tr("Сервер не отвечает", "Server unreachable")
            addDisabled(menu, stateText)

            let ipPart = !st.online
                ? st.targetIp
                : (st.hygieneOk ? tr("Один IP", "Single IP") : tr("Проверьте IP", "Check server IP"))
            let syncPart = localizeSyncStatus(st.mutagenStatus)
            addDisabled(menu, "\(ipPart) · \(syncPart)")
        } else {
            addDisabled(menu, tr("Подключение к серверу…", "Connecting…"))
        }

        menu.addItem(NSMenuItem.separator())

        // Active recording banner if dictating
        if recordingStart != nil {
            menu.addItem(makeItem(tr("Остановить запись и вставить", "Stop Recording & Paste"), action: #selector(toggleVoiceDictation)))
            menu.addItem(NSMenuItem.separator())
        }

        // 1. Primary action: Open Claude Code
        menu.addItem(makeItem(tr("Открыть Claude Code", "Open Claude Code"), action: #selector(openPrimaryTerminal)))

        // 2. Projects submenu (always visible, includes native NSOpenPanel folder picker)
        let projects = loadProjects()
        let projMenu = NSMenu()
        let hasCursor = resolveCursorCLI() != nil
        for proj in projects {
            let sub = NSMenu()
            let tItem = makeItem(tr("Открыть в терминале", "Open in Terminal"), action: #selector(openProjectTerminal(_:)))
            tItem.representedObject = proj.local
            sub.addItem(tItem)

            let mItem = makeItem(tr("Открыть через Mosh", "Open via Mosh"), action: #selector(openProjectMosh(_:)))
            mItem.representedObject = proj.local
            sub.addItem(mItem)

            let vItem = makeItem(tr("Открыть в VS Code", "Open in VS Code"), action: #selector(openProjectVSCode(_:)))
            vItem.representedObject = proj.remote
            sub.addItem(vItem)

            if hasCursor {
                let cItem = makeItem(tr("Открыть в Cursor", "Open in Cursor"), action: #selector(openProjectCursor(_:)))
                cItem.representedObject = proj.remote
                sub.addItem(cItem)
            }

            let fItem = makeItem(tr("Показать в Finder", "Show in Finder"), action: #selector(openProjectFinder(_:)))
            fItem.representedObject = proj.local
            sub.addItem(fItem)

            sub.addItem(NSMenuItem.separator())
            let rmItem = makeItem(tr("Отключить синхронизацию", "Stop Syncing"), action: #selector(removeProjectSync(_:)))
            rmItem.representedObject = proj.name
            sub.addItem(rmItem)

            let pItem = NSMenuItem(title: proj.name, action: nil, keyEquivalent: "")
            pItem.submenu = sub
            projMenu.addItem(pItem)
        }
        if !projects.isEmpty {
            projMenu.addItem(NSMenuItem.separator())
        }
        projMenu.addItem(makeItem(tr("Добавить папку…", "Add Folder…"), action: #selector(addProjectFolder)))
        let projTitle = projects.isEmpty
            ? tr("Проекты", "Projects")
            : "\(tr("Проекты", "Projects")) (\(projects.count))"
        let projParent = NSMenuItem(title: projTitle, action: nil, keyEquivalent: "")
        projParent.submenu = projMenu
        menu.addItem(projParent)

        // 3. Mirrored Ports submenu (only when dev ports are live)
        if let st = status, !st.mirroredPorts.isEmpty {
            let portsMenu = NSMenu()
            for port in st.mirroredPorts {
                let openItem = makeItem(tr("Открыть localhost:\(port)", "Open localhost:\(port)"), action: #selector(openPortOnMac(_:)))
                openItem.tag = port
                portsMenu.addItem(openItem)

                let qrItem = makeItem(tr("Открыть :\(port) на телефоне (QR)…", "Phone Preview :\(port) (QR)…"), action: #selector(showPortQRPopover(_:)))
                qrItem.tag = port
                portsMenu.addItem(qrItem)
            }
            let portsParent = NSMenuItem(
                title: "\(tr("Порты", "Ports")) (\(st.mirroredPorts.map { ":\($0)" }.joined(separator: ", ")))",
                action: nil,
                keyEquivalent: ""
            )
            portsParent.submenu = portsMenu
            menu.addItem(portsParent)
        }

        // 4. Live tmux sessions submenu (when > 0)
        if let st = status, st.online, let sessions = st.tmuxSessions, !sessions.isEmpty {
            let sessMenu = NSMenu()
            for sName in sessions {
                let sItem = makeItem(sName, action: #selector(openTmuxSession(_:)))
                sItem.representedObject = sName
                sessMenu.addItem(sItem)
            }
            let sessParent = NSMenuItem(title: "\(tr("Сессии", "Sessions")) (\(sessions.count))", action: nil, keyEquivalent: "")
            sessParent.submenu = sessMenu
            menu.addItem(sessParent)
        }

        menu.addItem(NSMenuItem.separator())

        // 5. Voice input (native AppKit right-aligned shortcut)
        let voiceTitle = recordingStart != nil
            ? tr("Остановить запись", "Stop Recording")
            : tr("Голосовой ввод", "Voice Input")
        let voiceItem = makeItem(voiceTitle, action: #selector(toggleVoiceDictation))
        voiceItem.keyEquivalent = "d"
        voiceItem.keyEquivalentModifierMask = [.control, .option]
        menu.addItem(voiceItem)

        // 6. Isolated Anthropic sign-in browser
        menu.addItem(makeItem(tr("Открыть claude.ai", "Open claude.ai"), action: #selector(openAuthBrowser)))

        // 7. Settings submenu
        let settingsMenu = NSMenu()

        let qItem = makeItem(tr("Пауза локальных расширений Claude", "Pause Local Claude Plugins"), action: #selector(toggleMacQuarantine))
        qItem.state = (status?.quarantineActive ?? false) ? .on : .off
        settingsMenu.addItem(qItem)

        let autoImg = makeItem(tr("Скриншоты из буфера на сервер", "Mirror Clipboard Screenshots"), action: #selector(toggleAutoScreenshots))
        autoImg.state = prefs.autoMirrorScreenshots ? .on : .off
        settingsMenu.addItem(autoImg)

        let hkItem = makeItem(tr("Горячие клавиши", "Keyboard Shortcuts"), action: #selector(toggleGlobalHotKeys))
        hkItem.state = prefs.globalHotkeysEnabled ? .on : .off
        settingsMenu.addItem(hkItem)

        settingsMenu.addItem(NSMenuItem.separator())
        let pasteItem = makeItem(tr("Вставить файл или скриншот", "Paste File or Screenshot"), action: #selector(smartPasteToVPS))
        pasteItem.keyEquivalent = "v"
        pasteItem.keyEquivalentModifierMask = [.control, .option]
        settingsMenu.addItem(pasteItem)

        settingsMenu.addItem(makeItem(tr("Подключиться через Mosh", "Connect via Mosh"), action: #selector(openMoshTerminal)))
        settingsMenu.addItem(makeItem(tr("Открыть в VS Code", "Open in VS Code"), action: #selector(openVSCode)))
        if hasCursor {
            settingsMenu.addItem(makeItem(tr("Открыть в Cursor", "Open in Cursor"), action: #selector(openCursor)))
        }

        settingsMenu.addItem(NSMenuItem.separator())
        settingsMenu.addItem(makeItem(tr("Проверить соединение и IP", "Verify Connection & IP"), action: #selector(runHygieneCheck)))
        settingsMenu.addItem(makeItem(tr("Переподключить", "Reconnect"), action: #selector(forceReconnect)))
        settingsMenu.addItem(makeItem(tr("Сохранить копию переписок", "Back Up Chats"), action: #selector(runBackup)))
        settingsMenu.addItem(makeItem(tr("Скопировать SSH-ключ для GitHub", "Copy GitHub SSH Key"), action: #selector(copyVpsGitHubKey)))
        settingsMenu.addItem(makeItem(tr("Памятка (PDF)", "Quick Guide (PDF)"), action: #selector(openCheatSheet)))

        let settingsParent = NSMenuItem(title: tr("Настройки", "Settings"), action: nil, keyEquivalent: "")
        settingsParent.submenu = settingsMenu
        menu.addItem(settingsParent)

        menu.addItem(NSMenuItem.separator())

        // 8. Quit
        let quitItem = makeItem(tr("Выйти", "Quit Frontier"), action: #selector(quitApp))
        quitItem.keyEquivalent = "q"
        quitItem.keyEquivalentModifierMask = [.command]
        menu.addItem(quitItem)

        statusItem.menu = menu
    }

    func addDisabled(_ menu: NSMenu, _ title: String) {
        let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        item.isEnabled = false
        menu.addItem(item)
    }

    func makeItem(_ title: String, action: Selector) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: action, keyEquivalent: "")
        item.target = self
        return item
    }

    func notify(_ title: String, _ text: String) {
        let cleanTitle = String(title.replacingOccurrences(of: "\r", with: " ").replacingOccurrences(of: "\n", with: " ").prefix(80))
        let cleanBody = String(text.replacingOccurrences(of: "\r", with: " ").replacingOccurrences(of: "\n", with: " ").prefix(240))

        let fallbackAppleScript = {
            let script = """
            on run argv
                display notification (item 1 of argv) with title (item 2 of argv)
            end run
            """
            DispatchQueue.global(qos: .utility).async {
                runAppleScript(script, args: [cleanBody, cleanTitle], timeoutSec: 3.0)
            }
        }

        guard Bundle.main.bundleIdentifier != nil else {
            fallbackAppleScript()
            return
        }

        let center = UNUserNotificationCenter.current()
        let postNative = {
            let content = UNMutableNotificationContent()
            content.title = cleanTitle
            content.body = cleanBody
            let req = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
            center.add(req) { err in
                if err != nil {
                    fallbackAppleScript()
                }
            }
        }
        center.getNotificationSettings { settings in
            if settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional {
                postNative()
            } else if settings.authorizationStatus == .notDetermined {
                center.requestAuthorization(options: [.alert, .sound]) { granted, _ in
                    if granted {
                        postNative()
                    } else {
                        fallbackAppleScript()
                    }
                }
            } else {
                fallbackAppleScript()
            }
        }
    }

    func stopQrTunnel() {
        if let proc = qrTunnelProcess {
            if proc.isRunning {
                proc.terminate()
                let deadline = Date().addingTimeInterval(0.3)
                while proc.isRunning && Date() < deadline {
                    Thread.sleep(forTimeInterval: 0.03)
                }
                if proc.isRunning {
                    kill(proc.processIdentifier, SIGKILL)
                }
            }
            qrTunnelProcess = nil
        }
    }

    func popoverDidClose(_ notification: Notification) {
        stopQrTunnel()
    }

    func isProtectedPort(_ port: Int) -> Bool {
        var blocked: Set<Int> = [9222, 9229, 10880, 47300, 47301]
        if let raw = readTargetEnv()["FRONTIER_PROTECTED_PORTS"] {
            for tok in raw.split(whereSeparator: { $0 == "," || $0 == " " }) {
                if let p = Int(tok) { blocked.insert(p) }
            }
        }
        return blocked.contains(port)
    }

    @objc func showPortQRPopover(_ sender: NSMenuItem) {
        let port = sender.tag
        guard (1024...65535).contains(port), !isProtectedPort(port) else { return }
        guard let lanIP = detectLanIPv4() else {
            notify("Frontier", tr("Не найден локальный Wi-Fi IP для показа на телефоне", "No local Wi-Fi IP found for phone preview"))
            return
        }

        stopQrTunnel()
        qrPopover?.performClose(nil)

        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/ssh")
        p.arguments = [
            "-N",
            "-o", "BatchMode=yes",
            "-o", "ControlMaster=no",
            "-o", "ControlPath=none",
            "-o", "ExitOnForwardFailure=yes",
            "-o", "ServerAliveInterval=10",
            "-L", "\(lanIP):\(port):127.0.0.1:\(port)",
            "frontier-vps",
        ]
        var env = ProcessInfo.processInfo.environment
        env["PATH"] = PATH_ENV
        env["HOME"] = HOME
        p.environment = env
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        do {
            try p.run()
            qrTunnelProcess = p
        } catch {
            notify("Frontier", tr("Не удалось открыть Wi-Fi туннель для порта :\(port)", "Could not start Wi-Fi tunnel for port :\(port)"))
            return
        }

        // Wait briefly to confirm ssh actually bound the LAN port before displaying the QR code
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.45) { [weak self] in
            DispatchQueue.main.async {
                guard let self = self, self.qrTunnelProcess === p else { return }
                guard p.isRunning else {
                    self.qrTunnelProcess = nil
                    self.notify("Frontier", tr("Порт :\(port) недоступен или сервер не в сети", "Port :\(port) unavailable or server offline"))
                    return
                }
                let vc = QRPreviewViewController(port: port, lanIP: lanIP)
                vc.onCopy = { [weak self] urlStr in
                    let pb = NSPasteboard.general
                    pb.clearContents()
                    pb.setString(urlStr, forType: .string)
                    self?.lastChangeCount = pb.changeCount
                    self?.notify("Frontier", tr("Ссылка скопирована: \(urlStr)", "Copied URL: \(urlStr)"))
                }
                vc.onClose = { [weak self] in
                    self?.qrPopover?.performClose(nil)
                }

                let pop = NSPopover()
                pop.contentViewController = vc
                pop.behavior = .transient
                pop.delegate = self
                self.qrPopover = pop

                if let btn = self.statusItem.button {
                    NSApp.activate(ignoringOtherApps: true)
                    pop.show(relativeTo: btn.bounds, of: btn, preferredEdge: .minY)
                }
            }
        }
    }

    @objc func addProjectFolder() {
        NSApp.activate(ignoringOtherApps: true)
        let panel = NSOpenPanel()
        panel.title = tr("Выберите папку проекта для синхронизации", "Choose a Project Folder to Sync")
        panel.prompt = tr("Синхронизировать", "Sync Folder")
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = true

        guard panel.runModal() == .OK, let folderURL = panel.url else { return }
        let folderPath = folderURL.path
        let folderName = folderURL.lastPathComponent

        DispatchQueue.global(qos: .userInitiated).async {
            let (rc, out) = runProcess(resolveHelper("frontier"), args: ["sync", "add", folderPath], timeoutSec: 40.0)
            DispatchQueue.main.async {
                self.rebuildMenu(status: self.latest)
            }
            if rc == 0 {
                self.notify("Frontier", tr("Папка «\(folderName)» синхронизирована с сервером", "Synced “\(folderName)” with the server"))
                self.manualRefresh()
            } else {
                let errLine = out.split(separator: "\n").last.map(String.init) ?? tr("Ошибка синхронизации", "Sync failed")
                self.notify("Frontier", errLine)
            }
        }
    }

    @objc func toggleMacQuarantine() {
        let currentlyActive = latest?.quarantineActive ?? false
        let action = currentlyActive ? "off" : "on"
        DispatchQueue.global(qos: .userInitiated).async {
            let (rc, out) = runProcess(resolveHelper("cc-mac-quarantine.sh"), args: [action], timeoutSec: 15.0)
            self.manualRefresh()
            if out.contains("APP_MANAGEMENT_TCC") {
                self.notify("Frontier", tr("macOS не дала перенести URL Handler — выполните в терминале: frontier quarantine on", "macOS blocked moving URL Handler — run in Terminal: frontier quarantine on"))
            } else if rc == 0 {
                let msg = currentlyActive
                    ? tr("Локальные расширения Claude возвращены", "Local Claude plugins restored")
                    : tr("Локальные расширения Claude поставлены на паузу", "Local Claude plugins paused")
                self.notify("Frontier", msg)
            } else {
                self.notify("Frontier", tr("Не удалось переключить локальные расширения", "Could not toggle local Claude plugins"))
            }
        }
    }

    @objc func toggleVoiceDictation() {
        if audioRecorder != nil {
            stopAndTranscribeDictation()
            return
        }
        let beginRecord = { [weak self] in
            guard let self = self else { return }
            let wavURL = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("frontier-voice-\(UUID().uuidString).wav")
            let settings: [String: Any] = [
                AVFormatIDKey: Int(kAudioFormatLinearPCM),
                AVSampleRateKey: 16000.0,
                AVNumberOfChannelsKey: 1,
                AVLinearPCMBitDepthKey: 16,
                AVLinearPCMIsFloatKey: false,
                AVLinearPCMIsBigEndianKey: false,
            ]
            do {
                let rec = try AVAudioRecorder(url: wavURL, settings: settings)
                rec.prepareToRecord()
                guard rec.record() else {
                    self.notify("Frontier", tr("Не удалось начать запись с микрофона", "Could not start microphone recording"))
                    return
                }
                self.audioRecorder = rec
                self.recordingURL = wavURL
                self.recordingStart = Date()
                self.recTimer?.invalidate()
                self.recTimer = Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { [weak self] _ in
                    self?.updateStatusBarAppearance()
                }
                self.rebuildMenu(status: self.latest)
            } catch {
                self.notify("Frontier", tr("Ошибка микрофона: \(error.localizedDescription)", "Microphone error: \(error.localizedDescription)"))
            }
        }

        switch AVCaptureDevice.authorizationStatus(for: .audio) {
        case .authorized:
            beginRecord()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .audio) { granted in
                DispatchQueue.main.async {
                    if granted {
                        beginRecord()
                    } else {
                        self.notify("Frontier", tr("Доступ к микрофону отклонён в настройках macOS", "Microphone permission denied in macOS Settings"))
                    }
                }
            }
        default:
            notify("Frontier", tr("Разрешите микрофон для Frontier в Системных настройках", "Allow Microphone for Frontier in System Settings"))
        }
    }

    func stopAndTranscribeDictation() {
        recTimer?.invalidate()
        recTimer = nil
        audioRecorder?.stop()
        audioRecorder = nil
        recordingStart = nil
        guard let wavURL = recordingURL else {
            rebuildMenu(status: latest)
            return
        }
        recordingURL = nil
        isTranscribing = true
        rebuildMenu(status: latest)

        DispatchQueue.global(qos: .userInitiated).async {
            defer { try? FileManager.default.removeItem(at: wavURL) }
            let (rc, out) = runProcess(resolveHelper("cc-dictate"), args: ["--file", wavURL.path], timeoutSec: 45.0)
            DispatchQueue.main.async {
                self.isTranscribing = false
                self.rebuildMenu(status: self.latest)
            }
            if rc == 0 && !out.isEmpty {
                let preview = out.count > 90 ? String(out.prefix(90)) + "…" : out
                self.notify("Whisper", preview)
            } else {
                self.notify("Frontier", tr("Речь не распознана или сервер недоступен", "No speech recognized or server unreachable"))
            }
        }
    }

    @objc func toggleAutoScreenshots() {
        prefs.autoMirrorScreenshots.toggle()
        savePrefs(prefs)
        rebuildMenu(status: latest)
    }

    @objc func openPortOnMac(_ sender: NSMenuItem) {
        let port = sender.tag
        DispatchQueue.global().async { _ = runProcess("/usr/bin/open", args: ["http://127.0.0.1:\(port)"]) }
    }

    func registerGlobalHotKeys() {
        unregisterGlobalHotKeys()
        var eventSpec = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        InstallEventHandler(
            GetApplicationEventTarget(),
            frontierHotKeyHandler,
            1,
            &eventSpec,
            nil,
            &hotKeyEventHandler
        )
        let sig: OSType = 0x46524E54 // 'FRNT'
        let mods = UInt32(controlKey | optionKey)
        let pasteID = EventHotKeyID(signature: sig, id: 1)
        let dictID = EventHotKeyID(signature: sig, id: 2)
        RegisterEventHotKey(UInt32(kVK_ANSI_V), mods, pasteID, GetApplicationEventTarget(), 0, &pasteHotKeyRef)
        RegisterEventHotKey(UInt32(kVK_ANSI_D), mods, dictID, GetApplicationEventTarget(), 0, &dictateHotKeyRef)
    }

    func unregisterGlobalHotKeys() {
        if let ref = pasteHotKeyRef {
            UnregisterEventHotKey(ref)
            pasteHotKeyRef = nil
        }
        if let ref = dictateHotKeyRef {
            UnregisterEventHotKey(ref)
            dictateHotKeyRef = nil
        }
        if let handler = hotKeyEventHandler {
            RemoveEventHandler(handler)
            hotKeyEventHandler = nil
        }
    }

    @objc func toggleGlobalHotKeys() {
        let next = !prefs.globalHotkeysEnabled
        prefs.enableGlobalHotkeys = next
        savePrefs(prefs)
        if next {
            registerGlobalHotKeys()
        } else {
            unregisterGlobalHotKeys()
        }
        rebuildMenu(status: latest)
    }

    @objc func smartPasteToVPS() {
        DispatchQueue.global(qos: .userInitiated).async {
            let (rc, out) = runProcess(resolveHelper("cc-smart-paste"), args: [], timeoutSec: 25.0)
            if rc == 0 {
                if out.hasPrefix("IMAGE_PASTED") {
                    self.notify("Frontier", tr("Скриншот вставлен в активную сессию", "Screenshot pasted into active session"))
                } else if out.hasPrefix("FILES_PASTED:") {
                    self.notify("Frontier", tr("Путь к файлу вставлен в активную сессию", "File path pasted into active session"))
                }
            } else if rc == 3 {
                self.notify("Frontier", tr("Буфер обмена пуст", "Clipboard is empty"))
            } else {
                self.notify("Frontier", tr("Нет активного окна tmux или сервер недоступен", "No active tmux window or server offline"))
            }
        }
    }

    @objc func copyVpsGitHubKey() {
        DispatchQueue.global(qos: .userInitiated).async {
            let (rc, out) = runProcess("/usr/bin/ssh", args: ["-o", "BatchMode=yes", "-o", "ConnectTimeout=6", "frontier-vps", "cat /home/claude/.ssh/id_ed25519_github.pub"], timeoutSec: 10.0)
            if rc == 0 && !out.isEmpty {
                DispatchQueue.main.async {
                    let pb = NSPasteboard.general
                    pb.clearContents()
                    pb.setString(out + "\n", forType: .string)
                    self.lastChangeCount = pb.changeCount
                }
                self.notify("Frontier", tr("GitHub SSH-ключ сервера скопирован в буфер", "Server GitHub SSH key copied to clipboard"))
            } else {
                self.notify("Frontier", tr("Не удалось получить SSH-ключ с сервера", "Could not read server GitHub SSH key"))
            }
        }
    }

    @objc func openPrimaryTerminal() {
        let defaultDir = loadProjects().first?.local
        DispatchQueue.global().async { openCommandInTerminal(shellQuote(resolveHelper("frontier-shell")), cwd: defaultDir) }
    }

    @objc func openTmuxSession(_ sender: NSMenuItem) {
        guard let sessionName = sender.representedObject as? String, !sessionName.isEmpty else { return }
        DispatchQueue.global().async { openCommandInTerminal("\(shellQuote(resolveHelper("frontier-shell"))) -- \(shellQuote(sessionName))") }
    }

    @objc func openProjectTerminal(_ sender: NSMenuItem) {
        guard let dir = sender.representedObject as? String else { return }
        DispatchQueue.global().async { openCommandInTerminal(shellQuote(resolveHelper("frontier-shell")), cwd: dir) }
    }

    @objc func openProjectMosh(_ sender: NSMenuItem) {
        guard let dir = sender.representedObject as? String else { return }
        DispatchQueue.global().async { openCommandInTerminal("\(shellQuote(resolveHelper("frontier-shell"))) --mosh", cwd: dir) }
    }

    @objc func openProjectVSCode(_ sender: NSMenuItem) {
        guard let remote = sender.representedObject as? String else { return }
        DispatchQueue.global().async {
            guard let bin = resolveCodeCLI() else {
                self.notify("Frontier", tr("VS Code CLI (code) не найден", "VS Code CLI (code) not found"))
                return
            }
            _ = runProcess(bin, args: ["--remote", "ssh-remote+frontier-vps", remote], timeoutSec: 10.0)
        }
    }

    @objc func openProjectCursor(_ sender: NSMenuItem) {
        guard let remote = sender.representedObject as? String else { return }
        DispatchQueue.global().async {
            guard let bin = resolveCursorCLI() else { return }
            _ = runProcess(bin, args: ["--remote", "ssh-remote+frontier-vps", remote], timeoutSec: 10.0)
        }
    }

    @objc func openProjectFinder(_ sender: NSMenuItem) {
        guard let dir = sender.representedObject as? String else { return }
        DispatchQueue.global().async { _ = runProcess("/usr/bin/open", args: [dir]) }
    }

    @objc func removeProjectSync(_ sender: NSMenuItem) {
        guard let projName = sender.representedObject as? String, !projName.isEmpty else { return }
        DispatchQueue.global(qos: .userInitiated).async {
            let (rc, _) = runProcess(resolveHelper("frontier"), args: ["sync", "rm", projName], timeoutSec: 20.0)
            DispatchQueue.main.async {
                self.rebuildMenu(status: self.latest)
            }
            if rc == 0 {
                self.notify("Frontier", tr("Синхронизация «\(projName)» остановлена", "Stopped syncing “\(projName)”"))
                self.manualRefresh()
            } else {
                self.notify("Frontier", tr("Не удалось остановить синхронизацию «\(projName)»", "Could not stop syncing “\(projName)”"))
            }
        }
    }

    @objc func openMoshTerminal() {
        let defaultDir = loadProjects().first?.local
        DispatchQueue.global().async { openCommandInTerminal("\(shellQuote(resolveHelper("frontier-shell"))) --mosh", cwd: defaultDir) }
    }

    @objc func openVSCode() {
        let target = loadProjects().first?.remote ?? "/home/claude"
        DispatchQueue.global().async {
            guard let bin = resolveCodeCLI() else {
                self.notify("Frontier", tr("VS Code CLI (code) не найден", "VS Code CLI (code) not found"))
                return
            }
            _ = runProcess(bin, args: ["--remote", "ssh-remote+frontier-vps", target], timeoutSec: 10.0)
        }
    }

    @objc func openCursor() {
        let target = loadProjects().first?.remote ?? "/home/claude"
        DispatchQueue.global().async {
            guard let bin = resolveCursorCLI() else { return }
            _ = runProcess(bin, args: ["--remote", "ssh-remote+frontier-vps", target], timeoutSec: 10.0)
        }
    }

    @objc func openAuthBrowser() {
        DispatchQueue.global(qos: .userInitiated).async {
            let (rc, out) = runProcess(resolveHelper("cc-auth-browser"), args: ["https://claude.ai"], timeoutSec: 25.0)
            if rc != 0 {
                let reason = out.split(separator: "\n").last.map(String.init) ?? tr("Туннель недоступен", "Tunnel unavailable")
                self.notify("Frontier", reason)
            }
        }
    }

    @objc func openCheatSheet() {
        DispatchQueue.global().async {
            let fileName = isRu() ? "cheatsheet.ru.pdf" : "cheatsheet.pdf"
            let tccSafePdf = "\(HOME)/.frontier/docs/\(fileName)"
            if FileManager.default.fileExists(atPath: tccSafePdf) {
                _ = runProcess("/usr/bin/open", args: [tccSafePdf])
                return
            }
            let repo = readTargetEnv()["FRONTIER_REPO_PATH"] ?? ""
            let repoPdf = "\(repo)/docs/\(fileName)"
            if !repo.isEmpty && FileManager.default.fileExists(atPath: repoPdf) {
                _ = runProcess("/usr/bin/open", args: [repoPdf])
            } else {
                self.notify("Frontier", tr("Памятка не найдена — запустите frontier connect", "Guide not found — run frontier connect"))
            }
        }
    }

    @objc func quitApp() { NSApp.terminate(nil) }

    @objc func forceReconnect() {
        DispatchQueue.global(qos: .userInitiated).async {
            let (rc, _) = runProcess(resolveHelper("frontier-shell"), args: ["--reconnect", "--force"], timeoutSec: 15.0)
            DispatchQueue.main.async { self.refreshUI() }
            self.notify("Frontier", rc == 0 ? tr("Туннель переподключён", "Tunnel reconnected") : tr("Ошибка переподключения", "Reconnect failed"))
        }
    }

    @objc func manualRefresh() {
        DispatchQueue.global(qos: .userInitiated).async {
            _ = runProcess("/usr/bin/python3", args: [resolveHelper("cc-port-watcher.py"), "--once"], timeoutSec: 8.0)
            DispatchQueue.main.async { self.refreshUI() }
        }
    }

    @objc func runHygieneCheck() {
        DispatchQueue.global().async {
            let (rc, out) = runProcess(resolveHelper("frontier-shell"), args: ["--hygiene"], timeoutSec: 12.0)
            let msg = rc == 0
                ? tr("Соединение и IP в порядке", "Connection and IP verified")
                : "\(tr("Проверка не прошла", "Check failed")): \(out.prefix(120))"
            self.notify("Frontier", msg)
            self.manualRefresh()
        }
    }

    @objc func runBackup() {
        DispatchQueue.global().async {
            let (rc, _) = runProcess(resolveHelper("cc-backup-logs"), args: ["frontier-vps"], timeoutSec: 60.0)
            self.notify("Frontier", rc == 0 ? tr("Копия переписок сохранена", "Chat backup saved") : tr("Не удалось сохранить копию", "Backup failed"))
        }
    }
}

if let bid = Bundle.main.bundleIdentifier {
    let myPid = ProcessInfo.processInfo.processIdentifier
    if NSRunningApplication.runningApplications(withBundleIdentifier: bid).contains(where: { $0.processIdentifier != myPid }) {
        exit(0)
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
