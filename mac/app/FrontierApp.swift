// Frontier macOS Menu Bar App (`Frontier.app` 0.1.0, LSUIElement = true)
// Native AppKit companion for remote Claude Code on Linux:
//   * Zero-TCC dynamic Cmd+V interception for clipboard screenshots (armed ONLY while a
//     target terminal is frontmost, clipboard holds an image, and a server session is live)
//   * Non-activating native AppKit HUD pill anchored below status item + `~/.frontier/ui.sock`
//   * Inline status bar activity badges (`↻` / `✓`) — zero broken UserNotifications / osascript
//   * Smart terminal detection (running terminal first, skips unapproved Gatekeeper quarantine,
//     native Ghostty.sdef AppleScript, `--project <slug>` launch without ~/Desktop TCC)
//   * AppTranslocation-safe `vscode://` / `cursor://` Remote-SSH launcher
//   * Dynamic NSMenu (`menuNeedsUpdate`), Option-alternates, instant CoreImage QR popover
//   * Wake & roaming tunnel healing (NSWorkspace.didWakeNotification + Network.NWPathMonitor)
//   * Local Apple Silicon mlx-whisper / VPS Whisper dictation (`Ctrl+Option+D`)
import AVFoundation
import AppKit
import Carbon.HIToolbox
import CoreImage
import Darwin
import Foundation
import Network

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
    var claudeLoggedIn: Bool?
    var tmuxSessions: [String]?
    var tmuxClientsCount: Int?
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

struct UISockMessage: Codable {
    var style: String?
    var title: String?
    var subtitle: String?
    var badge: String?
}

enum HUDStyle: String {
    case info
    case success
    case warning
    case error
    case loading
}

enum PasteboardContentKind {
    case image
    case files
    case other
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
        if hkID.id == 2 {
            del.toggleVoiceDictation()
        } else if hkID.id == 3 {
            del.handleDynamicCmdV()
        }
    }
    return noErr
}

let HOME = FileManager.default.homeDirectoryForCurrentUser.path
let FRONTIER_DIR = "\(HOME)/.frontier"
let BIN_DIR = "\(FRONTIER_DIR)/bin"
let PATH_ENV = "\(BIN_DIR):\(HOME)/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
let RUNTIME_JSON = "\(FRONTIER_DIR)/runtime-status.json"
let PROJECTS_JSON = "\(FRONTIER_DIR)/projects.json"
let TARGET_ENV_FILE = "\(FRONTIER_DIR)/target.env"
let UI_SOCK_PATH = "\(FRONTIER_DIR)/ui.sock"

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

func cleanDisplayText(_ s: String, limit: Int) -> String {
    let folded = s
        .replacingOccurrences(of: "\r", with: " ")
        .replacingOccurrences(of: "\n", with: " ")
        .replacingOccurrences(of: "\t", with: " ")
    let filtered = String(folded.unicodeScalars.filter { scalar in
        let cat = scalar.properties.generalCategory
        return cat != .control && cat != .format
    })
    let compact = filtered.split(separator: " ", omittingEmptySubsequences: true).joined(separator: " ")
    return String(compact.prefix(limit))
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
        return tr("Синк на паузе", "Sync paused")
    }
    if low.contains("disconnected") || low.contains("connecting") || low.contains("halted") {
        return tr("Синк переподключается", "Sync reconnecting")
    }
    if low.contains("no synced") || low.contains("not configured") || s.isEmpty || s == "—" {
        return tr("Нет папок", "No synced folders")
    }
    return s
}

func shellQuote(_ s: String) -> String {
    return "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
}

func sshAlias() -> String {
    let env = readTargetEnv()
    if let a = env["CC_SSH_ALIAS"], !a.isEmpty {
        return a
    }
    return "frontier-vps"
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

func makeQRCodeImage(from text: String, size: CGFloat = 180) -> NSImage? {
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

func runProcess(_ executable: String, args: [String], timeoutSec: Double = 8.0, mergeStderr: Bool = true) -> (Int32, String) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: executable)
    p.arguments = args
    var env = ProcessInfo.processInfo.environment
    env["PATH"] = PATH_ENV
    env["HOME"] = HOME
    p.environment = env
    let out = Pipe()
    p.standardOutput = out
    p.standardError = mergeStderr ? out : FileHandle.nullDevice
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

@discardableResult
func runAppleScript(_ script: String, args: [String], timeoutSec: Double = 5.0) -> Bool {
    var argv = ["-e", script, "--"]
    argv.append(contentsOf: args)
    let (rc, _) = runProcess("/usr/bin/osascript", args: argv, timeoutSec: timeoutSec)
    return rc == 0
}

func isQuarantinedUnapproved(_ appPath: String) -> Bool {
    var buf = [CChar](repeating: 0, count: 256)
    let len = getxattr(appPath, "com.apple.quarantine", &buf, buf.count - 1, 0, 0)
    guard len > 0 else { return false }
    buf[len] = 0
    let raw = String(cString: buf)
    guard let firstHex = raw.split(separator: ";").first,
          let flags = UInt32(firstHex, radix: 16) else {
        return false
    }
    // Bit 0x0040 marks Gatekeeper user-approved applications
    return (flags & 0x0040) == 0
}

func findAppBundle(_ name: String) -> String? {
    let fm = FileManager.default
    let candidates = ["/Applications/\(name).app", "\(HOME)/Applications/\(name).app"]
    for c in candidates where fm.fileExists(atPath: c) {
        return c
    }
    return nil
}

func appReadyToLaunch(_ name: String) -> Bool {
    guard let path = findAppBundle(name) else { return false }
    return !isQuarantinedUnapproved(path)
}

func wezTermHasFrontierConfig() -> Bool {
    let cfg = "\(HOME)/.config/wezterm/wezterm.lua"
    guard let text = try? String(contentsOfFile: cfg, encoding: .utf8) else { return false }
    return text.contains("managed-by: frontier")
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
        "\(HOME)/Applications/Cursor.app/Contents/Resources/app/bin/cursor",
    ]
    for c in candidates where fm.isExecutableFile(atPath: c) {
        return c
    }
    return nil
}

func hasVSCodeInstalled() -> Bool {
    if NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.microsoft.VSCode") != nil {
        return true
    }
    return resolveCodeCLI() != nil
}

func hasCursorInstalled() -> Bool {
    if NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.todesktop.230313mzl4w4u92") != nil {
        return true
    }
    return resolveCursorCLI() != nil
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
        DispatchQueue.global(qos: .background).async {
            p.waitUntilExit()
        }
        return true
    } catch {
        return false
    }
}

func openRemoteIDE(scheme: String, remotePath: String, fallbackCLI: () -> String?) -> Bool {
    let cleanPath = remotePath.hasPrefix("/") ? remotePath : "/\(remotePath)"
    var allowed = CharacterSet.urlPathAllowed
    allowed.remove(charactersIn: "?#")
    let encodedPath = cleanPath.addingPercentEncoding(withAllowedCharacters: allowed) ?? cleanPath
    let uri = "\(scheme)://vscode-remote/ssh-remote+\(sshAlias())\(encodedPath)"
    let (rc, _) = runProcess("/usr/bin/open", args: [uri], timeoutSec: 8.0)
    if rc == 0 {
        return true
    }
    if let bin = fallbackCLI() {
        let (rc2, _) = runProcess(bin, args: ["--remote", "ssh-remote+\(sshAlias())", cleanPath], timeoutSec: 10.0)
        return rc2 == 0
    }
    return false
}

func runningTerminalIds() -> Set<String> {
    var out = Set<String>()
    for app in NSWorkspace.shared.runningApplications {
        guard let bid = app.bundleIdentifier else { continue }
        switch bid {
        case "com.mitchellh.ghostty": out.insert("ghostty")
        case "com.googlecode.iterm2": out.insert("iterm")
        case "com.github.wez.wezterm": out.insert("wezterm")
        case "com.apple.Terminal": out.insert("terminal")
        default: break
        }
    }
    return out
}

func isValidSessionName(_ name: String) -> Bool {
    guard !name.isEmpty, name.count <= 64 else { return false }
    for sc in name.unicodeScalars {
        let v = sc.value
        let ok = (v >= 0x30 && v <= 0x39)
            || (v >= 0x41 && v <= 0x5A)
            || (v >= 0x61 && v <= 0x7A)
            || v == 0x5F || v == 0x2D || v == 0x2E
        if !ok { return false }
    }
    return true
}

func openCommandInTerminal(_ command: String) -> Bool {
    // Reject ASCII control characters (< 0x20, 0x7F) to block TTY Ctrl-C / newline injection in Terminal.app
    for sc in command.unicodeScalars where sc.value < 0x20 || sc.value == 0x7F {
        return false
    }
    let preferred = (readTargetEnv()["FRONTIER_TERMINAL"] ?? "").lowercased()
    let running = runningTerminalIds()

    func tryGhostty() -> Bool {
        guard appReadyToLaunch("Ghostty") else { return false }
        if running.contains("ghostty") {
            let script = """
            on run argv
                set cmd to item 1 of argv
                tell application "Ghostty"
                    activate
                    set cfg to new surface configuration
                    set command of cfg to ("/bin/bash -lc " & quoted form of cmd)
                    if (count of windows) > 0 then
                        new tab in front window with configuration cfg
                    else
                        new window with configuration cfg
                    end if
                end tell
            end run
            """
            if runAppleScript(script, args: [command], timeoutSec: 5.0) {
                return true
            }
        }
        let (rc, _) = runProcess("/usr/bin/open", args: ["-a", "Ghostty", "--args", "-e", "/bin/bash", "-lc", command], timeoutSec: 5.0)
        return rc == 0
    }

    func tryITerm() -> Bool {
        guard appReadyToLaunch("iTerm") else { return false }
        let script = """
        on run argv
            tell application "iTerm"
                activate
                if (count of windows) > 0 then
                    tell current window to create tab with default profile command (item 1 of argv)
                else
                    create window with default profile command (item 1 of argv)
                end if
            end tell
        end run
        """
        return runAppleScript(script, args: [command], timeoutSec: 5.0)
    }

    func tryWezTerm() -> Bool {
        guard appReadyToLaunch("WezTerm") else { return false }
        let wezCandidates = [
            "/opt/homebrew/bin/wezterm",
            "/usr/local/bin/wezterm",
            "/Applications/WezTerm.app/Contents/MacOS/wezterm",
            "\(HOME)/Applications/WezTerm.app/Contents/MacOS/wezterm",
        ]
        if let wezBin = wezCandidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) {
            return spawnDetached(wezBin, args: ["start", "--", "/bin/bash", "-lc", command])
        }
        return false
    }

    func tryAppleTerminal() -> Bool {
        let script = """
        on run argv
            tell application "Terminal"
                activate
                do script (item 1 of argv)
            end tell
        end run
        """
        return runAppleScript(script, args: [command], timeoutSec: 5.0)
    }

    var order: [String] = []
    func appendUnique(_ name: String) {
        if !order.contains(name) { order.append(name) }
    }

    // 1. Explicit user preference in target.env
    switch preferred {
    case "ghostty": appendUnique("ghostty")
    case "iterm", "iterm2": appendUnique("iterm")
    case "wezterm": appendUnique("wezterm")
    case "terminal": appendUnique("terminal")
    default: break
    }
    // 2. Currently running terminals (respect what the user actually has open)
    for t in ["ghostty", "iterm", "wezterm", "terminal"] where running.contains(t) {
        appendUnique(t)
    }
    // 3. Installed non-quarantined terminals, always ending with Apple Terminal.app
    for t in ["ghostty", "iterm", "wezterm", "terminal"] {
        appendUnique(t)
    }

    for term in order {
        let ok: Bool
        switch term {
        case "ghostty": ok = tryGhostty()
        case "iterm": ok = tryITerm()
        case "wezterm": ok = tryWezTerm()
        default: ok = tryAppleTerminal()
        }
        if ok { return true }
    }
    return false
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
        claudeProcesses: 0,
        claudeLoggedIn: nil,
        tmuxSessions: [],
        tmuxClientsCount: 0,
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

// MARK: - Non-Activating Native HUD Pill (replaces silently dropped macOS UserNotifications)

class FrontierHUDPanel: NSPanel {
    var onClickDismiss: (() -> Void)?

    override var canBecomeKey: Bool { return false }
    override var canBecomeMain: Bool { return false }

    override func mouseDown(with event: NSEvent) {
        onClickDismiss?()
    }
}

class FrontierHUDController {
    private var panel: FrontierHUDPanel?
    private var dismissWork: DispatchWorkItem?
    private var generation: UInt64 = 0

    func show(style: HUDStyle, title: String, subtitle: String? = nil, anchorButton: NSStatusBarButton?, duration: TimeInterval? = nil) {
        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }
            self.generation &+= 1
            let gen = self.generation
            self.dismissWork?.cancel()
            self.dismissWork = nil

            let cleanTitle = cleanDisplayText(title, limit: 80)
            let cleanSub = subtitle.map { cleanDisplayText($0, limit: 180) }.flatMap { $0.isEmpty ? nil : $0 }
            let panelWidth: CGFloat = 310
            let padX: CGFloat = 13
            let padY: CGFloat = 10
            let iconSize: CGFloat = 18
            let gapX: CGFloat = 10
            let textWidth = panelWidth - padX * 2 - iconSize - gapX

            let titleField = NSTextField(wrappingLabelWithString: cleanTitle)
            titleField.font = NSFont.systemFont(ofSize: 12.5, weight: .semibold)
            titleField.textColor = .labelColor
            titleField.maximumNumberOfLines = 2
            titleField.lineBreakMode = .byTruncatingTail
            let titleSize = titleField.sizeThatFits(NSSize(width: textWidth, height: 40))

            var subField: NSTextField?
            var subHeight: CGFloat = 0
            if let sub = cleanSub {
                let sf = NSTextField(wrappingLabelWithString: sub)
                sf.font = NSFont.systemFont(ofSize: 11.5, weight: .regular)
                sf.textColor = .secondaryLabelColor
                sf.maximumNumberOfLines = 2
                sf.lineBreakMode = .byTruncatingTail
                subHeight = sf.sizeThatFits(NSSize(width: textWidth, height: 38)).height
                subField = sf
            }

            let textTotalH = titleSize.height + (subHeight > 0 ? (3 + subHeight) : 0)
            let contentH = max(iconSize, textTotalH)
            let panelHeight = ceil(contentH + padY * 2)

            let fx = NSVisualEffectView(frame: NSRect(x: 0, y: 0, width: panelWidth, height: panelHeight))
            fx.material = .hudWindow
            fx.blendingMode = .behindWindow
            fx.state = .active
            fx.wantsLayer = true
            fx.layer?.cornerRadius = 13
            fx.layer?.cornerCurve = .continuous
            fx.layer?.masksToBounds = true
            fx.layer?.borderWidth = 0.5
            fx.layer?.borderColor = NSColor.separatorColor.withAlphaComponent(0.35).cgColor

            let iconY = floor((panelHeight - iconSize) / 2)
            if style == .loading {
                let spinner = NSProgressIndicator(frame: NSRect(x: padX, y: iconY, width: iconSize, height: iconSize))
                spinner.style = .spinning
                spinner.controlSize = .small
                spinner.startAnimation(nil)
                fx.addSubview(spinner)
            } else {
                let symName: String
                let tint: NSColor
                switch style {
                case .success:
                    symName = "checkmark.circle.fill"
                    tint = .systemGreen
                case .warning:
                    symName = "exclamationmark.triangle.fill"
                    tint = .systemOrange
                case .error:
                    symName = "xmark.circle.fill"
                    tint = .systemRed
                default:
                    symName = "terminal.fill"
                    tint = .labelColor
                }
                let iv = NSImageView(frame: NSRect(x: padX, y: iconY, width: iconSize, height: iconSize))
                iv.imageScaling = .scaleProportionallyDown
                if let base = NSImage(systemSymbolName: symName, accessibilityDescription: nil) {
                    let palette: [NSColor] = (symName.hasSuffix(".fill") && tint != .labelColor) ? [.white, tint] : [tint]
                    let cfg = NSImage.SymbolConfiguration(pointSize: 15, weight: .medium)
                        .applying(NSImage.SymbolConfiguration(paletteColors: palette))
                    iv.image = base.withSymbolConfiguration(cfg) ?? base
                }
                fx.addSubview(iv)
            }

            let textX = padX + iconSize + gapX
            let topTextY = floor((panelHeight - textTotalH) / 2)
            if let sf = subField {
                sf.frame = NSRect(x: textX, y: topTextY, width: textWidth, height: ceil(subHeight))
                fx.addSubview(sf)
                titleField.frame = NSRect(x: textX, y: topTextY + ceil(subHeight) + 3, width: textWidth, height: ceil(titleSize.height))
                fx.addSubview(titleField)
            } else {
                titleField.frame = NSRect(x: textX, y: topTextY, width: textWidth, height: ceil(titleSize.height))
                fx.addSubview(titleField)
            }

            let origin = self.computeOrigin(size: NSSize(width: panelWidth, height: panelHeight), anchorButton: anchorButton)
            let frame = NSRect(origin: origin, size: NSSize(width: panelWidth, height: panelHeight))

            let p: FrontierHUDPanel
            if let existing = self.panel {
                p = existing
                p.setFrame(frame, display: false)
            } else {
                p = FrontierHUDPanel(
                    contentRect: frame,
                    styleMask: [.borderless, .nonactivatingPanel],
                    backing: .buffered,
                    defer: false
                )
                p.isFloatingPanel = true
                p.level = .statusBar
                p.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle, .stationary]
                p.isOpaque = false
                p.backgroundColor = .clear
                p.hasShadow = true
                p.hidesOnDeactivate = false
                p.onClickDismiss = { [weak self] in self?.dismiss() }
                self.panel = p
            }

            p.contentView = fx
            p.alphaValue = 0
            p.orderFrontRegardless()
            NSAnimationContext.runAnimationGroup { ctx in
                ctx.duration = 0.14
                p.animator().alphaValue = 1.0
            }

            if style != .loading {
                let ttl = duration ?? ((style == .error || style == .warning) ? 4.2 : 2.8)
                let work = DispatchWorkItem { [weak self] in self?.dismiss(expectedGeneration: gen) }
                self.dismissWork = work
                DispatchQueue.main.asyncAfter(deadline: .now() + ttl, execute: work)
            }
        }
    }

    func dismiss(expectedGeneration: UInt64? = nil) {
        DispatchQueue.main.async {
            if let expected = expectedGeneration, expected != self.generation {
                return
            }
            let closingGen = self.generation
            self.dismissWork?.cancel()
            self.dismissWork = nil
            guard let p = self.panel else { return }
            NSAnimationContext.runAnimationGroup({ ctx in
                ctx.duration = 0.16
                p.animator().alphaValue = 0.0
            }, completionHandler: {
                if self.generation == closingGen && p.alphaValue <= 0.01 {
                    p.orderOut(nil)
                }
            })
        }
    }

    private func computeOrigin(size: NSSize, anchorButton: NSStatusBarButton?) -> NSPoint {
        if let btn = anchorButton, let win = btn.window {
            let btnFrame = win.frame
            let screen = win.screen ?? NSScreen.main
            let vis = screen?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
            var x = round(btnFrame.midX - size.width / 2)
            x = max(vis.minX + 10, min(x, vis.maxX - size.width - 10))
            let y = round(btnFrame.minY - size.height - 6)
            return NSPoint(x: x, y: max(vis.minY + 10, y))
        }
        let vis = NSScreen.main?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        return NSPoint(x: vis.maxX - size.width - 14, y: vis.maxY - size.height - 10)
    }
}

// MARK: - Drag-and-Drop Overlay on Menu Bar Button

class StatusDropOverlayView: NSView {
    var onURLsDropped: (([URL]) -> Void)?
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
        onURLsDropped?(urls.filter { $0.isFileURL })
        return true
    }
}

// MARK: - Instant QR Phone Preview Popover (opens immediately with spinner, morphs copy button inline)

class QRPreviewViewController: NSViewController {
    let port: Int
    let lanIP: String
    let urlString: String
    var onCopy: ((String) -> Void)?
    var onClose: (() -> Void)?

    private var spinner: NSProgressIndicator!
    private var statusLabel: NSTextField!
    private var qrCard: NSView!
    private var qrView: NSImageView!
    private var urlField: NSTextField!
    private var noteField: NSTextField!
    private var copyBtn: NSButton!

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

        // Loading state visible within <16ms while LAN tunnel binds
        spinner = NSProgressIndicator(frame: NSRect(x: 120, y: 186, width: 28, height: 28))
        spinner.style = .spinning
        spinner.controlSize = .regular
        spinner.startAnimation(nil)
        root.addSubview(spinner)

        statusLabel = NSTextField(wrappingLabelWithString: tr("Открываю Wi-Fi туннель…", "Opening Wi-Fi tunnel…"))
        statusLabel.font = NSFont.systemFont(ofSize: 12)
        statusLabel.textColor = .secondaryLabelColor
        statusLabel.alignment = .center
        statusLabel.frame = NSRect(x: 20, y: 132, width: 228, height: 42)
        root.addSubview(statusLabel)

        // White quiet-zone card so phones scan cleanly in macOS Dark Mode
        qrCard = NSView(frame: NSRect(x: 34, y: 84, width: 200, height: 200))
        qrCard.wantsLayer = true
        qrCard.layer?.backgroundColor = NSColor.white.cgColor
        qrCard.layer?.cornerRadius = 10
        qrCard.isHidden = true
        root.addSubview(qrCard)

        qrView = NSImageView(frame: NSRect(x: 10, y: 10, width: 180, height: 180))
        qrView.imageScaling = .scaleProportionallyUpOrDown
        qrCard.addSubview(qrView)

        urlField = NSTextField(labelWithString: urlString)
        urlField.font = NSFont.monospacedSystemFont(ofSize: 11.5, weight: .medium)
        urlField.alignment = .center
        urlField.isSelectable = true
        urlField.frame = NSRect(x: 12, y: 58, width: 244, height: 18)
        urlField.isHidden = true
        root.addSubview(urlField)

        noteField = NSTextField(labelWithString: tr("Только ваш Wi-Fi · закроется с окном", "Local Wi-Fi only · stops when closed"))
        noteField.font = NSFont.systemFont(ofSize: 10.5)
        noteField.textColor = .secondaryLabelColor
        noteField.alignment = .center
        noteField.frame = NSRect(x: 12, y: 40, width: 244, height: 15)
        noteField.isHidden = true
        root.addSubview(noteField)

        copyBtn = NSButton(title: tr("Скопировать URL", "Copy URL"), target: self, action: #selector(handleCopy))
        copyBtn.bezelStyle = .rounded
        copyBtn.frame = NSRect(x: 18, y: 10, width: 126, height: 24)
        copyBtn.isEnabled = false
        root.addSubview(copyBtn)

        let closeBtn = NSButton(title: tr("Закрыть", "Done"), target: self, action: #selector(handleClose))
        closeBtn.bezelStyle = .rounded
        closeBtn.keyEquivalent = "\u{1b}"
        closeBtn.frame = NSRect(x: 152, y: 10, width: 98, height: 24)
        root.addSubview(closeBtn)

        self.view = root
    }

    func showReady() {
        spinner.stopAnimation(nil)
        spinner.isHidden = true
        statusLabel.isHidden = true
        qrView.image = makeQRCodeImage(from: urlString, size: 180)
        qrCard.isHidden = false
        urlField.isHidden = false
        noteField.isHidden = false
        copyBtn.isEnabled = true
    }

    func showError(_ message: String) {
        spinner.stopAnimation(nil)
        spinner.isHidden = true
        qrCard.isHidden = true
        urlField.isHidden = true
        noteField.isHidden = true
        copyBtn.isEnabled = false
        statusLabel.isHidden = false
        statusLabel.textColor = .systemRed
        statusLabel.stringValue = message
    }

    @objc func handleCopy() {
        onCopy?(urlString)
        let original = tr("Скопировать URL", "Copy URL")
        copyBtn.title = tr("✓ Скопировано", "✓ Copied")
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
            self?.copyBtn.title = original
        }
    }

    @objc func handleClose() {
        onClose?()
    }
}

// MARK: - AppDelegate

class AppDelegate: NSObject, NSApplicationDelegate, NSPopoverDelegate, NSMenuDelegate {
    var statusItem: NSStatusItem!
    var mainMenu: NSMenu!
    let hud = FrontierHUDController()
    var uiTimer: Timer?
    var pasteStateTimer: Timer?
    var recTimer: Timer?
    var latest: FrontierStatus?
    var isProbing = false
    var isSmartPasting = false

    // Inline status bar activity badge
    var transientBadge: (symbol: String, text: String, tint: NSColor?)?
    var badgeResetWork: DispatchWorkItem?

    // Local-only pasteboard classification cache (zero background uploads!)
    var lastChangeCount: Int = -1
    var cachedPasteboardKind: PasteboardContentKind = .other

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

    // Zero-TCC Carbon hotkeys:
    //   id 2 = Ctrl+Option+D (voice dictation, always armed)
    //   id 3 = Cmd+V (dynamically armed ONLY while target terminal is frontmost + image on pasteboard + online)
    var hotKeyEventHandler: EventHandlerRef?
    var dictateHotKeyRef: EventHotKeyRef?
    var cmdVHotKeyRef: EventHotKeyRef?

    // Managed in-app QR phone preview popover + LAN ssh -L tunnel
    var qrPopover: NSPopover?
    var qrTunnelProcess: Process?

    // Local HUD Unix socket (`~/.frontier/ui.sock`, 0600)
    var uiServerFd: Int32 = -1
    let uiSockQueue = DispatchQueue(label: "com.frontier.uisock", qos: .utility)

    func applicationDidFinishLaunching(_ notification: Notification) {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        mainMenu = NSMenu()
        mainMenu.delegate = self
        statusItem.menu = mainMenu
        latest = loadCachedStatus(maxAgeSec: 60)
        updateStatusBarAppearance()

        if let btn = statusItem.button {
            let dropView = StatusDropOverlayView(frame: btn.bounds)
            dropView.autoresizingMask = [.width, .height]
            dropView.highlightButton = btn
            dropView.onURLsDropped = { [weak self] urls in
                self?.handleDroppedURLs(urls)
            }
            btn.addSubview(dropView)
        }

        setupWakeAndNetworkHealing()
        setupFrontmostAppObserver()
        startUISocketServer()

        gHotKeyDelegate = self
        installHotKeyHandler()
        refreshUI()

        uiTimer = Timer.scheduledTimer(withTimeInterval: 4.0, repeats: true) { [weak self] _ in
            self?.refreshUI()
        }

        // Local-only 150ms pasteboard kind classifier to dynamically arm/disarm native Cmd+V
        pasteStateTimer = Timer.scheduledTimer(withTimeInterval: 0.15, repeats: true) { [weak self] _ in
            self?.updateDynamicCmdVHotkey()
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        stopQrTunnel()
        unregisterAllHotKeys()
        stopUISocketServer()
        pathMonitor.cancel()
    }

    // MARK: - Local HUD Socket (`~/.frontier/ui.sock`)

    func startUISocketServer() {
        uiSockQueue.async { [weak self] in
            guard let self = self else { return }
            try? FileManager.default.createDirectory(atPath: FRONTIER_DIR, withIntermediateDirectories: true)
            unlink(UI_SOCK_PATH)

            let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
            guard fd >= 0 else { return }

            var addr = sockaddr_un()
            addr.sun_family = sa_family_t(AF_UNIX)
            let pathBytes = Array(UI_SOCK_PATH.utf8CString)
            let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
            guard pathBytes.count <= maxLen else {
                Darwin.close(fd)
                return
            }
            withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: maxLen) { dst in
                    for (i, b) in pathBytes.enumerated() {
                        dst[i] = b
                    }
                }
            }
            let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
            let bindRc = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.bind(fd, sa, addrLen)
                }
            }
            guard bindRc == 0 else {
                Darwin.close(fd)
                return
            }
            chmod(UI_SOCK_PATH, 0o600)
            guard Darwin.listen(fd, 8) == 0 else {
                Darwin.close(fd)
                unlink(UI_SOCK_PATH)
                return
            }
            self.uiServerFd = fd

            while true {
                let cfd = Darwin.accept(fd, nil, nil)
                if cfd < 0 {
                    if errno == EINTR { continue }
                    break
                }
                var tv = timeval(tv_sec: 1, tv_usec: 0)
                setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                var data = Data()
                var buf = [UInt8](repeating: 0, count: 1024)
                while data.count < 4096 {
                    let n = Darwin.read(cfd, &buf, buf.count)
                    if n <= 0 { break }
                    data.append(contentsOf: buf[0..<n])
                    if buf[0..<n].contains(10) { break }
                }
                Darwin.close(cfd)

                if let msg = try? JSONDecoder().decode(UISockMessage.self, from: data),
                   let rawTitle = msg.title, !rawTitle.isEmpty {
                    let style = HUDStyle(rawValue: (msg.style ?? "info").lowercased()) ?? .info
                    DispatchQueue.main.async {
                        self.showHUD(style, rawTitle, msg.subtitle)
                        if let badge = msg.badge, !badge.isEmpty {
                            self.flashBadge("checkmark.circle.fill", text: " \(badge)", tint: .systemGreen, clearAfter: 1.8)
                        }
                    }
                }
            }
        }
    }

    func stopUISocketServer() {
        if uiServerFd >= 0 {
            Darwin.close(uiServerFd)
            uiServerFd = -1
        }
        unlink(UI_SOCK_PATH)
    }

    // MARK: - HUD & Inline Status Bar Feedback

    func showHUD(_ style: HUDStyle, _ title: String, _ subtitle: String? = nil, duration: TimeInterval? = nil) {
        hud.show(style: style, title: title, subtitle: subtitle, anchorButton: statusItem?.button, duration: duration)
    }

    func setTransientBadge(_ symbol: String, text: String, tint: NSColor? = nil) {
        DispatchQueue.main.async {
            self.badgeResetWork?.cancel()
            self.badgeResetWork = nil
            self.transientBadge = (symbol, text, tint)
            self.updateStatusBarAppearance()
        }
    }

    func flashBadge(_ symbol: String, text: String, tint: NSColor? = nil, clearAfter: TimeInterval = 1.8) {
        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }
            self.badgeResetWork?.cancel()
            self.transientBadge = (symbol, text, tint)
            self.updateStatusBarAppearance()
            let work = DispatchWorkItem { [weak self] in
                self?.transientBadge = nil
                self?.updateStatusBarAppearance()
            }
            self.badgeResetWork = work
            DispatchQueue.main.asyncAfter(deadline: .now() + clearAfter, execute: work)
        }
    }

    func clearTransientBadge() {
        DispatchQueue.main.async {
            self.badgeResetWork?.cancel()
            self.badgeResetWork = nil
            self.transientBadge = nil
            self.updateStatusBarAppearance()
        }
    }

    // MARK: - Wake, Roaming & Active App Observers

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

    func setupFrontmostAppObserver() {
        NSWorkspace.shared.notificationCenter.addObserver(
            self,
            selector: #selector(handleFrontmostAppChanged),
            name: NSWorkspace.didActivateApplicationNotification,
            object: nil
        )
    }

    @objc func handleFrontmostAppChanged() {
        updateDynamicCmdVHotkey()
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

    // MARK: - Zero-TCC Dynamic Cmd+V & Voice Dictation Hotkeys

    func installHotKeyHandler() {
        unregisterAllHotKeys()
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
        let dictID = EventHotKeyID(signature: sig, id: 2)
        RegisterEventHotKey(
            UInt32(kVK_ANSI_D),
            UInt32(controlKey | optionKey),
            dictID,
            GetApplicationEventTarget(),
            0,
            &dictateHotKeyRef
        )
        updateDynamicCmdVHotkey()
    }

    func unregisterAllHotKeys() {
        disarmCmdVHotkey()
        if let ref = dictateHotKeyRef {
            UnregisterEventHotKey(ref)
            dictateHotKeyRef = nil
        }
        if let handler = hotKeyEventHandler {
            RemoveEventHandler(handler)
            hotKeyEventHandler = nil
        }
    }

    func classifyLocalPasteboard() -> PasteboardContentKind {
        let pb = NSPasteboard.general
        let current = pb.changeCount
        if current == lastChangeCount {
            return cachedPasteboardKind
        }
        lastChangeCount = current
        let types = pb.types ?? []
        let sensitiveTypes: Set<NSPasteboard.PasteboardType> = [
            NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"),
            NSPasteboard.PasteboardType("org.nspasteboard.TransientType"),
            NSPasteboard.PasteboardType("org.nspasteboard.AutoGeneratedType"),
        ]
        if types.contains(where: { sensitiveTypes.contains($0) }) {
            cachedPasteboardKind = .other
            return .other
        }
        if types.contains(.fileURL) {
            cachedPasteboardKind = .files
            return .files
        }
        if let imgIdx = types.firstIndex(where: { $0 == .png || $0 == .tiff }) {
            if let strIdx = types.firstIndex(of: .string), strIdx < imgIdx {
                cachedPasteboardKind = .other
            } else {
                cachedPasteboardKind = .image
            }
            return cachedPasteboardKind
        }
        cachedPasteboardKind = .other
        return .other
    }

    func isTargetTerminalFrontmost() -> Bool {
        guard let bid = NSWorkspace.shared.frontmostApplication?.bundleIdentifier else {
            return false
        }
        switch bid {
        case "com.apple.Terminal", "com.mitchellh.ghostty", "com.googlecode.iterm2":
            return true
        case "com.github.wez.wezterm":
            return !wezTermHasFrontierConfig()
        default:
            return false
        }
    }

    func hasAttachedRemoteSession() -> Bool {
        guard let st = latest, st.online else { return false }
        if let clients = st.tmuxClientsCount {
            return clients > 0
        }
        return !(st.tmuxSessions?.isEmpty ?? true)
    }

    func statusLocSuffix() -> String {
        guard let loc = latest?.targetLoc, !loc.isEmpty else { return "" }
        return " \(loc)"
    }

    func updateDynamicCmdVHotkey() {
        let kind = classifyLocalPasteboard()
        let shouldArm = isTargetTerminalFrontmost()
            && kind == .image
            && hasAttachedRemoteSession()
        if shouldArm {
            armCmdVHotkey()
        } else {
            disarmCmdVHotkey()
        }
    }

    func armCmdVHotkey() {
        guard cmdVHotKeyRef == nil, hotKeyEventHandler != nil else { return }
        let sig: OSType = 0x46524E54 // 'FRNT'
        let cmdVID = EventHotKeyID(signature: sig, id: 3)
        RegisterEventHotKey(
            UInt32(kVK_ANSI_V),
            UInt32(cmdKey),
            cmdVID,
            GetApplicationEventTarget(),
            0,
            &cmdVHotKeyRef
        )
    }

    func disarmCmdVHotkey() {
        if let ref = cmdVHotKeyRef {
            UnregisterEventHotKey(ref)
            cmdVHotKeyRef = nil
        }
    }

    func handleDynamicCmdV() {
        let kind = classifyLocalPasteboard()
        guard kind == .image, isTargetTerminalFrontmost(), hasAttachedRemoteSession() else {
            disarmCmdVHotkey()
            return
        }
        guard !isSmartPasting else { return }
        isSmartPasting = true
        setTransientBadge("arrow.triangle.2.circlepath", text: statusLocSuffix())

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let (rc, out) = runProcess(resolveHelper("cc-smart-paste"), args: [], timeoutSec: 25.0)
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.isSmartPasting = false
                if rc == 0 {
                    self.flashBadge("checkmark.circle.fill", text: self.statusLocSuffix(), tint: .systemGreen)
                    if out.hasPrefix("IMAGE_PASTED") {
                        self.showHUD(.success, tr("Скриншот вставлен", "Screenshot pasted"))
                    } else if out.hasPrefix("FILES_PASTED:") {
                        self.showHUD(.success, tr("Файл вставлен", "File pasted"))
                    }
                } else {
                    self.clearTransientBadge()
                    self.showHUD(.warning, tr("Нет активного окна Claude Code", "No active Claude Code window"))
                }
            }
        }
    }

    // MARK: - Status Bar Appearance

    func symbolImage(_ name: String, tinted: NSColor? = nil) -> NSImage? {
        guard let base = NSImage(systemSymbolName: name, accessibilityDescription: "Frontier") else {
            return nil
        }
        if let color = tinted {
            let palette: [NSColor] = name.hasSuffix(".fill") ? [.white, color] : [color]
            let cfg = NSImage.SymbolConfiguration(pointSize: 13, weight: .medium)
                .applying(NSImage.SymbolConfiguration(paletteColors: palette))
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
        guard let btn = statusItem?.button else { return }
        btn.imagePosition = .imageLeading
        if let start = recordingStart {
            let secs = max(0, Int(Date().timeIntervalSince(start)))
            btn.image = symbolImage("waveform.circle.fill", tinted: .systemRed)
            btn.title = String(format: " %d:%02d", secs / 60, secs % 60)
            let label = tr("Frontier: запись голоса", "Frontier: recording voice")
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
        if let badge = transientBadge {
            btn.image = symbolImage(badge.symbol, tinted: badge.tint)
            btn.title = badge.text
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
                btn.image = symbolImage("exclamationmark.triangle.fill", tinted: .systemOrange)
                btn.title = " \(st.targetLoc)"
                let label = tr("Frontier: проверьте IP сервера", "Frontier: check server IP")
                btn.toolTip = label
                btn.setAccessibilityLabel(label)
            } else {
                btn.image = symbolImage("bolt.slash")
                btn.title = " \(st.targetLoc)"
                let label = tr("Frontier: сервер недоступен", "Frontier: server unreachable")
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
            self.updateStatusBarAppearance()
            self.updateDynamicCmdVHotkey()
            return
        }
        guard !isProbing else { return }
        isProbing = true
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let st = loadOrProbeStatus()
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.isProbing = false
                self.latest = st
                self.updateStatusBarAppearance()
                self.updateDynamicCmdVHotkey()
            }
        }
    }

    // MARK: - Drag-and-Drop onto Menu Bar Icon (Files & Folders)

    func handleDroppedURLs(_ urls: [URL]) {
        var dirs: [URL] = []
        var files: [URL] = []
        for u in urls {
            var isDir: ObjCBool = false
            guard FileManager.default.fileExists(atPath: u.path, isDirectory: &isDir) else { continue }
            if isDir.boolValue {
                dirs.append(u)
            } else {
                files.append(u)
            }
        }

        if !dirs.isEmpty {
            let folder = dirs[0]
            let folderName = folder.lastPathComponent
            setTransientBadge("arrow.triangle.2.circlepath", text: " …")
            showHUD(.loading, tr("Подключаю папку «\(folderName)»…", "Syncing folder “\(folderName)”…"))
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                let (rc, out) = runProcess(resolveHelper("frontier"), args: ["sync", "add", folder.path], timeoutSec: 40.0)
                DispatchQueue.main.async {
                    guard let self = self else { return }
                    if rc == 0 {
                        self.flashBadge("checkmark.circle.fill", text: self.statusLocSuffix(), tint: .systemGreen)
                        self.showHUD(.success, tr("Папка «\(folderName)» подключена", "Folder “\(folderName)” synced"))
                        self.manualRefresh()
                    } else {
                        self.clearTransientBadge()
                        let errLine = out.split(separator: "\n").last.map(String.init) ?? tr("Ошибка синхронизации", "Sync failed")
                        self.showHUD(.error, tr("Не удалось подключить папку", "Could not sync folder"), errLine)
                    }
                }
            }
            if files.isEmpty { return }
        }

        guard !files.isEmpty else { return }
        setTransientBadge("arrow.triangle.2.circlepath", text: " …")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var uploaded = 0
            var lastName = ""
            for u in files {
                let (rc, out) = runProcess(resolveHelper("cc-push-drop-file"), args: ["--paste", "--", u.path], timeoutSec: 30.0)
                if rc == 0 && !out.isEmpty {
                    uploaded += 1
                    lastName = u.lastPathComponent
                }
            }
            DispatchQueue.main.async {
                guard let self = self else { return }
                if uploaded > 0 {
                    self.flashBadge("checkmark.circle.fill", text: self.statusLocSuffix(), tint: .systemGreen)
                    let title = uploaded == 1
                        ? tr("Файл отправлен на сервер", "File uploaded to server")
                        : tr("Файлы отправлены на сервер (\(uploaded))", "Files uploaded to server (\(uploaded))")
                    self.showHUD(.success, title, uploaded == 1 ? lastName : nil)
                } else {
                    self.clearTransientBadge()
                    self.showHUD(.error, tr("Не удалось отправить файл на сервер", "Could not upload file to server"))
                }
            }
        }
    }

    // MARK: - Dynamic Lean Native Menu (`menuNeedsUpdate`)

    func menuNeedsUpdate(_ menu: NSMenu) {
        guard menu === mainMenu else { return }
        menu.removeAllItems()

        let st = loadCachedStatus(maxAgeSec: 60) ?? latest
        latest = st
        updateStatusBarAppearance()

        // 1. Truthful 2-line status header
        if let st = st {
            let rttText = st.rttMs.map { "\($0) \(tr("мс", "ms"))" } ?? "—"
            let line1 = st.online
                ? "\(st.targetLoc) · \(st.targetIp) · \(rttText)"
                : "\(tr("Сервер недоступен", "Server unreachable")) · \(st.targetIp)"
            addDisabled(menu, line1)

            if !st.online {
                addDisabled(menu, tr("Нажмите Переподключить или проверьте сеть", "Click Reconnect or check network"))
            } else if !st.hygieneOk {
                addDisabled(menu, tr("Проверьте IP сервера", "Check server IP"))
            } else if !st.quarantineActive {
                addDisabled(menu, tr("Активны локальные плагины Claude", "Local Claude plugins active"))
                menu.addItem(makeItem(tr("Изолировать локальные плагины Claude", "Pause Local Claude Plugins"), action: #selector(toggleMacQuarantine)))
            } else {
                addDisabled(menu, "\(tr("Один IP", "Single IP")) · \(localizeSyncStatus(st.mutagenStatus))")
            }
        } else {
            addDisabled(menu, tr("Подключение к серверу…", "Connecting to server…"))
        }

        menu.addItem(NSMenuItem.separator())

        // Active recording stop banner
        if recordingStart != nil {
            menu.addItem(makeItem(tr("Остановить запись и вставить", "Stop Recording & Paste"), action: #selector(toggleVoiceDictation)))
            menu.addItem(NSMenuItem.separator())
        }

        // 2. Primary Launcher (truthful to Claude login state + Option-alternate Mosh)
        if let st = st, st.online, st.claudeLoggedIn == false {
            menu.addItem(makeItem(tr("Войти в Claude Code…", "Sign in to Claude Code…"), action: #selector(openLoginInTerminal)))
            menu.addItem(makeItem(tr("Открыть терминал сервера", "Open Server Terminal"), action: #selector(openPrimaryTerminal)))
            let moshAlt = makeItem(tr("Открыть через Mosh", "Open via Mosh"), action: #selector(openMoshTerminal))
            moshAlt.isAlternate = true
            moshAlt.keyEquivalentModifierMask = [.option]
            menu.addItem(moshAlt)
        } else {
            menu.addItem(makeItem(tr("Открыть Claude Code", "Open Claude Code"), action: #selector(openPrimaryTerminal)))
            let moshAlt = makeItem(tr("Открыть через Mosh", "Open via Mosh"), action: #selector(openMoshTerminal))
            moshAlt.isAlternate = true
            moshAlt.keyEquivalentModifierMask = [.option]
            menu.addItem(moshAlt)
        }

        // 3. Projects submenu (zero Desktop TCC via --project <slug>, AppTranslocation-safe IDE)
        let projects = loadProjects()
        let projMenu = NSMenu()
        let hasVSCode = hasVSCodeInstalled()
        let hasCursor = hasCursorInstalled()
        for proj in projects {
            let sub = NSMenu()

            let tItem = makeItem(tr("Открыть в терминале", "Open in Terminal"), action: #selector(openProjectTerminal(_:)))
            tItem.representedObject = proj.name
            sub.addItem(tItem)

            let mItem = makeItem(tr("Открыть через Mosh", "Open via Mosh"), action: #selector(openProjectMosh(_:)))
            mItem.representedObject = proj.name
            mItem.isAlternate = true
            mItem.keyEquivalentModifierMask = [.option]
            sub.addItem(mItem)

            if hasVSCode {
                let vItem = makeItem(tr("Открыть в VS Code", "Open in VS Code"), action: #selector(openProjectVSCode(_:)))
                vItem.representedObject = proj.remote
                sub.addItem(vItem)
            }

            if hasCursor {
                let cItem = makeItem(tr("Открыть в Cursor", "Open in Cursor"), action: #selector(openProjectCursor(_:)))
                cItem.representedObject = proj.remote
                sub.addItem(cItem)
            }

            let fItem = makeItem(tr("Показать в Finder", "Show in Finder"), action: #selector(openProjectFinder(_:)))
            fItem.representedObject = proj.local
            sub.addItem(fItem)

            sub.addItem(NSMenuItem.separator())
            let rmItem = makeItem(tr("Отключить синхронизацию…", "Stop Syncing…"), action: #selector(removeProjectSync(_:)))
            rmItem.representedObject = proj.name
            sub.addItem(rmItem)

            let pItem = NSMenuItem(title: proj.name, action: nil, keyEquivalent: "")
            pItem.submenu = sub
            projMenu.addItem(pItem)
        }
        if !projects.isEmpty {
            projMenu.addItem(NSMenuItem.separator())
        }
        projMenu.addItem(makeItem(tr("Подключить папку…", "Add Folder…"), action: #selector(addProjectFolder)))

        let projTitle = projects.isEmpty
            ? tr("Проекты", "Projects")
            : "\(tr("Проекты", "Projects")) (\(projects.count))"
        let projParent = NSMenuItem(title: projTitle, action: nil, keyEquivalent: "")
        projParent.submenu = projMenu
        menu.addItem(projParent)

        // 4. Mirrored Ports submenu (only when dev ports are listening)
        if let st = st, !st.mirroredPorts.isEmpty {
            let portsMenu = NSMenu()
            for port in st.mirroredPorts {
                let openItem = makeItem(tr("Открыть localhost:\(port)", "Open localhost:\(port)"), action: #selector(openPortOnMac(_:)))
                openItem.tag = port
                portsMenu.addItem(openItem)

                let qrItem = makeItem(tr("На телефоне :\(port) (QR)…", "Phone Preview :\(port) (QR)…"), action: #selector(showPortQRPopover(_:)))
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

        // 5. Active tmux sessions submenu (when live; strictly validated session names)
        if let st = st, st.online, let rawSessions = st.tmuxSessions {
            let sessions = rawSessions.filter { isValidSessionName($0) }
            if !sessions.isEmpty {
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
        }

        menu.addItem(NSMenuItem.separator())

        // 6. Four focused daily actions (zero junk drawer, zero fake checkboxes)
        let voiceTitle = recordingStart != nil
            ? tr("Остановить запись", "Stop Recording")
            : tr("Голосовой ввод", "Voice Input")
        let voiceItem = makeItem(voiceTitle, action: #selector(toggleVoiceDictation))
        voiceItem.keyEquivalent = "d"
        voiceItem.keyEquivalentModifierMask = [.control, .option]
        menu.addItem(voiceItem)

        menu.addItem(makeItem(tr("Открыть claude.ai", "Open claude.ai"), action: #selector(openAuthBrowser)))

        let qItem = makeItem(tr("Локальные плагины на паузе", "Local Plugins Paused"), action: #selector(toggleMacQuarantine))
        qItem.state = (st?.quarantineActive ?? false) ? .on : .off
        menu.addItem(qItem)

        menu.addItem(makeItem(tr("Переподключить", "Reconnect"), action: #selector(forceReconnect)))

        menu.addItem(NSMenuItem.separator())

        // 7. Quit + Option-alternate Stop Services & Quit
        let quitItem = makeItem(tr("Выйти", "Quit Frontier"), action: #selector(quitApp))
        quitItem.keyEquivalent = "q"
        quitItem.keyEquivalentModifierMask = [.command]
        menu.addItem(quitItem)

        let stopQuitItem = makeItem(tr("Остановить службы и выйти", "Stop Services & Quit"), action: #selector(stopServicesAndQuit))
        stopQuitItem.keyEquivalent = "q"
        stopQuitItem.keyEquivalentModifierMask = [.command, .option]
        stopQuitItem.isAlternate = true
        menu.addItem(stopQuitItem)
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

    // MARK: - QR Phone Preview

    func stopQrTunnel() {
        guard let proc = qrTunnelProcess else { return }
        qrTunnelProcess = nil
        if proc.isRunning {
            proc.terminate()
        }
        DispatchQueue.global(qos: .utility).async {
            let deadline = Date().addingTimeInterval(0.3)
            while proc.isRunning && Date() < deadline {
                Thread.sleep(forTimeInterval: 0.03)
            }
            if proc.isRunning {
                kill(proc.processIdentifier, SIGKILL)
            }
            proc.waitUntilExit()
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
            showHUD(.warning, tr("Нет локального Wi-Fi IP", "No local Wi-Fi IP found"))
            return
        }

        stopQrTunnel()
        qrPopover?.performClose(nil)

        // Show popover IMMEDIATELY (<16ms) with loading spinner
        let vc = QRPreviewViewController(port: port, lanIP: lanIP)
        vc.onCopy = { [weak self] urlStr in
            let pb = NSPasteboard.general
            pb.clearContents()
            pb.setString(urlStr, forType: .string)
            self?.lastChangeCount = pb.changeCount
            self?.cachedPasteboardKind = .other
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
            sshAlias(),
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
            vc.showError(tr("Не удалось запустить Wi-Fi туннель", "Could not start Wi-Fi tunnel"))
            return
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var bound = false
            let deadline = Date().addingTimeInterval(3.5)
            while p.isRunning && Date() < deadline {
                var sin = sockaddr_in()
                sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                sin.sin_family = sa_family_t(AF_INET)
                sin.sin_port = UInt16(port).bigEndian
                if inet_pton(AF_INET, lanIP, &sin.sin_addr) == 1 {
                    let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
                    if fd >= 0 {
                        let rc = withUnsafePointer(to: &sin) { ptr in
                            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                                Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                            }
                        }
                        Darwin.close(fd)
                        if rc == 0 {
                            bound = true
                            break
                        }
                    }
                }
                Thread.sleep(forTimeInterval: 0.08)
            }
            DispatchQueue.main.async {
                guard let self = self, self.qrTunnelProcess === p else { return }
                if p.isRunning && bound {
                    vc.showReady()
                } else {
                    self.stopQrTunnel()
                    vc.showError(tr("Порт :\(port) недоступен или сервер не в сети", "Port :\(port) unavailable or server offline"))
                }
            }
        }
    }

    // MARK: - Actions

    @objc func addProjectFolder() {
        NSApp.activate(ignoringOtherApps: true)
        let panel = NSOpenPanel()
        panel.title = tr("Выберите папку проекта для синхронизации", "Choose a Project Folder to Sync")
        panel.prompt = tr("Подключить", "Sync Folder")
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = true

        guard panel.runModal() == .OK, let folderURL = panel.url else { return }
        let folderPath = folderURL.path
        let folderName = folderURL.lastPathComponent

        setTransientBadge("arrow.triangle.2.circlepath", text: " …")
        showHUD(.loading, tr("Подключаю папку «\(folderName)»…", "Syncing “\(folderName)”…"))

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let (rc, out) = runProcess(resolveHelper("frontier"), args: ["sync", "add", folderPath], timeoutSec: 40.0)
            DispatchQueue.main.async {
                guard let self = self else { return }
                if rc == 0 {
                    self.flashBadge("checkmark.circle.fill", text: self.statusLocSuffix(), tint: .systemGreen)
                    self.showHUD(.success, tr("Папка «\(folderName)» подключена", "Synced “\(folderName)”"))
                    self.manualRefresh()
                } else {
                    self.clearTransientBadge()
                    let errLine = out.split(separator: "\n").last.map(String.init) ?? tr("Ошибка синхронизации", "Sync failed")
                    self.showHUD(.error, tr("Не удалось подключить папку", "Sync failed"), errLine)
                }
            }
        }
    }

    @objc func removeProjectSync(_ sender: NSMenuItem) {
        guard let projName = sender.representedObject as? String, !projName.isEmpty else { return }
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = tr("Отключить синхронизацию «\(projName)»?", "Stop syncing “\(projName)”?")
        alert.informativeText = tr(
            "Файлы останутся и на Mac, и на сервере, но изменения перестанут синхронизироваться.",
            "Files remain on both your Mac and the server, but changes will stop syncing."
        )
        let cancelBtn = alert.addButton(withTitle: tr("Отмена", "Cancel"))
        cancelBtn.keyEquivalent = "\u{1b}"
        alert.addButton(withTitle: tr("Отключить", "Stop Syncing"))

        guard alert.runModal() == .alertSecondButtonReturn else { return }
        setTransientBadge("arrow.triangle.2.circlepath", text: " …")

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let (rc, _) = runProcess(resolveHelper("frontier"), args: ["sync", "rm", projName], timeoutSec: 20.0)
            DispatchQueue.main.async {
                guard let self = self else { return }
                if rc == 0 {
                    self.flashBadge("checkmark.circle.fill", text: self.statusLocSuffix(), tint: .systemGreen)
                    self.showHUD(.success, tr("Синхронизация «\(projName)» отключена", "Stopped syncing “\(projName)”"))
                    self.manualRefresh()
                } else {
                    self.clearTransientBadge()
                    self.showHUD(.error, tr("Не удалось отключить синхронизацию", "Could not stop syncing"), projName)
                }
            }
        }
    }

    @objc func toggleMacQuarantine() {
        let currentlyActive = latest?.quarantineActive ?? false
        let action = currentlyActive ? "off" : "on"
        setTransientBadge("arrow.triangle.2.circlepath", text: " …")
        showHUD(
            .loading,
            currentlyActive
                ? tr("Возвращаю локальные плагины…", "Restoring local plugins…")
                : tr("Ставлю локальные плагины на паузу…", "Pausing local Claude plugins…")
        )

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let (rc, out) = runProcess(resolveHelper("cc-mac-quarantine.sh"), args: [action], timeoutSec: 15.0)
            _ = runProcess("/usr/bin/python3", args: [resolveHelper("cc-port-watcher.py"), "--once"], timeoutSec: 8.0)
            let updated = loadCachedStatus(maxAgeSec: 60)
            DispatchQueue.main.async {
                guard let self = self else { return }
                if let u = updated { self.latest = u }
                self.updateStatusBarAppearance()
                if out.contains("APP_MANAGEMENT_TCC") {
                    self.clearTransientBadge()
                    self.showHUD(
                        .warning,
                        tr("Завершите шаг в терминале", "Finish step in Terminal"),
                        tr("macOS требует права терминала для переноса URL Handler", "macOS requires Terminal to move URL Handler")
                    )
                    DispatchQueue.global(qos: .userInitiated).async {
                        _ = openCommandInTerminal("\(shellQuote(resolveHelper("cc-mac-quarantine.sh"))) \(action)")
                    }
                } else if rc == 0 {
                    self.flashBadge("checkmark.circle.fill", text: self.statusLocSuffix(), tint: .systemGreen)
                    let msg = currentlyActive
                        ? tr("Локальные плагины возвращены", "Local Claude plugins restored")
                        : tr("Локальные плагины на паузе", "Local Claude plugins paused")
                    self.showHUD(.success, msg)
                } else {
                    self.clearTransientBadge()
                    self.showHUD(.error, tr("Не удалось переключить локальные плагины", "Could not toggle local plugins"))
                }
            }
        }
    }

    @objc func toggleVoiceDictation() {
        if audioRecorder != nil {
            stopAndTranscribeDictation()
            return
        }
        guard !isTranscribing else { return }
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
                    self.showHUD(.error, tr("Не удалось начать запись с микрофона", "Could not start recording"))
                    return
                }
                // Pre-warm local Apple Silicon MLX Whisper weights in the background while user speaks
                _ = spawnDetached(resolveHelper("cc-dictate"), args: ["--prewarm"])
                self.audioRecorder = rec
                self.recordingURL = wavURL
                self.recordingStart = Date()
                self.recTimer?.invalidate()
                self.recTimer = Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { [weak self] _ in
                    self?.updateStatusBarAppearance()
                }
                self.updateStatusBarAppearance()
                self.showHUD(.info, tr("Идёт запись голоса…", "Recording voice…"), tr("Нажмите ⌃⌥D ещё раз, чтобы вставить текст", "Press ⌃⌥D again to transcribe and paste"))
            } catch {
                self.showHUD(.error, tr("Ошибка микрофона", "Microphone error"), error.localizedDescription)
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
                        self.showHUD(.warning, tr("Нет доступа к микрофону", "Microphone permission denied"))
                    }
                }
            }
        default:
            showHUD(.warning, tr("Разрешите микрофон для Frontier", "Allow Microphone for Frontier"), tr("Системные настройки → Конфиденциальность → Микрофон", "System Settings → Privacy → Microphone"))
        }
    }

    func stopAndTranscribeDictation() {
        recTimer?.invalidate()
        recTimer = nil
        audioRecorder?.stop()
        audioRecorder = nil
        recordingStart = nil
        guard let wavURL = recordingURL else {
            updateStatusBarAppearance()
            return
        }
        recordingURL = nil
        isTranscribing = true
        updateStatusBarAppearance()
        showHUD(.loading, tr("Распознаю речь…", "Transcribing…"))

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            defer { try? FileManager.default.removeItem(at: wavURL) }
            let (rc, out) = runProcess(resolveHelper("cc-dictate"), args: ["--file", wavURL.path], timeoutSec: 45.0, mergeStderr: false)
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.isTranscribing = false
                if rc == 0 && !out.isEmpty {
                    let preview = out.count > 95 ? String(out.prefix(95)) + "…" : out
                    self.flashBadge("checkmark.circle.fill", text: self.statusLocSuffix(), tint: .systemGreen)
                    self.showHUD(.success, tr("Текст вставлен", "Dictation pasted"), preview)
                } else {
                    self.updateStatusBarAppearance()
                    self.showHUD(.warning, tr("Речь не распознана", "No speech recognized"))
                }
            }
        }
    }

    @objc func openPortOnMac(_ sender: NSMenuItem) {
        let port = sender.tag
        DispatchQueue.global().async { _ = runProcess("/usr/bin/open", args: ["http://127.0.0.1:\(port)"]) }
    }

    @objc func openLoginInTerminal() {
        let cmd = "\(shellQuote(resolveHelper("frontier-shell"))) --login"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if !openCommandInTerminal(cmd) {
                self?.showHUD(.error, tr("Не удалось открыть терминал", "Could not open terminal"))
            }
        }
    }

    @objc func openPrimaryTerminal() {
        let slug = loadProjects().first?.name
        let cmd = slug.map { "\(shellQuote(resolveHelper("frontier-shell"))) --project \(shellQuote($0))" }
            ?? shellQuote(resolveHelper("frontier-shell"))
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if !openCommandInTerminal(cmd) {
                self?.showHUD(.error, tr("Не удалось открыть терминал", "Could not open terminal"))
            }
        }
    }

    @objc func openMoshTerminal() {
        let slug = loadProjects().first?.name
        let cmd = slug.map { "\(shellQuote(resolveHelper("frontier-shell"))) --mosh --project \(shellQuote($0))" }
            ?? "\(shellQuote(resolveHelper("frontier-shell"))) --mosh"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if !openCommandInTerminal(cmd) {
                self?.showHUD(.error, tr("Не удалось открыть терминал", "Could not open terminal"))
            }
        }
    }

    @objc func openTmuxSession(_ sender: NSMenuItem) {
        guard let sessionName = sender.representedObject as? String, isValidSessionName(sessionName) else { return }
        let cmd = "\(shellQuote(resolveHelper("frontier-shell"))) -- \(shellQuote(sessionName))"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if !openCommandInTerminal(cmd) {
                self?.showHUD(.error, tr("Не удалось открыть терминал", "Could not open terminal"))
            }
        }
    }

    @objc func openProjectTerminal(_ sender: NSMenuItem) {
        guard let slug = sender.representedObject as? String, !slug.isEmpty else { return }
        let cmd = "\(shellQuote(resolveHelper("frontier-shell"))) --project \(shellQuote(slug))"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if !openCommandInTerminal(cmd) {
                self?.showHUD(.error, tr("Не удалось открыть терминал", "Could not open terminal"))
            }
        }
    }

    @objc func openProjectMosh(_ sender: NSMenuItem) {
        guard let slug = sender.representedObject as? String, !slug.isEmpty else { return }
        let cmd = "\(shellQuote(resolveHelper("frontier-shell"))) --mosh --project \(shellQuote(slug))"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if !openCommandInTerminal(cmd) {
                self?.showHUD(.error, tr("Не удалось открыть терминал", "Could not open terminal"))
            }
        }
    }

    @objc func openProjectVSCode(_ sender: NSMenuItem) {
        guard let remote = sender.representedObject as? String else { return }
        setTransientBadge("arrow.triangle.2.circlepath", text: " …")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let ok = openRemoteIDE(scheme: "vscode", remotePath: remote, fallbackCLI: resolveCodeCLI)
            DispatchQueue.main.async {
                if ok {
                    self?.flashBadge("checkmark.circle.fill", text: self?.statusLocSuffix() ?? "", tint: .systemGreen, clearAfter: 1.2)
                } else {
                    self?.clearTransientBadge()
                    self?.showHUD(.error, tr("VS Code не удалось открыть", "Could not open VS Code"))
                }
            }
        }
    }

    @objc func openProjectCursor(_ sender: NSMenuItem) {
        guard let remote = sender.representedObject as? String else { return }
        setTransientBadge("arrow.triangle.2.circlepath", text: " …")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let ok = openRemoteIDE(scheme: "cursor", remotePath: remote, fallbackCLI: resolveCursorCLI)
            DispatchQueue.main.async {
                if ok {
                    self?.flashBadge("checkmark.circle.fill", text: self?.statusLocSuffix() ?? "", tint: .systemGreen, clearAfter: 1.2)
                } else {
                    self?.clearTransientBadge()
                    self?.showHUD(.error, tr("Cursor не удалось открыть", "Could not open Cursor"))
                }
            }
        }
    }

    @objc func openProjectFinder(_ sender: NSMenuItem) {
        guard let dir = sender.representedObject as? String else { return }
        DispatchQueue.global().async { _ = runProcess("/usr/bin/open", args: [dir]) }
    }

    @objc func openAuthBrowser() {
        setTransientBadge("arrow.triangle.2.circlepath", text: " …")
        showHUD(.loading, tr("Открываю claude.ai через IP сервера…", "Opening claude.ai via server IP…"))
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let (rc, out) = runProcess(resolveHelper("cc-auth-browser"), args: ["https://claude.ai"], timeoutSec: 25.0)
            DispatchQueue.main.async {
                guard let self = self else { return }
                if rc == 0 {
                    self.flashBadge("checkmark.circle.fill", text: self.statusLocSuffix(), tint: .systemGreen, clearAfter: 1.5)
                    self.hud.dismiss()
                    let lockPath = "\(FRONTIER_DIR)/chrome-auth-profile/SingletonLock"
                    if let target = try? FileManager.default.destinationOfSymbolicLink(atPath: lockPath),
                       let dashIdx = target.lastIndex(of: "-"),
                       let pid = Int32(target[target.index(after: dashIdx)...]),
                       pid > 0,
                       let authChrome = NSRunningApplication(processIdentifier: pid) {
                        authChrome.activate()
                    }
                } else {
                    self.clearTransientBadge()
                    let reason = out.split(separator: "\n").last.map(String.init) ?? tr("Туннель недоступен", "Tunnel unavailable")
                    self.showHUD(.error, tr("Браузер входа не открылся", "Auth browser failed"), reason)
                }
            }
        }
    }

    @objc func forceReconnect() {
        setTransientBadge("arrow.triangle.2.circlepath", text: " …")
        showHUD(.loading, tr("Переподключаю туннель и синк…", "Reconnecting tunnel and sync…"))
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let (rc, _) = runProcess(resolveHelper("frontier-shell"), args: ["--reconnect", "--force"], timeoutSec: 15.0)
            _ = runProcess("/usr/bin/python3", args: [resolveHelper("cc-port-watcher.py"), "--once"], timeoutSec: 8.0)
            let updated = loadCachedStatus(maxAgeSec: 60)
            DispatchQueue.main.async {
                guard let self = self else { return }
                if let u = updated { self.latest = u }
                if rc == 0 && (self.latest?.online ?? false) {
                    let rttStr = self.latest?.rttMs.map { "\($0) \(tr("мс", "ms"))" } ?? ""
                    let sub = rttStr.isEmpty ? nil : "\(self.latest?.targetLoc ?? "VPS") · \(rttStr)"
                    self.flashBadge("checkmark.circle.fill", text: self.statusLocSuffix(), tint: .systemGreen)
                    self.showHUD(.success, tr("Соединение восстановлено", "Reconnected"), sub)
                } else {
                    self.clearTransientBadge()
                    self.showHUD(.error, tr("Не удалось подключиться к серверу", "Could not reach server"))
                }
            }
        }
    }

    @objc func manualRefresh() {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            _ = runProcess("/usr/bin/python3", args: [resolveHelper("cc-port-watcher.py"), "--once"], timeoutSec: 8.0)
            DispatchQueue.main.async { self?.refreshUI() }
        }
    }

    @objc func quitApp() {
        NSApp.terminate(nil)
    }

    @objc func stopServicesAndQuit() {
        DispatchQueue.global(qos: .userInitiated).async {
            _ = runProcess(resolveHelper("frontier"), args: ["off"], timeoutSec: 12.0)
            DispatchQueue.main.async {
                NSApp.terminate(nil)
            }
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
