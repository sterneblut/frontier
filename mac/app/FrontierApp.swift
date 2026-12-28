// Frontier macOS Menu Bar App (`Frontier.app` 0.1.0, LSUIElement = true)
// Native AppKit companion for remote Claude Code on Linux:
//   * Quiet pure-icon menu bar item (zero text clutter, dimmed icon when off, inline icon morph on activity)
//   * Self-evident native menu: status line, direct actions (Sign in / New Terminal, Open Folder, claude.ai),
//     live dev-server localhost ports with QR preview, Turn Off / Turn On, and Option-click diagnostics
//   * Zero-TCC dynamic Cmd+V interception strictly for clipboard images while a remote terminal window is active
//   * Smart terminal detection (running terminal first, skips unapproved Gatekeeper quarantine, Ghostty AppleScript)
//   * AppTranslocation-safe `vscode://` / `cursor://` Remote-SSH launcher
//   * Wake & VPN IP-rotation tunnel healing (`NSWorkspace.didWakeNotification` + `Network.NWPathMonitor` + IPv4 signature)
import AppKit
import Carbon.HIToolbox
import CoreGraphics
import CoreImage
import Darwin
import Foundation
import Network

struct TmuxSessionDetail: Codable {
    var name: String
    var attached: Int
    var cwd: String
    var command: String
    var hasClaude: Bool?
}

struct FrontierStatus: Codable {
    var online: Bool
    var rttMs: Int?
    var targetIp: String
    var targetLoc: String
    var hygieneOk: Bool
    var hygieneSummary: String
    var mutagenStatus: String
    var quarantineActive: Bool
    var localClaudeRunning: Bool?
    var localClaudeAppRunning: Bool?
    var localBrowserExtRunning: Bool?
    var cuaInstalled: Bool?
    var cuaBridgeEnabled: Bool?
    var cuaBridgeLive: Bool?
    var mirroredPorts: [Int]
    var portOwners: [String: String]?
    var vpsAgentsCount: Int
    var claudeProcesses: Int?
    var claudeLoggedIn: Bool?
    var tmuxSessions: [String]?
    var tmuxSessionDetails: [TmuxSessionDetail]?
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
        if hkID.id == 3 {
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

func localizedCountryName(_ code: String) -> String {
    let trimmed = code.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
    guard trimmed.count == 2 else { return code.isEmpty ? "VPS" : code }
    let loc = Locale(identifier: isRu() ? "ru_RU" : "en_US")
    if let name = loc.localizedString(forRegionCode: trimmed), !name.isEmpty {
        return name
    }
    return trimmed
}

func isServerConfigured() -> Bool {
    let ip = (readTargetEnv()["CC_EXPECTED_IPV4"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    return !ip.isEmpty
}

func isWrapClaudeEnabled() -> Bool {
    guard isServerConfigured() else { return false }
    let raw = (readTargetEnv()["FRONTIER_WRAP_CLAUDE"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    if raw.isEmpty { return true }
    return raw != "0" && raw != "off" && raw != "false" && raw != "no"
}

func displayTildePath(_ rawPath: String) -> String {
    if rawPath == HOME { return "~" }
    if rawPath.hasPrefix(HOME + "/") {
        return "~" + String(rawPath.dropFirst(HOME.count))
    }
    if rawPath == "/home/claude" { return tr("Домашняя папка сервера", "Server home") }
    if rawPath.hasPrefix("/home/claude/projects/") {
        return String(rawPath.dropFirst("/home/claude/projects/".count))
    }
    if rawPath.hasPrefix("/home/claude/") {
        return String(rawPath.dropFirst("/home/claude/".count))
    }
    return rawPath
}

func formatOpenWindowTitle(session s: TmuxSessionDetail, projects: [FrontierProject]) -> String {
    let stateLabel = s.attached > 0 ? tr("открыто", "open") : tr("в фоне", "background")
    if s.cwd.isEmpty {
        return "\(s.name) · \(stateLabel)"
    }
    var mappedPath = s.cwd
    var bestLen = -1
    for p in projects {
        let rem = p.remote.hasSuffix("/") ? String(p.remote.dropLast()) : p.remote
        guard !rem.isEmpty else { continue }
        if s.cwd == rem && rem.count > bestLen {
            mappedPath = p.local
            bestLen = rem.count
        } else if s.cwd.hasPrefix(rem + "/") && rem.count > bestLen {
            mappedPath = p.local + String(s.cwd.dropFirst(rem.count))
            bestLen = rem.count
        }
    }
    let place = displayTildePath(mappedPath)
    let folderName = (place as NSString).lastPathComponent
    if s.name.lowercased() == place.lowercased() || s.name.lowercased() == folderName.lowercased() {
        return "\(place) · \(stateLabel)"
    }
    return "\(place) (\(s.name)) · \(stateLabel)"
}

func humanErrorMessage(_ raw: String, fallbackRu: String, fallbackEn: String) -> String {
    let low = raw.lowercased()
    if low.contains("overlaps already-synced") {
        return tr(
            "Эта папка уже входит в другую синхронизированную папку. Сначала отключите родительскую или вложенную папку.",
            "This folder overlaps an already-synced folder. Stop syncing the overlapping folder first."
        )
    }
    if low.contains("missing or stale egress/proxy flags") || low.contains("already running with") {
        return tr(
            "Окно изолированного браузера уже открыто со старыми настройками прокси. Закройте его и попробуйте снова.",
            "The isolated browser window is already open with stale proxy settings. Close it and try again."
        )
    }
    if low.contains("socks5") || low.contains("tunnel down") || low.contains("unreachable") {
        return tr(
            "Туннель до сервера сейчас недоступен. Нажмите «Переподключить» и повторите.",
            "The server tunnel is currently unreachable. Click Reconnect and try again."
        )
    }
    if low.contains("mutagen is not installed") {
        return tr(
            "Не установлен Mutagen для синхронизации папок. Установите: brew install mutagen-io/mutagen/mutagen",
            "Mutagen is not installed. Run: brew install mutagen-io/mutagen/mutagen"
        )
    }
    return tr(fallbackRu, fallbackEn)
}

func localizeSyncStatus(_ raw: String) -> String {
    let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    let low = s.lowercased()
    if low.contains("[conflict]") || low.contains("conflict") {
        return tr("Конфликт файлов", "Sync conflict")
    }
    if low.contains("checking") {
        return tr("Проверка папок…", "Checking folders…")
    }
    if low.contains("watching") {
        return tr("Папки синхронизируются", "Folders synced")
    }
    if low.contains("scanning") || low.contains("staging") || low.contains("reconcil") || low.contains("saving") {
        return tr("Синхронизация папок…", "Syncing folders…")
    }
    if low.contains("stopped") || low.contains("paused") {
        return tr("Синхронизация на паузе", "Sync paused")
    }
    if low.contains("disconnected") || low.contains("connecting") || low.contains("halted") {
        return tr("Синхронизация переподключается", "Sync reconnecting")
    }
    if low.contains("no synced") || low.contains("not configured") || s.isEmpty || s == "—" {
        return tr("Нет подключённых папок", "No synced folders")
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

func activeInterfaceIPv4Signature() -> String {
    var ifaddr: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return "" }
    defer { freeifaddrs(ifaddr) }
    var entries: [String] = []
    var ptr: UnsafeMutablePointer<ifaddrs>? = first
    while let cur = ptr {
        let flags = Int32(cur.pointee.ifa_flags)
        let up = (flags & IFF_UP) != 0 && (flags & IFF_RUNNING) != 0
        let loopback = (flags & IFF_LOOPBACK) != 0
        if up && !loopback,
           let addr = cur.pointee.ifa_addr,
           addr.pointee.sa_family == UInt8(AF_INET) {
            let name = String(cString: cur.pointee.ifa_name)
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(addr, socklen_t(addr.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                entries.append("\(name)=\(String(cString: host))")
            }
        }
        ptr = cur.pointee.ifa_next
    }
    return entries.sorted().joined(separator: ",")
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

func nonBlockingTCPProbe(ip: String, port: Int, timeoutMs: Int32 = 250) -> Bool {
    var sin = sockaddr_in()
    sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    sin.sin_family = sa_family_t(AF_INET)
    sin.sin_port = UInt16(port).bigEndian
    guard inet_pton(AF_INET, ip, &sin.sin_addr) == 1 else { return false }
    let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { return false }
    defer { Darwin.close(fd) }
    let flags = fcntl(fd, F_GETFL, 0)
    if flags >= 0 {
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
    }
    let rc = withUnsafePointer(to: &sin) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
            Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    if rc == 0 { return true }
    guard errno == EINPROGRESS else { return false }
    var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
    let prc = poll(&pfd, 1, timeoutMs)
    guard prc > 0 else { return false }
    var soErr: Int32 = 0
    var errLen = socklen_t(MemoryLayout<Int32>.size)
    guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &errLen) == 0 else { return false }
    return soErr == 0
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

func extractVpsSessionFromTitle(_ title: String) -> String? {
    guard let startRange = title.range(of: "[VPS"),
          let closeBracket = title[startRange.upperBound...].firstIndex(of: "]") else {
        return nil
    }
    let after = title[title.index(after: closeBracket)...].trimmingCharacters(in: .whitespaces)
    guard !after.isEmpty else { return nil }
    var tok = ""
    for sc in after.unicodeScalars {
        let v = sc.value
        let ok = (v >= 0x30 && v <= 0x39)
            || (v >= 0x41 && v <= 0x5A)
            || (v >= 0x61 && v <= 0x7A)
            || v == 0x5F || v == 0x2D
        if ok {
            tok.unicodeScalars.append(sc)
        } else {
            break
        }
    }
    return isValidSessionName(tok) ? tok : nil
}

func queryActiveTerminalTabTitle(bundleId: String) -> String? {
    let script: String
    switch bundleId {
    case "com.apple.Terminal":
        script = "if application \"Terminal\" is running and (count of windows of application \"Terminal\") > 0 then tell application \"Terminal\" to return (custom title of selected tab of front window) & \" | \" & (name of front window)"
    case "com.googlecode.iterm2":
        script = "if application \"iTerm\" is running and (count of windows of application \"iTerm\") > 0 then tell application \"iTerm\" to return name of current session of current window"
    default:
        return nil
    }
    let (rc, out) = runProcess("/usr/bin/osascript", args: ["-e", script], timeoutSec: 0.45, mergeStderr: false)
    guard rc == 0, !out.isEmpty else { return nil }
    return out
}

func frontmostWindowTitle(pid: pid_t) -> String? {
    guard let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] else {
        return nil
    }
    for w in list {
        guard let ownerPid = w[kCGWindowOwnerPID as String] as? pid_t, ownerPid == pid else { continue }
        let layer = w[kCGWindowLayer as String] as? Int ?? 0
        if layer != 0 { continue }
        if let title = w[kCGWindowName as String] as? String, !title.isEmpty {
            return title
        }
        return nil
    }
    return nil
}

func openCommandInTerminal(_ command: String) -> Bool {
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
            set cmd to item 1 of argv
            tell application "iTerm"
                activate
                if (count of windows) > 0 then
                    tell current window to create tab with default profile command ("/bin/bash -lc " & quoted form of cmd)
                else
                    create window with default profile command ("/bin/bash -lc " & quoted form of cmd)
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
                set newTab to do script (item 1 of argv)
                try
                    set targetWin to first window whose tabs contains newTab
                    set b to bounds of targetWin
                    set winW to (item 3 of b) - (item 1 of b)
                    set winH to (item 4 of b) - (item 2 of b)
                    if winW < 900 or winH < 540 then
                        set number of columns of newTab to 136
                        set number of rows of newTab to 40
                    end if
                end try
            end tell
        end run
        """
        return runAppleScript(script, args: [command], timeoutSec: 5.0)
    }

    var order: [String] = []
    func appendUnique(_ name: String) {
        if !order.contains(name) { order.append(name) }
    }

    switch preferred {
    case "ghostty": appendUnique("ghostty")
    case "iterm", "iterm2": appendUnique("iterm")
    case "wezterm": appendUnique("wezterm")
    case "terminal": appendUnique("terminal")
    default: break
    }
    for t in ["ghostty", "iterm", "wezterm", "terminal"] where running.contains(t) {
        appendUnique(t)
    }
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
        localClaudeRunning: false,
        localClaudeAppRunning: false,
        localBrowserExtRunning: false,
        cuaInstalled: false,
        cuaBridgeEnabled: true,
        cuaBridgeLive: false,
        mirroredPorts: [],
        portOwners: [:],
        vpsAgentsCount: 0,
        claudeProcesses: 0,
        claudeLoggedIn: nil,
        tmuxSessions: [],
        tmuxSessionDetails: [],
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

// MARK: - Instant QR Phone Preview Popover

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
    var uiTimer: Timer?
    var pasteStateTimer: Timer?
    var latest: FrontierStatus?
    var isProbing = false
    var isSmartPasting = false
    var isTogglingRouting = false

    // Subtle inline status bar icon activity morph (zero floating pills, zero text width shift)
    var transientBadge: (symbol: String, tint: NSColor?)?
    var badgeResetWork: DispatchWorkItem?

    // Local-only pasteboard kind cache (zero background uploads)
    var lastChangeCount: Int = -1
    var cachedPasteboardKind: PasteboardContentKind = .other

    // Wake & network roaming monitor (all mutable state accessed strictly on netQueue)
    let pathMonitor = NWPathMonitor()
    let netQueue = DispatchQueue(label: "com.frontier.netmonitor", qos: .utility)
    var lastNetSignature: String?
    var pendingHealWork: DispatchWorkItem?
    var lastHealTime: Date = .distantPast

    // Zero-TCC dynamic Cmd+V hotkey (armed ONLY while a remote terminal window is frontmost + image on pasteboard)
    var hotKeyEventHandler: EventHandlerRef?
    var cmdVHotKeyRef: EventHotKeyRef?

    // Managed in-app QR phone preview popover + LAN ssh -L tunnel
    var qrPopover: NSPopover?
    var qrTunnelProcess: Process?

    // Local inline badge socket (`~/.frontier/ui.sock`, 0600)
    var uiServerFd: Int32 = -1
    let uiServerLock = NSLock()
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

    // MARK: - Local Status-Badge Socket (`~/.frontier/ui.sock`, inline menu-bar feedback only)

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
            let oldMask = umask(0o177)
            let bindRc = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.bind(fd, sa, addrLen)
                }
            }
            _ = umask(oldMask)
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
            self.uiServerLock.lock()
            self.uiServerFd = fd
            self.uiServerLock.unlock()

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

                if let msg = try? JSONDecoder().decode(UISockMessage.self, from: data) {
                    let style = (msg.style ?? "info").lowercased()
                    DispatchQueue.main.async {
                        switch style {
                        case "error":
                            self.flashBadge("xmark.circle.fill", tint: .systemRed, clearAfter: 2.0)
                        case "warning":
                            self.flashBadge("exclamationmark.triangle.fill", tint: .systemOrange, clearAfter: 2.0)
                        case "loading":
                            self.setTransientBadge("arrow.triangle.2.circlepath")
                        default:
                            self.flashBadge("checkmark.circle.fill", tint: .systemGreen, clearAfter: 1.4)
                        }
                    }
                }
            }
        }
    }

    func stopUISocketServer() {
        uiServerLock.lock()
        let fd = uiServerFd
        uiServerFd = -1
        uiServerLock.unlock()
        if fd >= 0 {
            Darwin.close(fd)
        }
        unlink(UI_SOCK_PATH)
    }

    // MARK: - Native Feedback (Inline Status Bar Morph + Native NSAlert on Explicit Errors)

    func showNativeErrorAlert(_ title: String, _ message: String) {
        DispatchQueue.main.async {
            NSApp.activate(ignoringOtherApps: true)
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = title
            alert.informativeText = message
            alert.addButton(withTitle: tr("Понятно", "OK"))
            _ = alert.runModal()
        }
    }

    func setTransientBadge(_ symbol: String, tint: NSColor? = nil) {
        DispatchQueue.main.async {
            self.badgeResetWork?.cancel()
            self.badgeResetWork = nil
            self.transientBadge = (symbol, tint)
            self.updateStatusBarAppearance()
        }
    }

    func flashBadge(_ symbol: String, tint: NSColor? = nil, clearAfter: TimeInterval = 1.4) {
        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }
            self.badgeResetWork?.cancel()
            self.transientBadge = (symbol, tint)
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

    // MARK: - Wake, VPN IP-Rotation & Active App Observers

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
            let ips = activeInterfaceIPv4Signature()
            let sig = "\(path.status):\(ifaces):\(ips)"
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
        if !force && (!isServerConfigured() || !isWrapClaudeEnabled()) {
            return
        }
        pendingHealWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self = self else { return }
            guard isServerConfigured() && isWrapClaudeEnabled() else { return }
            if !force && Date().timeIntervalSince(self.lastHealTime) < 8.0 {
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

    // MARK: - Zero-TCC Dynamic Cmd+V for Clipboard Screenshots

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
        updateDynamicCmdVHotkey()
    }

    func unregisterAllHotKeys() {
        disarmCmdVHotkey()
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

    func hasLiveClientLease(forBundleId bid: String) -> Bool? {
        let dir = "\(FRONTIER_DIR)/clients"
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: dir, isDirectory: &isDir), isDir.boolValue else {
            return nil
        }
        guard let entries = try? FileManager.default.contentsOfDirectory(atPath: dir) else {
            return nil
        }
        var anyLive = false
        var matchedBundle = false
        for name in entries {
            let full = "\(dir)/\(name)"
            if name.hasPrefix("conn-") && name.hasSuffix(".ok") {
                let stem = String(name.dropFirst("conn-".count).dropLast(".ok".count))
                if let pid = Int32(stem), pid > 0, kill(pid, 0) != 0 && errno == ESRCH {
                    try? FileManager.default.removeItem(atPath: full)
                }
                continue
            }
            guard name.hasSuffix(".lease") else { continue }
            let stem = String(name.dropLast(".lease".count))
            guard let pid = Int32(stem), pid > 0 else { continue }
            if kill(pid, 0) != 0 && errno == ESRCH {
                try? FileManager.default.removeItem(atPath: full)
                continue
            }
            anyLive = true
            if let text = try? String(contentsOfFile: full, encoding: .utf8) {
                let recorded = text.trimmingCharacters(in: .whitespacesAndNewlines)
                if recorded == bid {
                    matchedBundle = true
                }
            }
        }
        return anyLive ? matchedBundle : false
    }

    func isTargetTerminalFrontmost() -> Bool {
        guard let app = NSWorkspace.shared.frontmostApplication,
              let bid = app.bundleIdentifier else {
            return false
        }
        let supported: Bool
        switch bid {
        case "com.apple.Terminal", "com.mitchellh.ghostty", "com.googlecode.iterm2",
             "net.kovidgoyal.kitty", "org.alacritty", "dev.warp.Warp-Stable",
             "com.raphaelamorim.rio", "org.tabby":
            supported = true
        case "com.github.wez.wezterm":
            supported = !wezTermHasFrontierConfig()
        default:
            supported = false
        }
        guard supported else { return false }
        // If macOS exposes the active window title and it does not contain `[VPS`, do not hijack local tabs
        if let title = frontmostWindowTitle(pid: app.processIdentifier), !title.isEmpty {
            if !title.contains("[VPS") && !title.contains("frontier-vps") {
                return false
            }
            return true
        }
        // Without Screen Recording TCC, kCGWindowName is nil; disambiguate terminal apps via live client leases
        if let leaseMatch = hasLiveClientLease(forBundleId: bid) {
            return leaseMatch
        }
        return true
    }

    func hasAttachedRemoteSession() -> Bool {
        guard let st = latest, st.online else { return false }
        if let clients = st.tmuxClientsCount {
            return clients > 0
        }
        return !(st.tmuxSessions?.isEmpty ?? true)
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
        guard let frontApp = NSWorkspace.shared.frontmostApplication,
              let frontBid = frontApp.bundleIdentifier else {
            return
        }
        let frontPid = frontApp.processIdentifier
        let cgTitle = frontmostWindowTitle(pid: frontPid)
        isSmartPasting = true
        setTransientBadge("arrow.triangle.2.circlepath")

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let title = cgTitle ?? queryActiveTerminalTabTitle(bundleId: frontBid)
            if let t = title, !t.isEmpty, !t.contains("[VPS") && !t.contains("frontier-vps") {
                // Active tab in this terminal window is local — never inject into a background remote tab
                DispatchQueue.main.async {
                    guard let self = self else { return }
                    self.isSmartPasting = false
                    self.clearTransientBadge()
                }
                return
            }
            var args: [String] = []
            if let t = title, let sess = extractVpsSessionFromTitle(t) {
                args = ["--session", sess]
            }
            let (rc, _) = runProcess(resolveHelper("cc-smart-paste"), args: args, timeoutSec: 25.0)
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.isSmartPasting = false
                if rc == 0 {
                    self.flashBadge("checkmark.circle.fill", tint: .systemGreen, clearAfter: 1.2)
                } else {
                    self.flashBadge("exclamationmark.triangle.fill", tint: .systemOrange, clearAfter: 1.6)
                }
            }
        }
    }

    // MARK: - Status Bar Appearance

    func symbolImage(_ name: String, tinted: NSColor? = nil, alpha: CGFloat = 1.0) -> NSImage? {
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
        if alpha < 0.99 {
            let dimmed = NSImage(size: img.size, flipped: false) { rect in
                img.draw(in: rect, from: .zero, operation: .sourceOver, fraction: alpha)
                return true
            }
            dimmed.isTemplate = true
            return dimmed
        }
        img.isTemplate = true
        return img
    }

    func updateStatusBarAppearance() {
        guard let btn = statusItem?.button else { return }
        btn.imagePosition = .imageOnly
        btn.title = ""
        if let badge = transientBadge {
            btn.image = symbolImage(badge.symbol, tinted: badge.tint)
            return
        }
        if !isServerConfigured() {
            btn.image = symbolImage("terminal", alpha: 0.42)
            let label = tr("Frontier · сервер не подключён", "Frontier · Not Connected")
            btn.toolTip = label
            btn.setAccessibilityLabel(label)
            return
        }
        if !isWrapClaudeEnabled() {
            btn.image = symbolImage("terminal", alpha: 0.42)
            let label = tr("Frontier · выключено", "Frontier · Off")
            btn.toolTip = label
            btn.setAccessibilityLabel(label)
            return
        }
        if let st = latest {
            let country = localizedCountryName(st.targetLoc)
            let hasConflict = st.mutagenStatus.lowercased().contains("conflict")
            if st.online && st.hygieneOk && !hasConflict {
                btn.image = symbolImage(st.claudeLoggedIn == false ? "terminal" : "terminal.fill")
                let label = st.claudeLoggedIn == false
                    ? tr("Frontier · \(country) · нужен вход", "Frontier · \(country) · Sign in required")
                    : "Frontier · \(country)"
                btn.toolTip = label
                btn.setAccessibilityLabel(label)
            } else if st.online {
                btn.image = symbolImage("exclamationmark.triangle.fill", tinted: .systemOrange)
                let label = hasConflict
                    ? tr("Frontier · конфликт синхронизации", "Frontier · Sync conflict")
                    : tr("Frontier · проверьте сервер", "Frontier · Check server")
                btn.toolTip = label
                btn.setAccessibilityLabel(label)
            } else {
                btn.image = symbolImage("bolt.slash")
                let label = tr("Frontier · нет связи", "Frontier · Offline")
                btn.toolTip = label
                btn.setAccessibilityLabel(label)
            }
        } else {
            btn.image = symbolImage("terminal")
            btn.toolTip = "Frontier"
            btn.setAccessibilityLabel("Frontier")
        }
    }

    func refreshUI() {
        if isTogglingRouting { return }
        guard isServerConfigured() && isWrapClaudeEnabled() else {
            self.latest = nil
            self.updateStatusBarAppearance()
            self.updateDynamicCmdVHotkey()
            return
        }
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
        guard isServerConfigured() && isWrapClaudeEnabled() else {
            showNativeErrorAlert(
                tr("Frontier выключен", "Frontier Is Off"),
                tr("Включите Frontier в меню перед отправкой файлов на сервер.", "Turn Frontier on from the menu before sending files to the server.")
            )
            return
        }
        var items: [URL] = []
        for u in urls {
            guard FileManager.default.fileExists(atPath: u.path) else { continue }
            items.append(u)
        }
        guard !items.isEmpty else { return }
        setTransientBadge("arrow.triangle.2.circlepath")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var uploaded = 0
            for u in items {
                let (rc, out) = runProcess(resolveHelper("cc-push-drop-file"), args: ["--paste", "--", u.path], timeoutSec: 120.0)
                if rc == 0 && !out.isEmpty {
                    uploaded += 1
                }
            }
            DispatchQueue.main.async {
                guard let self = self else { return }
                if uploaded > 0 {
                    self.flashBadge("checkmark.circle.fill", tint: .systemGreen)
                } else {
                    self.clearTransientBadge()
                    self.showNativeErrorAlert(
                        tr("Не удалось отправить на сервер", "Upload Failed"),
                        tr("Проверьте соединение с сервером и убедитесь, что открыто окно Claude Code.", "Check the server connection and make sure a Claude Code window is open.")
                    )
                }
            }
        }
    }

    // MARK: - Self-Evident 5-State Native macOS Menu (`menuNeedsUpdate`)

    func buildFoldersSubmenu(status st: FrontierStatus?, projects: [FrontierProject]) -> NSMenu {
        let projMenu = NSMenu()
        let hasVSCode = hasVSCodeInstalled()
        let hasCursor = hasCursorInstalled()
        for proj in projects {
            let itemSub = NSMenu()

            let openClaudeIt = makeItem(tr("Открыть в Claude", "Open in Claude"), action: #selector(openProjectInClaude(_:)))
            openClaudeIt.representedObject = [proj.local, proj.name]
            itemSub.addItem(openClaudeIt)

            let finderIt = makeItem(tr("Показать в Finder", "Reveal in Finder"), action: #selector(openProjectFinder(_:)))
            finderIt.representedObject = proj.local
            itemSub.addItem(finderIt)

            if hasVSCode {
                let vIt = makeItem(tr("Открыть в VS Code", "Open in VS Code"), action: #selector(openProjectVSCode(_:)))
                vIt.representedObject = proj.remote
                itemSub.addItem(vIt)
            }
            if hasCursor {
                let cIt = makeItem(tr("Открыть в Cursor", "Open in Cursor"), action: #selector(openProjectCursor(_:)))
                cIt.representedObject = proj.remote
                itemSub.addItem(cIt)
            }
            itemSub.addItem(NSMenuItem.separator())
            let rmIt = makeItem(tr("Отключить синхронизацию", "Stop Syncing"), action: #selector(removeProjectSync(_:)))
            rmIt.representedObject = proj.name
            itemSub.addItem(rmIt)

            let folderParent = NSMenuItem(
                title: displayTildePath(proj.local),
                action: nil,
                keyEquivalent: ""
            )
            folderParent.submenu = itemSub
            projMenu.addItem(folderParent)
        }
        return projMenu
    }

    func addDiagnosticsSection(to menu: NSMenu, status st: FrontierStatus?, projects: [FrontierProject], allDetails: [TmuxSessionDetail]) {
        menu.addItem(NSMenuItem.separator())
        if let st = st {
            let hygShort = st.hygieneOk ? tr("только IPv4", "IPv4 only") : tr("проверить сервер", "check server")
            addDisabled(menu, "\(st.targetIp) · \(hygShort)")
        }

        if !projects.isEmpty {
            let projParent = NSMenuItem(
                title: "\(tr("Папки", "Folders")) (\(projects.count))",
                action: nil,
                keyEquivalent: ""
            )
            projParent.submenu = buildFoldersSubmenu(status: st, projects: projects)
            menu.addItem(projParent)
        }

        if !allDetails.isEmpty {
            let sessMenu = NSMenu()
            for s in allDetails {
                let title = formatOpenWindowTitle(session: s, projects: projects)
                let openIt = makeItem(title, action: #selector(openTmuxSession(_:)))
                openIt.representedObject = s.name
                sessMenu.addItem(openIt)
            }
            sessMenu.addItem(NSMenuItem.separator())
            let stopSessSub = NSMenu()
            for s in allDetails {
                let closeIt = makeItem(s.name, action: #selector(closeTmuxSession(_:)))
                closeIt.representedObject = s.name
                stopSessSub.addItem(closeIt)
            }
            let stopSessParent = NSMenuItem(
                title: tr("Остановить сессию", "Stop Session"),
                action: nil,
                keyEquivalent: ""
            )
            stopSessParent.submenu = stopSessSub
            sessMenu.addItem(stopSessParent)

            let sessParent = NSMenuItem(
                title: "\(tr("Сессии", "Sessions")) (\(allDetails.count))",
                action: nil,
                keyEquivalent: ""
            )
            sessParent.submenu = sessMenu
            menu.addItem(sessParent)
        }

        if st?.cuaInstalled == true {
            let cuaItem = makeItem(tr("Computer Use на этом Mac", "Computer Use on This Mac"), action: #selector(toggleCuaBridge))
            cuaItem.state = (st?.cuaBridgeEnabled ?? true) ? .on : .off
            menu.addItem(cuaItem)
        }

        menu.addItem(makeItem(tr("Переподключить", "Reconnect"), action: #selector(forceReconnect)))
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        guard menu === mainMenu else { return }
        menu.removeAllItems()

        if !isServerConfigured() {
            latest = nil
            updateStatusBarAppearance()
            updateDynamicCmdVHotkey()
            addDisabled(menu, tr("Сервер не подключён", "Not Connected"))
            menu.addItem(NSMenuItem.separator())
            menu.addItem(makeItem(tr("Подключить сервер…", "Connect Server…"), action: #selector(openConnectInTerminal)))
            menu.addItem(NSMenuItem.separator())
            addQuitItems(to: menu)
            return
        }

        let wrapEnabled = isWrapClaudeEnabled()
        // State 1: Turned Off — never read stale cached status or re-arm hotkeys/diagnostics
        if !wrapEnabled {
            latest = nil
            updateStatusBarAppearance()
            updateDynamicCmdVHotkey()
            addDisabled(menu, tr("Выключено", "Off"))
            menu.addItem(NSMenuItem.separator())
            menu.addItem(makeItem(tr("Включить", "Turn On"), action: #selector(toggleServerRouting)))
            menu.addItem(NSMenuItem.separator())
            addQuitItems(to: menu)
            return
        }

        let st = loadCachedStatus(maxAgeSec: 60) ?? latest
        latest = st
        updateStatusBarAppearance()

        let showDiagnostics = NSEvent.modifierFlags.contains(.option)
        let projects = loadProjects()
        let country = localizedCountryName(st?.targetLoc ?? readTargetEnv()["CC_EXPECTED_CF_LOC"] ?? "VPS")
        let allDetails: [TmuxSessionDetail] = {
            guard let st = st, st.online else { return [] }
            if let d = st.tmuxSessionDetails, !d.isEmpty {
                return d.filter { isValidSessionName($0.name) }
            }
            return (st.tmuxSessions ?? [])
                .filter { isValidSessionName($0) }
                .map { TmuxSessionDetail(name: $0, attached: 0, cwd: "", command: "", hasClaude: false) }
        }()

        // State 2: Offline
        guard let st = st, st.online else {
            addDisabled(menu, "\(country) · \(tr("нет связи", "Offline"))")
            menu.addItem(NSMenuItem.separator())
            menu.addItem(makeItem(tr("Переподключить", "Reconnect"), action: #selector(forceReconnect)))
            if showDiagnostics {
                addDiagnosticsSection(to: menu, status: st, projects: projects, allDetails: allDetails)
            }
            menu.addItem(NSMenuItem.separator())
            menu.addItem(makeItem(tr("Выключить", "Turn Off"), action: #selector(toggleServerRouting)))
            addQuitItems(to: menu)
            return
        }

        // State 3: Online, Sign-in Needed
        if st.claudeLoggedIn == false {
            addDisabled(menu, "\(country) · \(tr("нужен вход", "Sign in required"))")
            if !st.hygieneOk {
                menu.addItem(makeItem(tr("Проверить сервер…", "Check Server…"), action: #selector(openHygieneCheck)))
            }
            menu.addItem(NSMenuItem.separator())
            menu.addItem(makeItem(tr("Войти в Claude…", "Sign in to Claude…"), action: #selector(openLoginInTerminal)))
            menu.addItem(makeItem("claude.ai", action: #selector(openAuthBrowser)))
            if showDiagnostics {
                addDiagnosticsSection(to: menu, status: st, projects: projects, allDetails: allDetails)
            }
            menu.addItem(NSMenuItem.separator())
            menu.addItem(makeItem(tr("Выключить", "Turn Off"), action: #selector(toggleServerRouting)))
            addQuitItems(to: menu)
            return
        }

        // State 4: Online & Signed In
        if let rtt = st.rttMs {
            addDisabled(menu, "\(country) · \(rtt) \(tr("мс", "ms"))")
        } else {
            addDisabled(menu, country)
        }

        let hasConflict = st.mutagenStatus.lowercased().contains("conflict")
        if !st.hygieneOk {
            menu.addItem(makeItem(tr("Проверить сервер…", "Check Server…"), action: #selector(openHygieneCheck)))
        } else if hasConflict {
            menu.addItem(makeItem(tr("Конфликт синхронизации…", "Sync Conflict…"), action: #selector(openSyncConflicts)))
        }

        menu.addItem(NSMenuItem.separator())

        menu.addItem(makeItem(tr("Новый терминал", "New Terminal"), action: #selector(openPrimaryTerminal)))
        let moshAlt = makeItem(tr("Новый терминал (Mosh)", "New Terminal (Mosh)"), action: #selector(openMoshTerminal))
        moshAlt.isAlternate = true
        moshAlt.keyEquivalentModifierMask = [.option]
        menu.addItem(moshAlt)

        menu.addItem(makeItem("claude.ai", action: #selector(openAuthBrowser)))

        if !st.mirroredPorts.isEmpty {
            menu.addItem(NSMenuItem.separator())
            for port in st.mirroredPorts {
                let portSub = NSMenu()
                let openItem = makeItem(tr("Открыть в браузере", "Open in Browser"), action: #selector(openPortOnMac(_:)))
                openItem.tag = port
                portSub.addItem(openItem)

                let qrItem = makeItem(tr("QR-код для телефона…", "Phone QR Code…"), action: #selector(showPortQRPopover(_:)))
                qrItem.tag = port
                portSub.addItem(qrItem)

                let owner = st.portOwners?[String(port)]
                let suffix = owner.map { " (\($0))" } ?? ""
                let portParent = NSMenuItem(title: "localhost:\(port)\(suffix)", action: nil, keyEquivalent: "")
                portParent.submenu = portSub
                menu.addItem(portParent)
            }
        }

        if showDiagnostics {
            addDiagnosticsSection(to: menu, status: st, projects: projects, allDetails: allDetails)
        }

        menu.addItem(NSMenuItem.separator())
        menu.addItem(makeItem(tr("Выключить", "Turn Off"), action: #selector(toggleServerRouting)))
        addQuitItems(to: menu)
    }

    func addQuitItems(to menu: NSMenu) {
        let quitItem = makeItem(tr("Выйти", "Quit"), action: #selector(quitApp))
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
        var blocked: Set<Int> = [9222, 9229, 10880, 10881, 47300, 47301]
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
            showNativeErrorAlert(
                tr("Нет Wi-Fi сети", "No Local Wi-Fi IP"),
                tr("Подключите Mac к Wi-Fi, чтобы открыть сайт на телефоне по QR-коду.", "Connect this Mac to Wi-Fi to preview a server port on your phone.")
            )
            return
        }

        stopQrTunnel()
        qrPopover?.performClose(nil)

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
                if nonBlockingTCPProbe(ip: lanIP, port: port, timeoutMs: 250) {
                    bound = true
                    break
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

    @objc func toggleServerRouting() {
        guard !isTogglingRouting else { return }
        let turnOn = !isWrapClaudeEnabled()
        isTogglingRouting = true
        setTransientBadge("arrow.triangle.2.circlepath")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let (rc, out) = runProcess(
                resolveHelper("frontier"),
                args: turnOn ? ["on", "--keep-menubar"] : ["off", "--keep-menubar"],
                timeoutSec: 25.0
            )
            var updated: FrontierStatus? = nil
            if turnOn && rc == 0 {
                _ = runProcess("/usr/bin/python3", args: [resolveHelper("cc-port-watcher.py"), "--once"], timeoutSec: 8.0)
                updated = loadCachedStatus(maxAgeSec: 60)
                if updated?.online != true {
                    Thread.sleep(forTimeInterval: 1.5)
                    _ = runProcess("/usr/bin/python3", args: [resolveHelper("cc-port-watcher.py"), "--once"], timeoutSec: 8.0)
                    updated = loadCachedStatus(maxAgeSec: 60)
                }
            }
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.isTogglingRouting = false
                if turnOn && rc == 0 {
                    if let u = updated { self.latest = u }
                } else if !turnOn && rc == 0 {
                    self.latest = nil
                }
                if rc == 0 {
                    self.flashBadge("checkmark.circle.fill", tint: .systemGreen)
                } else {
                    self.clearTransientBadge()
                    self.showNativeErrorAlert(
                        tr("Не удалось переключить Frontier", "Could Not Toggle Frontier"),
                        out.isEmpty ? tr("Проверьте статус в терминале: frontier status", "Check status in Terminal: frontier status") : out
                    )
                }
                self.updateStatusBarAppearance()
                self.updateDynamicCmdVHotkey()
            }
        }
    }

    @objc func openFolderInClaude() {
        NSApp.activate(ignoringOtherApps: true)
        let panel = NSOpenPanel()
        panel.title = tr("Выберите папку проекта", "Choose a Project Folder")
        panel.prompt = tr("Открыть", "Open")
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = true

        guard panel.runModal() == .OK, let folderURL = panel.url else { return }
        let folderPath = folderURL.path
        setTransientBadge("arrow.triangle.2.circlepath")

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let matchedProj = loadProjects().first { proj in
                let base = proj.local.hasSuffix("/") ? String(proj.local.dropLast()) : proj.local
                return folderPath == base || folderPath.hasPrefix(base + "/")
            }
            if matchedProj == nil {
                let (rc, out) = runProcess(resolveHelper("frontier"), args: ["sync", "add", folderPath], timeoutSec: 40.0)
                if rc != 0 {
                    DispatchQueue.main.async {
                        guard let self = self else { return }
                        self.clearTransientBadge()
                        let msg = humanErrorMessage(out, fallbackRu: "Не удалось подключить папку к синхронизации.", fallbackEn: "Could not sync this folder.")
                        self.showNativeErrorAlert(tr("Не удалось подключить папку", "Could Not Sync Folder"), msg)
                    }
                    return
                }
            }
            if let mp = matchedProj {
                let base = mp.local.hasSuffix("/") ? String(mp.local.dropLast()) : mp.local
                let normFolder = folderPath.hasSuffix("/") ? String(folderPath.dropLast()) : folderPath
                if normFolder == base && self?.focusExistingSessionTerminal(mp.name, exactOnly: false) == true {
                    DispatchQueue.main.async {
                        self?.flashBadge("checkmark.circle.fill", tint: .systemGreen, clearAfter: 1.0)
                    }
                    return
                }
            }
            let cmd = "cd \(shellQuote(folderPath)) && { clear 2>/dev/null || true; exec \(shellQuote(resolveHelper("frontier-shell"))); }"
            let ok = openCommandInTerminal(cmd)
            DispatchQueue.main.async {
                guard let self = self else { return }
                if ok {
                    self.flashBadge("checkmark.circle.fill", tint: .systemGreen)
                    self.manualRefresh()
                } else {
                    self.clearTransientBadge()
                    self.showNativeErrorAlert(
                        tr("Не удалось открыть терминал", "Could Not Open Terminal"),
                        tr("Перейдите в папку в терминале и выполните: claude", "Open the folder in Terminal and run: claude")
                    )
                }
            }
        }
    }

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
        setTransientBadge("arrow.triangle.2.circlepath")

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let (rc, out) = runProcess(resolveHelper("frontier"), args: ["sync", "add", folderPath], timeoutSec: 40.0)
            DispatchQueue.main.async {
                guard let self = self else { return }
                if rc == 0 {
                    self.flashBadge("checkmark.circle.fill", tint: .systemGreen)
                    self.manualRefresh()
                } else {
                    self.clearTransientBadge()
                    let msg = humanErrorMessage(out, fallbackRu: "Не удалось подключить папку к синхронизации.", fallbackEn: "Could not sync this folder.")
                    self.showNativeErrorAlert(tr("Не удалось подключить папку", "Could Not Sync Folder"), msg)
                }
            }
        }
    }

    @objc func removeProjectSync(_ sender: NSMenuItem) {
        guard let projName = sender.representedObject as? String, !projName.isEmpty else { return }
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = tr("Остановить синхронизацию «\(projName)»?", "Stop syncing “\(projName)”?")
        alert.informativeText = tr(
            "Файлы останутся и на Mac, и на сервере, но изменения перестанут синхронизироваться.",
            "Files remain on both your Mac and the server, but changes will stop syncing."
        )
        let cancelBtn = alert.addButton(withTitle: tr("Отмена", "Cancel"))
        cancelBtn.keyEquivalent = "\u{1b}"
        alert.addButton(withTitle: tr("Остановить", "Stop Syncing"))

        guard alert.runModal() == .alertSecondButtonReturn else { return }
        setTransientBadge("arrow.triangle.2.circlepath")

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let (rc, _) = runProcess(resolveHelper("frontier"), args: ["sync", "rm", projName], timeoutSec: 20.0)
            DispatchQueue.main.async {
                guard let self = self else { return }
                if rc == 0 {
                    self.flashBadge("checkmark.circle.fill", tint: .systemGreen)
                    self.manualRefresh()
                } else {
                    self.clearTransientBadge()
                    self.showNativeErrorAlert(
                        tr("Не удалось остановить синхронизацию", "Could Not Stop Syncing"),
                        projName
                    )
                }
            }
        }
    }

    @objc func toggleCuaBridge() {
        let currentlyEnabled = latest?.cuaBridgeEnabled ?? true
        let action = currentlyEnabled ? "off" : "on"
        setTransientBadge("arrow.triangle.2.circlepath")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let (rc, _) = runProcess(resolveHelper("frontier"), args: ["cua", action], timeoutSec: 8.0)
            _ = runProcess("/usr/bin/python3", args: [resolveHelper("cc-port-watcher.py"), "--once"], timeoutSec: 8.0)
            let updated = loadCachedStatus(maxAgeSec: 60)
            DispatchQueue.main.async {
                guard let self = self else { return }
                if let u = updated { self.latest = u }
                if rc == 0 {
                    self.flashBadge("checkmark.circle.fill", tint: .systemGreen)
                } else {
                    self.clearTransientBadge()
                }
            }
        }
    }

    @objc func openPortOnMac(_ sender: NSMenuItem) {
        let port = sender.tag
        DispatchQueue.global().async { _ = runProcess("/usr/bin/open", args: ["http://127.0.0.1:\(port)"]) }
    }

    @objc func openHygieneCheck() {
        let cmd = "\(shellQuote(resolveHelper("frontier"))) hygiene; read -r -p 'Enter…' _"
        DispatchQueue.global(qos: .userInitiated).async { _ = openCommandInTerminal(cmd) }
    }

    @objc func openSyncConflicts() {
        let cmd = "\(shellQuote(resolveHelper("frontier"))) sync conflicts; read -r -p 'Enter…' _"
        DispatchQueue.global(qos: .userInitiated).async { _ = openCommandInTerminal(cmd) }
    }

    @objc func openConnectInTerminal() {
        let cmd = "echo \(shellQuote(tr("Подключение сервера: frontier connect <IP_сервера>", "Connect your server: frontier connect <server_ip>"))); exec ${SHELL:-/bin/zsh} -l"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if !openCommandInTerminal(cmd) {
                self?.showNativeErrorAlert(tr("Не удалось открыть терминал", "Could Not Open Terminal"), tr("Запустите в терминале: frontier connect <IP_сервера>", "Run in Terminal: frontier connect <server_ip>"))
            }
        }
    }

    func focusExistingLoginTerminal() -> Bool {
        guard runningTerminalIds().contains("terminal") else { return false }
        let script = """
        tell application "Terminal"
            repeat with w in windows
                repeat with t in tabs of w
                    if busy of t is true then
                        set ttl to ""
                        try
                            set ttl to (custom title of t)
                            if t is selected tab of w then
                                set ttl to ttl & " " & (name of w)
                            end if
                        end try
                        if (ttl contains "frontier-shell --login") or ((ttl contains "[VPS") and (ttl contains "login")) then
                            set selected tab of w to t
                            set index of w to 1
                            activate
                            return "FOUND"
                        end if
                    end if
                end repeat
            end repeat
        end tell
        return ""
        """
        let (rc, out) = runProcess("/usr/bin/osascript", args: ["-e", script], timeoutSec: 0.7, mergeStderr: false)
        return rc == 0 && out == "FOUND"
    }

    @objc func openLoginInTerminal() {
        let cmd = "clear 2>/dev/null || true; exec \(shellQuote(resolveHelper("frontier-shell"))) --login-and-start"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if self?.focusExistingLoginTerminal() == true {
                return
            }
            if !openCommandInTerminal(cmd) {
                self?.showNativeErrorAlert(tr("Не удалось открыть терминал", "Could Not Open Terminal"), tr("Запустите в терминале: frontier login", "Run in Terminal: frontier login"))
            }
        }
    }

    @objc func openPrimaryTerminal() {
        let cmd = "clear 2>/dev/null || true; exec \(shellQuote(resolveHelper("frontier-shell")))"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if !openCommandInTerminal(cmd) {
                self?.showNativeErrorAlert(tr("Не удалось открыть терминал", "Could Not Open Terminal"), tr("Запустите в терминале: claude", "Run in Terminal: claude"))
            }
        }
    }

    @objc func openMoshTerminal() {
        let cmd = "clear 2>/dev/null || true; exec \(shellQuote(resolveHelper("frontier-shell"))) --mosh"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if !openCommandInTerminal(cmd) {
                self?.showNativeErrorAlert(tr("Не удалось открыть терминал", "Could Not Open Terminal"), tr("Запустите в терминале: frontier shell --mosh", "Run in Terminal: frontier shell --mosh"))
            }
        }
    }

    func focusExistingSessionTerminal(_ sessionName: String, exactOnly: Bool) -> Bool {
        guard isValidSessionName(sessionName) else { return false }
        let running = runningTerminalIds()
        let modeArg = exactOnly ? "exact" : "prefix"
        if running.contains("terminal") {
            let script = """
            on run argv
                set sess to item 1 of argv
                set mode to item 2 of argv
                set exactTag to "] " & sess
                set prefTag to "] " & sess & "-"
                tell application "Terminal"
                    repeat with w in windows
                        repeat with t in tabs of w
                            if busy of t is true then
                                set ttl to ""
                                try
                                    set ttl to (custom title of t)
                                    if t is selected tab of w then
                                        set ttl to ttl & " " & (name of w)
                                    end if
                                end try
                                if ttl contains "[VPS" then
                                    set matched to false
                                    if (ttl ends with exactTag) or (ttl contains (exactTag & " ")) or (ttl contains (exactTag & " —")) then
                                        set matched to true
                                    else if mode is "prefix" then
                                        repeat with d in {"0", "1", "2", "3", "4", "5", "6", "7", "8", "9"}
                                            if ttl contains (prefTag & (d as text)) then
                                                set matched to true
                                                exit repeat
                                            end if
                                        end repeat
                                    end if
                                    if matched then
                                        set selected tab of w to t
                                        set index of w to 1
                                        activate
                                        return "FOUND"
                                    end if
                                end if
                            end if
                        end repeat
                    end repeat
                end tell
                return ""
            end run
            """
            let (rc, out) = runProcess("/usr/bin/osascript", args: ["-e", script, "--", sessionName, modeArg], timeoutSec: 0.9, mergeStderr: false)
            if rc == 0 && out == "FOUND" { return true }
        }
        if running.contains("iterm") {
            let script = """
            on run argv
                set sess to item 1 of argv
                set mode to item 2 of argv
                set exactTag to "] " & sess
                set prefTag to "] " & sess & "-"
                tell application "iTerm"
                    repeat with w in windows
                        repeat with tb in tabs of w
                            repeat with s in sessions of tb
                                set ttl to ""
                                try
                                    set ttl to name of s
                                end try
                                if ttl contains "[VPS" then
                                    set matched to false
                                    if (ttl ends with exactTag) or (ttl contains (exactTag & " ")) or (ttl contains (exactTag & " —")) then
                                        set matched to true
                                    else if mode is "prefix" then
                                        repeat with d in {"0", "1", "2", "3", "4", "5", "6", "7", "8", "9"}
                                            if ttl contains (prefTag & (d as text)) then
                                                set matched to true
                                                exit repeat
                                            end if
                                        end repeat
                                    end if
                                    if matched then
                                        select tb
                                        select w
                                        activate
                                        return "FOUND"
                                    end if
                                end if
                            end repeat
                        end repeat
                    end repeat
                end tell
                return ""
            end run
            """
            let (rc, out) = runProcess("/usr/bin/osascript", args: ["-e", script, "--", sessionName, modeArg], timeoutSec: 0.9, mergeStderr: false)
            if rc == 0 && out == "FOUND" { return true }
        }
        return false
    }

    @objc func openProjectInClaude(_ sender: NSMenuItem) {
        guard let pair = sender.representedObject as? [String], pair.count == 2 else { return }
        let folderPath = pair[0]
        let projName = pair[1]
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if self?.focusExistingSessionTerminal(projName, exactOnly: false) == true {
                return
            }
            let cmd = "cd \(shellQuote(folderPath)) && { clear 2>/dev/null || true; exec \(shellQuote(resolveHelper("frontier-shell"))); }"
            if !openCommandInTerminal(cmd) {
                self?.showNativeErrorAlert(
                    tr("Не удалось открыть терминал", "Could Not Open Terminal"),
                    tr("Перейдите в папку в терминале и выполните: claude", "Open the folder in Terminal and run: claude")
                )
            }
        }
    }

    @objc func openTmuxSession(_ sender: NSMenuItem) {
        guard let sessionName = sender.representedObject as? String, isValidSessionName(sessionName) else { return }
        let cmd = "clear 2>/dev/null || true; exec \(shellQuote(resolveHelper("frontier-shell"))) -- \(shellQuote(sessionName))"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if self?.focusExistingSessionTerminal(sessionName, exactOnly: true) == true {
                return
            }
            if !openCommandInTerminal(cmd) {
                self?.showNativeErrorAlert(tr("Не удалось открыть окно", "Could Not Open Window"), sessionName)
            }
        }
    }

    @objc func closeTmuxSession(_ sender: NSMenuItem) {
        guard let sessionName = sender.representedObject as? String, isValidSessionName(sessionName) else { return }
        setTransientBadge("arrow.triangle.2.circlepath")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let (rc, _) = runProcess("/usr/bin/ssh", args: ["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", sshAlias(), "tmux kill-session -t '=\(sessionName)'"], timeoutSec: 8.0)
            _ = runProcess("/usr/bin/python3", args: [resolveHelper("cc-port-watcher.py"), "--once"], timeoutSec: 8.0)
            let updated = loadCachedStatus(maxAgeSec: 60)
            DispatchQueue.main.async {
                guard let self = self else { return }
                if let u = updated { self.latest = u }
                if rc == 0 {
                    self.flashBadge("checkmark.circle.fill", tint: .systemGreen)
                } else {
                    self.clearTransientBadge()
                }
            }
        }
    }

    @objc func openProjectVSCode(_ sender: NSMenuItem) {
        guard let remote = sender.representedObject as? String else { return }
        setTransientBadge("arrow.triangle.2.circlepath")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let ok = openRemoteIDE(scheme: "vscode", remotePath: remote, fallbackCLI: resolveCodeCLI)
            DispatchQueue.main.async {
                if ok {
                    self?.flashBadge("checkmark.circle.fill", tint: .systemGreen, clearAfter: 1.2)
                } else {
                    self?.clearTransientBadge()
                    self?.showNativeErrorAlert(tr("VS Code не открылся", "Could Not Open VS Code"), tr("Убедитесь, что установлен VS Code с расширением Remote-SSH.", "Make sure VS Code and the Remote-SSH extension are installed."))
                }
            }
        }
    }

    @objc func openProjectCursor(_ sender: NSMenuItem) {
        guard let remote = sender.representedObject as? String else { return }
        setTransientBadge("arrow.triangle.2.circlepath")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let ok = openRemoteIDE(scheme: "cursor", remotePath: remote, fallbackCLI: resolveCursorCLI)
            DispatchQueue.main.async {
                if ok {
                    self?.flashBadge("checkmark.circle.fill", tint: .systemGreen, clearAfter: 1.2)
                } else {
                    self?.clearTransientBadge()
                    self?.showNativeErrorAlert(tr("Cursor не открылся", "Could Not Open Cursor"), tr("Убедитесь, что установлен Cursor с поддержкой Remote-SSH.", "Make sure Cursor and Remote-SSH are installed."))
                }
            }
        }
    }

    @objc func openProjectFinder(_ sender: NSMenuItem) {
        guard let dir = sender.representedObject as? String else { return }
        DispatchQueue.global().async { _ = runProcess("/usr/bin/open", args: [dir]) }
    }

    @objc func openAuthBrowser() {
        setTransientBadge("arrow.triangle.2.circlepath")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let (rc, out) = runProcess(resolveHelper("cc-auth-browser"), args: ["https://claude.ai"], timeoutSec: 25.0)
            DispatchQueue.main.async {
                guard let self = self else { return }
                if rc == 0 {
                    self.flashBadge("checkmark.circle.fill", tint: .systemGreen, clearAfter: 1.4)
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
                    let reason = humanErrorMessage(out, fallbackRu: "Не удалось открыть claude.ai через IP сервера.", fallbackEn: "Could not open claude.ai through the server IP.")
                    self.showNativeErrorAlert(tr("Браузер входа не открылся", "Auth Browser Failed"), reason)
                }
            }
        }
    }

    @objc func forceReconnect() {
        setTransientBadge("arrow.triangle.2.circlepath")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            _ = runProcess(resolveHelper("frontier-shell"), args: ["--reconnect", "--force", "--no-restart-watcher"], timeoutSec: 28.0)
            _ = runProcess("/usr/bin/python3", args: [resolveHelper("cc-port-watcher.py"), "--once"], timeoutSec: 10.0)
            let updated = loadCachedStatus(maxAgeSec: 60)
            DispatchQueue.main.async {
                guard let self = self else { return }
                if let u = updated { self.latest = u }
                if self.latest?.online == true {
                    self.flashBadge("checkmark.circle.fill", tint: .systemGreen)
                } else {
                    self.clearTransientBadge()
                    self.showNativeErrorAlert(
                        tr("Сервер недоступен", "Server Unreachable"),
                        tr("Проверьте интернет или VPN и попробуйте ещё раз.", "Check your internet or VPN connection and try again.")
                    )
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
            _ = runProcess(resolveHelper("frontier"), args: ["off", "--keep-menubar"], timeoutSec: 12.0)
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
