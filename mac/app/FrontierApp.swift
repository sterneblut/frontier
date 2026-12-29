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
import UserNotifications

struct TmuxSessionDetail: Codable {
    var name: String
    var attached: Int
    var cwd: String
    var command: String
    var hasClaude: Bool?
}

struct ServerProject: Codable {
    var name: String
    var path: String
}

struct ActiveFolderTransfer: Codable {
    var slug: String
    var remoteDir: String
    var pid: Int
    var state: String
    var percent: Int
    var transferredBytes: Int64
    var totalBytes: Int64
    var rateText: String?
}

struct SharedMacDirEntry: Codable {
    var path: String
    var display: String?
    var addedEpoch: Int?
}

struct SharedMacDirsFile: Codable {
    var dirs: [SharedMacDirEntry]
}

struct FrontierStatus: Codable {
    var online: Bool
    var rttMs: Int?
    var targetIp: String
    var targetLoc: String
    var hygieneOk: Bool
    var hygieneSummary: String
    var mutagenStatus: String?
    var quarantineActive: Bool?
    var localClaudeRunning: Bool?
    var localClaudeAppRunning: Bool?
    var localBrowserExtRunning: Bool?
    var cuaInstalled: Bool?
    var cuaBridgeEnabled: Bool?
    var cuaBridgeLive: Bool?
    var mirroredPorts: [Int]
    var portMappings: [String: Int]?
    var portOwners: [String: String]?
    var vpsAgentsCount: Int
    var claudeProcesses: Int?
    var claudeLoggedIn: Bool?
    var claudeEmail: String?
    var serverProjects: [ServerProject]?
    var tmuxSessions: [String]?
    var tmuxSessionDetails: [TmuxSessionDetail]?
    var tmuxClientsCount: Int?
    var diskFreeGb: Double?
    var load1: Double?
    var updatedAt: String
    var updatedEpoch: Int?
}

struct UISockMessage: Codable {
    var type: String?
    var style: String?
    var title: String?
    var subtitle: String?
    var message: String?
    var badge: String?
    var session: String?
    var remote_port: Int?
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
let TARGET_ENV_FILE = "\(FRONTIER_DIR)/target.env"
let UI_SOCK_PATH = "\(FRONTIER_DIR)/ui.sock"
let BRIDGE_SOCK_PATH = "\(FRONTIER_DIR)/mac-bridge.sock"
let BRIDGE_LOCAL_CTL_SOCK_PATH = "\(FRONTIER_DIR)/mac-bridge-local.sock"

func sendBridgeRequest(_ payload: [String: Any], timeoutSec: Double = 4.0, socketPath: String = BRIDGE_LOCAL_CTL_SOCK_PATH) -> [String: Any]? {
    guard let reqData = try? JSONSerialization.data(withJSONObject: payload, options: []) else {
        return nil
    }
    var wire = reqData
    wire.append(0x0A)
    let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { return nil }
    defer { Darwin.close(fd) }

    let sec = Int(timeoutSec)
    let usec = Int32((timeoutSec - Double(sec)) * 1_000_000.0)
    var tv = timeval(tv_sec: sec, tv_usec: usec)
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let pathBytes = Array(socketPath.utf8CString)
    let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
    guard pathBytes.count <= maxLen else { return nil }
    withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
        ptr.withMemoryRebound(to: CChar.self, capacity: maxLen) { dst in
            for (i, b) in pathBytes.enumerated() {
                dst[i] = b
            }
        }
    }
    let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
    let rc = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
            Darwin.connect(fd, sa, addrLen)
        }
    }
    guard rc == 0 else { return nil }

    let written: Int = wire.withUnsafeBytes { buf in
        guard let base = buf.baseAddress else { return -1 }
        return Darwin.write(fd, base, buf.count)
    }
    guard written == wire.count else { return nil }
    Darwin.shutdown(fd, SHUT_WR)

    var resp = Data()
    var chunk = [UInt8](repeating: 0, count: 4096)
    while resp.count < 65536 {
        let n = Darwin.read(fd, &chunk, chunk.count)
        if n <= 0 { break }
        resp.append(contentsOf: chunk[0..<n])
        if chunk[0..<n].contains(0x0A) { break }
    }
    guard !resp.isEmpty,
          let obj = try? JSONSerialization.jsonObject(with: resp, options: []) as? [String: Any] else {
        return nil
    }
    return obj
}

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

func formatOpenWindowTitle(session s: TmuxSessionDetail) -> String {
    let stateLabel = s.attached > 0 ? tr("открыто", "open") : tr("в фоне", "background")
    if s.cwd.isEmpty {
        return "\(s.name) · \(stateLabel)"
    }
    let place = displayTildePath(s.cwd)
    let folderName = (place as NSString).lastPathComponent
    if s.name.lowercased() == place.lowercased() || s.name.lowercased() == folderName.lowercased() {
        return "\(place) · \(stateLabel)"
    }
    return "\(place) (\(s.name)) · \(stateLabel)"
}

func humanErrorMessage(_ raw: String, fallbackRu: String, fallbackEn: String) -> String {
    let low = raw.lowercased()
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
    return tr(fallbackRu, fallbackEn)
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

func isRelevantNetworkInterface(_ name: String) -> Bool {
    let ignoredPrefixes = ["lo", "awdl", "llw", "bridge", "ap", "anpi", "vmenet", "gif", "stf", "ipsec", "XHC"]
    for pref in ignoredPrefixes {
        if name.hasPrefix(pref) { return false }
    }
    return true
}

func readVpsLinkLastPongEpoch() -> Double {
    let healthPath = "\(FRONTIER_DIR)/vps-link-health.json"
    guard let data = try? Data(contentsOf: URL(fileURLWithPath: healthPath)),
          let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        return 0.0
    }
    if let d = obj["lastPongEpoch"] as? Double { return d }
    if let i = obj["lastPongEpoch"] as? Int { return Double(i) }
    return 0.0
}

func pokeVpsLinkSupervisor() -> Bool {
    let healthPath = "\(FRONTIER_DIR)/vps-link-health.json"
    guard let data = try? Data(contentsOf: URL(fileURLWithPath: healthPath)),
          let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let pidNum = obj["pid"] as? Int, pidNum > 1 else {
        return false
    }
    let upd: Double = (obj["updatedEpoch"] as? Double) ?? Double((obj["updatedEpoch"] as? Int) ?? 0)
    let pid = pid_t(pidNum)
    let (rc, out) = runProcess("/bin/ps", args: ["-ww", "-o", "args=", "-p", String(pid)], timeoutSec: 1.5, mergeStderr: false)
    guard rc == 0, out.contains("cc-vps-link") else { return false }
    guard Darwin.kill(pid, SIGUSR1) == 0 else { return false }
    if upd > 0.0 && (Date().timeIntervalSince1970 - upd) <= 90.0 {
        return true
    }
    // Stale (>90s, e.g. immediately after laptop sleep): poll briefly until event loop refreshes updatedEpoch
    let deadline = Date().addingTimeInterval(0.80)
    while Date() < deadline {
        Thread.sleep(forTimeInterval: 0.05)
        guard let data2 = try? Data(contentsOf: URL(fileURLWithPath: healthPath)),
              let obj2 = try? JSONSerialization.jsonObject(with: data2) as? [String: Any] else {
            continue
        }
        guard let pid2 = obj2["pid"] as? Int, pid2 == pidNum else {
            return false
        }
        let upd2: Double = (obj2["updatedEpoch"] as? Double) ?? Double((obj2["updatedEpoch"] as? Int) ?? 0)
        if upd2 > 0.0 && (Date().timeIntervalSince1970 - upd2) <= 10.0 {
            return true
        }
    }
    return false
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
            if isRelevantNetworkInterface(name) {
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(addr, socklen_t(addr.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let ip = String(cString: host)
                    if !ip.hasPrefix("169.254.") {
                        entries.append("\(name)=\(ip)")
                    }
                }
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

func isSupportedTerminalBundleId(_ bid: String) -> Bool {
    switch bid {
    case "com.apple.Terminal", "com.mitchellh.ghostty", "com.googlecode.iterm2",
         "com.github.wez.wezterm", "net.kovidgoyal.kitty", "org.alacritty",
         "dev.warp.Warp-Stable", "dev.warp.Warp-Preview",
         "com.raphaelamorim.rio", "org.tabby":
        return true
    default:
        return false
    }
}

func isQueryableTabTitleTerminal(_ bid: String) -> Bool {
    switch bid {
    case "com.apple.Terminal", "com.googlecode.iterm2",
         "com.github.wez.wezterm", "net.kovidgoyal.kitty", "com.mitchellh.ghostty":
        return true
    default:
        return false
    }
}

func findWezTermBinary() -> String? {
    let candidates = [
        "/opt/homebrew/bin/wezterm",
        "/usr/local/bin/wezterm",
        "/Applications/WezTerm.app/Contents/MacOS/wezterm",
        "\(HOME)/Applications/WezTerm.app/Contents/MacOS/wezterm",
    ]
    return candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) })
}

func findKittenBinary() -> String? {
    let candidates = [
        "/opt/homebrew/bin/kitten",
        "/usr/local/bin/kitten",
        "/Applications/kitty.app/Contents/MacOS/kitten",
        "\(HOME)/Applications/kitty.app/Contents/MacOS/kitten",
    ]
    return candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) })
}

func findKittyBinary() -> String? {
    let candidates = [
        "/opt/homebrew/bin/kitty",
        "/usr/local/bin/kitty",
        "/Applications/kitty.app/Contents/MacOS/kitty",
        "\(HOME)/Applications/kitty.app/Contents/MacOS/kitty",
    ]
    return candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) })
}

func findAlacrittyBinary() -> String? {
    let candidates = [
        "/opt/homebrew/bin/alacritty",
        "/usr/local/bin/alacritty",
        "/Applications/Alacritty.app/Contents/MacOS/alacritty",
        "\(HOME)/Applications/Alacritty.app/Contents/MacOS/alacritty",
    ]
    return candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) })
}

func activateAppByBundleId(_ bid: String) {
    if let app = NSRunningApplication.runningApplications(withBundleIdentifier: bid).first {
        let opts = NSApplication.ActivationOptions(rawValue: (1 << 0) | (1 << 1))
        _ = app.activate(options: opts)
    }
}

func titleMatchesVpsSession(_ ttl: String, sessionName: String, exactOnly: Bool) -> Bool {
    guard ttl.contains("[VPS") else { return false }
    let exactTag = "] \(sessionName)"
    if ttl.hasSuffix(exactTag)
        || ttl.contains("\(exactTag) ")
        || ttl.contains("\(exactTag) —")
        || ttl.contains("\(exactTag)|")
        || ttl.contains("\(exactTag) |") {
        return true
    }
    if !exactOnly {
        let prefTag = "] \(sessionName)-"
        for d in 0...9 {
            if ttl.contains("\(prefTag)\(d)") {
                return true
            }
        }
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
        case "net.kovidgoyal.kitty": out.insert("kitty")
        case "dev.warp.Warp-Stable", "dev.warp.Warp-Preview": out.insert("warp")
        case "org.alacritty": out.insert("alacritty")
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

func isValidTransferSlug(_ slug: String) -> Bool {
    guard !slug.isEmpty, slug.count <= 64 else { return false }
    for (idx, sc) in slug.unicodeScalars.enumerated() {
        let v = sc.value
        let isAlnum = (v >= 0x30 && v <= 0x39)
            || (v >= 0x41 && v <= 0x5A)
            || (v >= 0x61 && v <= 0x7A)
        if idx == 0 {
            if !isAlnum { return false }
        } else if !isAlnum && v != 0x5F && v != 0x2D {
            return false
        }
    }
    return true
}

@_silgen_name("flock")
private func frontierFlock(_ fd: Int32, _ operation: Int32) -> Int32

func isUploadLockHeld(_ lockPath: String) -> Bool {
    let fd = Darwin.open(lockPath, O_RDWR | O_NOFOLLOW)
    guard fd >= 0 else { return false }
    defer { Darwin.close(fd) }
    if frontierFlock(fd, LOCK_EX | LOCK_NB) == 0 {
        _ = frontierFlock(fd, LOCK_UN)
        return false
    }
    return errno == EWOULDBLOCK || errno == EAGAIN
}

func loadActiveFolderTransfers() -> [ActiveFolderTransfer] {
    let dir = "\(FRONTIER_DIR)/transfers"
    guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir) else {
        return []
    }
    var out: [ActiveFolderTransfer] = []
    for name in names where name.hasSuffix(".json") {
        let full = "\(dir)/\(name)"
        var st = stat()
        guard lstat(full, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { continue }
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: full)),
              let t = try? JSONDecoder().decode(ActiveFolderTransfer.self, from: data) else {
            continue
        }
        guard t.state == "running" || t.state == "starting",
              isValidTransferSlug(t.slug),
              isValidServerDirPath(t.remoteDir),
              t.pid > 1 else {
            continue
        }
        guard Darwin.kill(pid_t(t.pid), 0) == 0 || errno == EPERM else { continue }
        guard isUploadLockHeld("\(dir)/\(t.slug).lock") else { continue }
        out.append(t)
    }
    return out.sorted { $0.slug.localizedCaseInsensitiveCompare($1.slug) == .orderedAscending }
}

func loadSharedMacDirs() -> [SharedMacDirEntry] {
    let path = "\(FRONTIER_DIR)/shared-mac-dirs.json"
    var st = stat()
    guard lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
        return []
    }
    guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
          let decoded = try? JSONDecoder().decode(SharedMacDirsFile.self, from: data) else {
        return []
    }
    let fm = FileManager.default
    var out: [SharedMacDirEntry] = []
    for entry in decoded.dirs {
        guard !entry.path.isEmpty, entry.path.hasPrefix("/") else { continue }
        guard entry.path.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7F }) else { continue }
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: entry.path, isDirectory: &isDir), isDir.boolValue else { continue }
        if let attrs = try? fm.attributesOfItem(atPath: entry.path),
           (attrs[.type] as? FileAttributeType) == .typeSymbolicLink {
            continue
        }
        out.append(entry)
    }
    return out
}

func formatTransferTitle(_ t: ActiveFolderTransfer) -> String {
    let pct = max(0, min(100, t.percent))
    let total = max(Int64(0), t.totalBytes)
    let done = max(Int64(0), min(total > 0 ? total : t.transferredBytes, t.transferredBytes))
    let sizePart: String
    if total >= 1024 * 1024 * 1024 {
        let d = Double(done) / (1024.0 * 1024.0 * 1024.0)
        let tot = Double(total) / (1024.0 * 1024.0 * 1024.0)
        let u = tr("ГБ", "GB")
        sizePart = String(format: "%.1f / %.1f %@", d, tot, u)
    } else if total >= 1024 * 1024 {
        let d = Double(done) / (1024.0 * 1024.0)
        let tot = Double(total) / (1024.0 * 1024.0)
        let u = tr("МБ", "MB")
        sizePart = String(format: "%.1f / %.1f %@", d, tot, u)
    } else {
        let d = Double(done) / 1024.0
        let tot = Double(total) / 1024.0
        let u = tr("КБ", "KB")
        sizePart = String(format: "%.0f / %.0f %@", d, tot, u)
    }
    let rate = (t.rateText ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    let rateSuffix = rate.isEmpty ? "" : " · \(rate)"
    return "↑ \(t.slug) · \(pct)% (\(sizePart)\(rateSuffix))"
}

func isValidServerDirPath(_ path: String) -> Bool {
    guard path == "/home/claude" || path.hasPrefix("/home/claude/"), path.count <= 240 else { return false }
    for sc in path.unicodeScalars {
        if sc.value < 0x20 || sc.value == 0x7F { return false }
    }
    let parts = path.split(separator: "/")
    return !parts.contains("..") && !parts.contains(".")
}

func isGenericSessionName(_ name: String) -> Bool {
    return name == "main" || name == "workspace" || name == "home"
        || name.hasPrefix("main-") || name.hasPrefix("workspace-")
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
    switch bundleId {
    case "com.apple.Terminal":
        let script = "if application \"Terminal\" is running and (count of windows of application \"Terminal\") > 0 then tell application \"Terminal\" to return (custom title of selected tab of front window) & \" | \" & (name of front window)"
        let (rc, out) = runProcess("/usr/bin/osascript", args: ["-e", script], timeoutSec: 0.45, mergeStderr: false)
        return (rc == 0 && !out.isEmpty) ? out : nil

    case "com.googlecode.iterm2":
        let script = "if application \"iTerm\" is running and (count of windows of application \"iTerm\") > 0 then tell application \"iTerm\" to return name of current session of current window"
        let (rc, out) = runProcess("/usr/bin/osascript", args: ["-e", script], timeoutSec: 0.45, mergeStderr: false)
        return (rc == 0 && !out.isEmpty) ? out : nil

    case "com.github.wez.wezterm":
        guard let wezBin = findWezTermBinary() else { return nil }
        var focusedPaneId: Int? = nil
        let (crc, cout) = runProcess(wezBin, args: ["cli", "list-clients", "--format", "json"], timeoutSec: 0.45, mergeStderr: false)
        if crc == 0, let cdata = cout.data(using: .utf8),
           let clients = try? JSONSerialization.jsonObject(with: cdata) as? [[String: Any]],
           let first = clients.first,
           let fp = first["focused_pane_id"] as? Int {
            focusedPaneId = fp
        }
        let (rc, out) = runProcess(wezBin, args: ["cli", "list", "--format", "json"], timeoutSec: 0.45, mergeStderr: false)
        guard rc == 0, let data = out.data(using: .utf8),
              let panes = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
            return nil
        }
        let targetPane: [String: Any]?
        if let fp = focusedPaneId {
            targetPane = panes.first(where: { ($0["pane_id"] as? Int) == fp })
        } else {
            targetPane = panes.first(where: { ($0["is_active"] as? Bool) == true }) ?? panes.first
        }
        guard let p = targetPane else { return nil }
        let t1 = (p["tab_title"] as? String) ?? ""
        let t2 = (p["title"] as? String) ?? ""
        let combined = [t1, t2].filter { !$0.isEmpty }.joined(separator: " | ")
        return combined.isEmpty ? nil : combined

    case "net.kovidgoyal.kitty":
        guard let kittenBin = findKittenBinary() else { return nil }
        let (rc, out) = runProcess(kittenBin, args: ["@", "ls"], timeoutSec: 0.45, mergeStderr: false)
        guard rc == 0, let data = out.data(using: .utf8),
              let osWins = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
            return nil
        }
        let focusedOS = osWins.first(where: { ($0["is_focused"] as? Bool) == true }) ?? osWins.first
        guard let tabs = focusedOS?["tabs"] as? [[String: Any]] else { return nil }
        let focusedTab = tabs.first(where: { ($0["is_focused"] as? Bool) == true }) ?? tabs.first
        guard let tab = focusedTab else { return nil }
        let tabTitle = (tab["title"] as? String) ?? ""
        var winTitle = ""
        if let wins = tab["windows"] as? [[String: Any]] {
            let fw = wins.first(where: { ($0["is_focused"] as? Bool) == true }) ?? wins.first
            winTitle = (fw?["title"] as? String) ?? ""
        }
        let combined = [tabTitle, winTitle].filter { !$0.isEmpty }.joined(separator: " | ")
        return combined.isEmpty ? nil : combined

    case "com.mitchellh.ghostty":
        let script = "if application \"Ghostty\" is running and (count of windows of application \"Ghostty\") > 0 then tell application \"Ghostty\" to return name of front window"
        let (rc, out) = runProcess("/usr/bin/osascript", args: ["-e", script], timeoutSec: 0.45, mergeStderr: false)
        return (rc == 0 && !out.isEmpty) ? out : nil

    default:
        return nil
    }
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
            // Never call no-op `open -a Ghostty --args` when Ghostty is already running: spawn Ghostty binary / new instance
            let ghosttyBins = [
                "/Applications/Ghostty.app/Contents/MacOS/ghostty",
                "\(HOME)/Applications/Ghostty.app/Contents/MacOS/ghostty",
                "/opt/homebrew/bin/ghostty",
                "/usr/local/bin/ghostty",
            ]
            if let gBin = ghosttyBins.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) {
                return spawnDetached(gBin, args: ["-e", "/bin/bash", "-lc", command])
            }
            return false
        }
        let (rc, _) = runProcess("/usr/bin/open", args: ["-na", "Ghostty", "--args", "-e", "/bin/bash", "-lc", command], timeoutSec: 5.0)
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
        guard let wezBin = findWezTermBinary() else { return false }
        if running.contains("wezterm") {
            let (rc, _) = runProcess(wezBin, args: ["cli", "spawn", "--", "/bin/bash", "-lc", command], timeoutSec: 3.0)
            if rc == 0 {
                activateAppByBundleId("com.github.wez.wezterm")
                return true
            }
        }
        return spawnDetached(wezBin, args: ["start", "--", "/bin/bash", "-lc", command])
    }

    func tryKitty() -> Bool {
        guard appReadyToLaunch("kitty") || findKittyBinary() != nil else { return false }
        if running.contains("kitty"), let kittenBin = findKittenBinary() {
            let (rc, _) = runProcess(kittenBin, args: ["@", "launch", "--type=tab", "--", "/bin/bash", "-lc", command], timeoutSec: 3.0)
            if rc == 0 {
                activateAppByBundleId("net.kovidgoyal.kitty")
                return true
            }
        }
        if let kittyBin = findKittyBinary() {
            return spawnDetached(kittyBin, args: ["--", "/bin/bash", "-lc", command])
        }
        return false
    }

    func tryAlacritty() -> Bool {
        guard appReadyToLaunch("Alacritty") || findAlacrittyBinary() != nil else { return false }
        guard let alacBin = findAlacrittyBinary() else { return false }
        if running.contains("alacritty") {
            let (rc, _) = runProcess(alacBin, args: ["msg", "create-window", "-e", "/bin/bash", "-lc", command], timeoutSec: 3.0)
            if rc == 0 {
                activateAppByBundleId("org.alacritty")
                return true
            }
        }
        return spawnDetached(alacBin, args: ["-e", "/bin/bash", "-lc", command])
    }

    func tryWarp() -> Bool {
        guard appReadyToLaunch("Warp") || appReadyToLaunch("WarpPreview") else { return false }
        let warpDir = "\(HOME)/.warp/launch_configurations"
        do {
            try FileManager.default.createDirectory(atPath: warpDir, withIntermediateDirectories: true)
            let yamlPath = "\(warpDir)/frontier-session.yaml"
            let escapedCmd = ("/bin/bash -lc " + shellQuote(command)).replacingOccurrences(of: "'", with: "''")
            let yaml = """
            ---
            name: Frontier
            windows:
              - tabs:
                  - layout:
                      cwd: '\(HOME.replacingOccurrences(of: "'", with: "''"))'
                      commands:
                        - exec: '\(escapedCmd)'
            """
            try yaml.write(toFile: yamlPath, atomically: true, encoding: .utf8)
            chmod(yamlPath, 0o600)
            let (rc, _) = runProcess("/usr/bin/open", args: ["warp://launch/frontier-session.yaml"], timeoutSec: 4.0)
            return rc == 0
        } catch {
            return false
        }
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
    case "kitty": appendUnique("kitty")
    case "alacritty": appendUnique("alacritty")
    case "warp": appendUnique("warp")
    case "terminal": appendUnique("terminal")
    default: break
    }
    let allTerminals = ["ghostty", "iterm", "wezterm", "kitty", "alacritty", "warp", "terminal"]
    for t in allTerminals where running.contains(t) {
        appendUnique(t)
    }
    for t in allTerminals {
        appendUnique(t)
    }

    for term in order {
        let ok: Bool
        switch term {
        case "ghostty": ok = tryGhostty()
        case "iterm": ok = tryITerm()
        case "wezterm": ok = tryWezTerm()
        case "kitty": ok = tryKitty()
        case "alacritty": ok = tryAlacritty()
        case "warp": ok = tryWarp()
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
    if let cached = loadCachedStatus(maxAgeSec: 30) {
        return cached
    }
    _ = runProcess("/usr/bin/python3", args: [resolveHelper("cc-port-watcher.py"), "--once"], timeoutSec: 12.0)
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
        mutagenStatus: nil,
        quarantineActive: nil,
        localClaudeRunning: false,
        localClaudeAppRunning: false,
        localBrowserExtRunning: false,
        cuaInstalled: false,
        cuaBridgeEnabled: true,
        cuaBridgeLive: false,
        mirroredPorts: [],
        portMappings: [:],
        portOwners: [:],
        vpsAgentsCount: 0,
        claudeProcesses: 0,
        claudeLoggedIn: nil,
        claudeEmail: nil,
        serverProjects: [],
        tmuxSessions: [],
        tmuxSessionDetails: [],
        tmuxClientsCount: 0,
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
    var urlString: String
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

        statusLabel = NSTextField(wrappingLabelWithString: tr("Запускаю Wi-Fi превью…", "Starting Wi-Fi preview…"))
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
        urlField.font = NSFont.monospacedSystemFont(ofSize: 11.0, weight: .medium)
        urlField.alignment = .center
        urlField.lineBreakMode = .byTruncatingMiddle
        urlField.isSelectable = true
        urlField.frame = NSRect(x: 12, y: 58, width: 244, height: 18)
        urlField.isHidden = true
        root.addSubview(urlField)

        noteField = NSTextField(labelWithString: tr("Только ваш Wi-Fi · авто-стоп через 30 мин", "Local Wi-Fi only · auto-stops in 30 min"))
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

    func showReady(url: String? = nil) {
        if let u = url, !u.isEmpty {
            self.urlString = u
            self.urlField.stringValue = u
        }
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

// MARK: - Native Server Folder Browser Window

struct RemoteDirListResponse: Codable {
    var path: String
    var dirs: [String]
}

class ServerFolderBrowserWindowController: NSWindowController, NSTableViewDataSource, NSTableViewDelegate {
    private var currentPath: String = "/home/claude/projects"
    private var dirs: [String] = []
    private var isLoading: Bool = false
    private var loadGen: Int = 0

    private var upBtn: NSButton!
    private var pathLabel: NSTextField!
    private var spinner: NSProgressIndicator!
    private var tableView: NSTableView!
    private var statusField: NSTextField!
    private var openBtn: NSButton!

    var onOpenDir: ((String) -> Void)?

    convenience init(initialPath: String = "/home/claude/projects") {
        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 490, height: 390),
            styleMask: [.titled, .closable, .resizable],
            backing: .buffered,
            defer: false
        )
        win.title = tr("Выбрать папку на сервере", "Choose Server Folder")
        win.minSize = NSSize(width: 420, height: 300)
        win.isReleasedWhenClosed = false
        win.center()
        self.init(window: win)
        self.currentPath = isValidServerDirPath(initialPath) ? initialPath : "/home/claude/projects"
        buildUI()
        loadDirectory(self.currentPath)
    }

    private func buildUI() {
        guard let content = window?.contentView else { return }
        content.wantsLayer = true

        upBtn = NSButton(title: tr("↑ Вверх", "↑ Up"), target: self, action: #selector(goUp))
        upBtn.bezelStyle = .rounded
        upBtn.translatesAutoresizingMaskIntoConstraints = false

        pathLabel = NSTextField(labelWithString: currentPath)
        pathLabel.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .medium)
        pathLabel.lineBreakMode = .byTruncatingMiddle
        pathLabel.translatesAutoresizingMaskIntoConstraints = false

        spinner = NSProgressIndicator()
        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isDisplayedWhenStopped = false
        spinner.translatesAutoresizingMaskIntoConstraints = false

        let newFolderBtn = NSButton(title: tr("+ Новая папка…", "+ New Folder…"), target: self, action: #selector(createFolder))
        newFolderBtn.bezelStyle = .rounded
        newFolderBtn.translatesAutoresizingMaskIntoConstraints = false

        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.borderType = .bezelBorder
        scroll.translatesAutoresizingMaskIntoConstraints = false

        tableView = NSTableView()
        let col = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("FolderCol"))
        col.title = tr("Папки", "Folders")
        tableView.addTableColumn(col)
        tableView.headerView = nil
        tableView.rowHeight = 26
        tableView.usesAlternatingRowBackgroundColors = true
        tableView.dataSource = self
        tableView.delegate = self
        tableView.target = self
        tableView.doubleAction = #selector(doubleClickRow)
        scroll.documentView = tableView

        statusField = NSTextField(labelWithString: "")
        statusField.font = NSFont.systemFont(ofSize: 11.5)
        statusField.textColor = .secondaryLabelColor
        statusField.lineBreakMode = .byTruncatingTail
        statusField.translatesAutoresizingMaskIntoConstraints = false

        let cancelBtn = NSButton(title: tr("Отмена", "Cancel"), target: self, action: #selector(cancelBrowse))
        cancelBtn.bezelStyle = .rounded
        cancelBtn.keyEquivalent = "\u{1b}"
        cancelBtn.translatesAutoresizingMaskIntoConstraints = false

        openBtn = NSButton(title: tr("Открыть в Claude", "Open in Claude"), target: self, action: #selector(confirmOpen))
        openBtn.bezelStyle = .rounded
        openBtn.keyEquivalent = "\r"
        openBtn.translatesAutoresizingMaskIntoConstraints = false

        for v in [upBtn!, pathLabel!, spinner!, newFolderBtn, scroll, statusField!, cancelBtn, openBtn!] {
            content.addSubview(v)
        }

        NSLayoutConstraint.activate([
            upBtn.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 14),
            upBtn.topAnchor.constraint(equalTo: content.topAnchor, constant: 12),

            pathLabel.leadingAnchor.constraint(equalTo: upBtn.trailingAnchor, constant: 10),
            pathLabel.centerYAnchor.constraint(equalTo: upBtn.centerYAnchor),
            pathLabel.trailingAnchor.constraint(lessThanOrEqualTo: spinner.leadingAnchor, constant: -8),

            spinner.centerYAnchor.constraint(equalTo: upBtn.centerYAnchor),
            spinner.trailingAnchor.constraint(equalTo: newFolderBtn.leadingAnchor, constant: -8),

            newFolderBtn.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -14),
            newFolderBtn.centerYAnchor.constraint(equalTo: upBtn.centerYAnchor),

            scroll.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 14),
            scroll.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -14),
            scroll.topAnchor.constraint(equalTo: upBtn.bottomAnchor, constant: 10),
            scroll.bottomAnchor.constraint(equalTo: openBtn.topAnchor, constant: -12),

            statusField.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 14),
            statusField.centerYAnchor.constraint(equalTo: openBtn.centerYAnchor),
            statusField.trailingAnchor.constraint(lessThanOrEqualTo: cancelBtn.leadingAnchor, constant: -10),

            cancelBtn.trailingAnchor.constraint(equalTo: openBtn.leadingAnchor, constant: -8),
            cancelBtn.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -12),

            openBtn.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -14),
            openBtn.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -12),
        ])
    }

    func loadDirectory(_ targetPath: String, selectName: String? = nil) {
        let safePath = isValidServerDirPath(targetPath) ? targetPath : "/home/claude"
        loadGen += 1
        let gen = loadGen
        isLoading = true
        spinner.startAnimation(nil)
        statusField.stringValue = tr("Загружаю папки…", "Loading folders…")
        pathLabel.stringValue = safePath
        upBtn.isEnabled = (safePath != "/home/claude")

        let pyCode = """
        import json, os, sys
        home = os.path.realpath('/home/claude')
        req = sys.argv[1] if len(sys.argv) > 1 else home
        if not os.path.isdir(req):
            req = home
        rp = os.path.realpath(req)
        if rp != home and not rp.startswith(home + '/'):
            rp = home
        dirs = []
        try:
            for en in sorted(os.listdir(rp), key=lambda s: s.lower()):
                if not en or en.startswith('.'):
                    continue
                full = os.path.join(rp, en)
                if os.path.islink(full) or not os.path.isdir(full):
                    continue
                if os.path.realpath(full).startswith(home + '/'):
                    dirs.append(en)
        except OSError:
            pass
        print(json.dumps({'path': rp, 'dirs': dirs[:200]}))
        """

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let remoteCmd = "/usr/bin/python3 -I -c \(shellQuote(pyCode)) \(shellQuote(safePath))"
            let (rc, out) = runProcess("/usr/bin/ssh", args: ["-n", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", sshAlias(), remoteCmd], timeoutSec: 8.0, mergeStderr: false)
            DispatchQueue.main.async {
                guard let self = self, self.loadGen == gen else { return }
                self.isLoading = false
                self.spinner.stopAnimation(nil)
                if rc == 0,
                   let data = out.data(using: .utf8),
                   let resp = try? JSONDecoder().decode(RemoteDirListResponse.self, from: data),
                   isValidServerDirPath(resp.path) {
                    self.currentPath = resp.path
                    self.dirs = resp.dirs
                    self.pathLabel.stringValue = resp.path
                    self.upBtn.isEnabled = (resp.path != "/home/claude")
                    self.tableView.reloadData()
                    if let sel = selectName, let idx = self.dirs.firstIndex(of: sel) {
                        self.tableView.selectRowIndexes(IndexSet(integer: idx), byExtendingSelection: false)
                        self.tableView.scrollRowToVisible(idx)
                    } else {
                        self.tableView.deselectAll(nil)
                    }
                    self.updateStatusLine()
                } else {
                    self.statusField.stringValue = tr("Не удалось прочитать список папок сервера", "Could not list server folders")
                }
            }
        }
    }

    private func selectedTargetPath() -> String {
        let row = tableView.selectedRow
        if row >= 0 && row < dirs.count {
            let child = currentPath == "/home/claude"
                ? "/home/claude/\(dirs[row])"
                : "\(currentPath)/\(dirs[row])"
            if isValidServerDirPath(child) {
                return child
            }
        }
        return currentPath
    }

    private func updateStatusLine() {
        let target = selectedTargetPath()
        statusField.stringValue = tr("Откроется: \(displayTildePath(target))", "Will open: \(displayTildePath(target))")
    }

    func numberOfRows(in tableView: NSTableView) -> Int {
        return dirs.count
    }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        let id = NSUserInterfaceItemIdentifier("FolderCell")
        let cell: NSTableCellView
        if let reused = tableView.makeView(withIdentifier: id, owner: self) as? NSTableCellView {
            cell = reused
        } else {
            cell = NSTableCellView()
            cell.identifier = id
            let iv = NSImageView()
            iv.translatesAutoresizingMaskIntoConstraints = false
            let tf = NSTextField(labelWithString: "")
            tf.font = NSFont.systemFont(ofSize: 13)
            tf.lineBreakMode = .byTruncatingTail
            tf.translatesAutoresizingMaskIntoConstraints = false
            cell.addSubview(iv)
            cell.addSubview(tf)
            cell.imageView = iv
            cell.textField = tf
            NSLayoutConstraint.activate([
                iv.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 6),
                iv.centerYAnchor.constraint(equalTo: cell.centerYAnchor),
                iv.widthAnchor.constraint(equalToConstant: 16),
                iv.heightAnchor.constraint(equalToConstant: 16),
                tf.leadingAnchor.constraint(equalTo: iv.trailingAnchor, constant: 7),
                tf.trailingAnchor.constraint(equalTo: cell.trailingAnchor, constant: -6),
                tf.centerYAnchor.constraint(equalTo: cell.centerYAnchor),
            ])
        }
        cell.imageView?.image = NSImage(named: NSImage.folderName)
        cell.textField?.stringValue = dirs[row]
        return cell
    }

    func tableViewSelectionDidChange(_ notification: Notification) {
        updateStatusLine()
    }

    @objc private func doubleClickRow() {
        let row = tableView.clickedRow
        guard row >= 0 && row < dirs.count else { return }
        let next = "\(currentPath)/\(dirs[row])"
        if isValidServerDirPath(next) {
            loadDirectory(next)
        }
    }

    @objc private func goUp() {
        guard currentPath != "/home/claude" else { return }
        let parent = (currentPath as NSString).deletingLastPathComponent
        loadDirectory(isValidServerDirPath(parent) ? parent : "/home/claude")
    }

    @objc private func createFolder() {
        let alert = NSAlert()
        alert.messageText = tr("Новая папка на сервере", "New Server Folder")
        alert.informativeText = tr("Создать в \(currentPath):", "Create inside \(currentPath):")
        let tf = NSTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        tf.placeholderString = "my-project"
        alert.accessoryView = tf
        alert.addButton(withTitle: tr("Создать", "Create"))
        alert.addButton(withTitle: tr("Отмена", "Cancel"))
        window?.makeKeyAndOrderFront(nil)
        let resp = alert.runModal()
        guard resp == .alertFirstButtonReturn else { return }
        let rawName = tf.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !rawName.isEmpty,
              rawName.count <= 64,
              !rawName.hasPrefix("."),
              rawName != "..",
              !rawName.contains("/"),
              rawName.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7F }) else {
            statusField.stringValue = tr("Недопустимое имя папки", "Invalid folder name")
            return
        }
        let target = "\(currentPath)/\(rawName)"
        guard isValidServerDirPath(target) else { return }
        spinner.startAnimation(nil)
        let pyMk = "import os, sys; p = sys.argv[1]; home = os.path.realpath('/home/claude'); par = os.path.realpath(os.path.dirname(p)); assert par == home or par.startswith(home + '/'); os.makedirs(p, exist_ok=True)"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let remoteCmd = "/usr/bin/python3 -I -c \(shellQuote(pyMk)) \(shellQuote(target))"
            let (rc, _) = runProcess("/usr/bin/ssh", args: ["-n", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", sshAlias(), remoteCmd], timeoutSec: 8.0)
            DispatchQueue.main.async {
                guard let self = self else { return }
                if rc == 0 {
                    self.loadDirectory(self.currentPath, selectName: rawName)
                } else {
                    self.spinner.stopAnimation(nil)
                    self.statusField.stringValue = tr("Не удалось создать папку", "Could not create folder")
                }
            }
        }
    }

    @objc private func cancelBrowse() {
        window?.close()
    }

    @objc private func confirmOpen() {
        let target = selectedTargetPath()
        window?.close()
        if isValidServerDirPath(target) {
            onOpenDir?(target)
        }
    }
}

// MARK: - AppDelegate

class AppDelegate: NSObject, NSApplicationDelegate, NSPopoverDelegate, NSMenuDelegate, UNUserNotificationCenterDelegate {
    var statusItem: NSStatusItem!
    var mainMenu: NSMenu!
    var uiTimer: Timer?
    var pasteStateTimer: Timer?
    var latest: FrontierStatus?
    var isProbing = false
    var isSmartPasting = false
    var isTogglingRouting = false
    var isSigningOut = false
    var notificationsConfigured = false

    // Subtle inline status bar icon activity morph (zero floating pills, zero text width shift)
    var transientBadge: (symbol: String, tint: NSColor?)?
    var badgeResetWork: DispatchWorkItem?

    // Local-only pasteboard kind cache (zero background uploads)
    var lastChangeCount: Int = -1
    var cachedPasteboardKind: PasteboardContentKind = .other

    // 0.5s TTL cache for active terminal tab title so local non-VPS tabs never have Cmd+V armed
    var cachedTabTitle: (bundleId: String, pid: pid_t, title: String?, fetchedAt: Date)?
    var isFetchingTabTitle = false

    // Wake & network roaming monitor (all mutable state accessed strictly on netQueue)
    let pathMonitor = NWPathMonitor()
    let netQueue = DispatchQueue(label: "com.frontier.netmonitor", qos: .utility)
    var lastNetSignature: String?
    var pendingHealWork: DispatchWorkItem?
    var lastHealTime: Date = .distantPast

    // Zero-TCC dynamic Cmd+V hotkey (armed ONLY while a remote VPS terminal tab is active + image/files on pasteboard)
    var hotKeyEventHandler: EventHandlerRef?
    var cmdVHotKeyRef: EventHotKeyRef?

    // Managed in-app QR phone preview popover + active bridge LAN QR proxies (kept alive after popover closes)
    var qrPopover: NSPopover?
    var activeQrProxies: [Int: (url: String, startedAt: Date)] = [:]
    var folderBrowserWC: ServerFolderBrowserWindowController?

    // Local inline badge & desktop notification socket (`~/.frontier/ui.sock`, 0600)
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

        configureNotificationsIfNeeded()
        setupWakeAndNetworkHealing()
        setupFrontmostAppObserver()
        startUISocketServer()

        gHotKeyDelegate = self
        installHotKeyHandler()
        refreshUI()

        uiTimer = Timer.scheduledTimer(withTimeInterval: 4.0, repeats: true) { [weak self] _ in
            self?.refreshUI()
        }

        syncPasteStateTimer()

        let isLaunchdManaged = (ProcessInfo.processInfo.environment["XPC_SERVICE_NAME"] == "com.frontier.menubar")
        if !isLaunchdManaged && !CommandLine.arguments.contains("--background") {
            resumeIfOffAndPopMenu()
        }
    }

    func canUseUserNotifications() -> Bool {
        return Bundle.main.bundleIdentifier != nil && Bundle.main.bundleURL.pathExtension == "app"
    }

    func configureNotificationsIfNeeded() {
        guard canUseUserNotifications(), !notificationsConfigured else { return }
        notificationsConfigured = true
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        center.requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    func postNativeNotification(title: String, subtitle: String?, message: String, session: String?) {
        guard canUseUserNotifications() else { return }
        configureNotificationsIfNeeded()
        let content = UNMutableNotificationContent()
        content.title = title.isEmpty ? "Frontier" : title
        if let sub = subtitle, !sub.isEmpty {
            content.subtitle = sub
        }
        content.body = message
        content.sound = .default
        if let sess = session, isValidSessionName(sess) {
            content.userInfo = ["session": sess]
        }
        let req = UNNotificationRequest(
            identifier: "frontier-\(UUID().uuidString)",
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(req, withCompletionHandler: nil)
    }

    func handleIncomingDesktopNotification(title: String?, subtitle: String?, message: String?, session: String?) {
        let cleanTitle = (title ?? "Frontier").trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanSubtitle = subtitle?.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanMsg = (message ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanSess = session?.trimmingCharacters(in: .whitespacesAndNewlines)
        let validSess = (cleanSess != nil && isValidSessionName(cleanSess!)) ? cleanSess : nil

        let frontApp = NSWorkspace.shared.frontmostApplication
        let frontBid = frontApp?.bundleIdentifier
        let frontPid = frontApp?.processIdentifier ?? 0

        if let sess = validSess, let bid = frontBid, isSupportedTerminalBundleId(bid) {
            let cgTitle = frontmostWindowTitle(pid: frontPid)
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                let activeTitle = cgTitle ?? queryActiveTerminalTabTitle(bundleId: bid)
                if let t = activeTitle, !t.isEmpty,
                   (extractVpsSessionFromTitle(t) == sess || titleMatchesVpsSession(t, sessionName: sess, exactOnly: true)) {
                    // User is already focused on this session tab — suppress redundant banner
                    return
                }
                DispatchQueue.main.async {
                    self?.postNativeNotification(title: cleanTitle, subtitle: cleanSubtitle, message: cleanMsg, session: validSess)
                }
            }
            return
        }

        postNativeNotification(title: cleanTitle, subtitle: cleanSubtitle, message: cleanMsg, session: validSess)
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .sound])
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        if let sess = response.notification.request.content.userInfo["session"] as? String,
           isValidSessionName(sess) {
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                _ = self?.focusExistingSessionTerminal(sess, exactOnly: true)
            }
        }
        completionHandler()
    }

    func resumeIfOffAndPopMenu() {
        if isServerConfigured() && !isWrapClaudeEnabled() && !isTogglingRouting {
            toggleServerRouting()
        }
        popStatusMenu()
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        resumeIfOffAndPopMenu()
        return false
    }

    func popStatusMenu() {
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { [weak self] in
            guard let self = self else { return }
            self.refreshUI()
            NSApp.activate(ignoringOtherApps: true)
            self.statusItem?.button?.performClick(nil)
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        stopAllQrProxies()
        pasteStateTimer?.invalidate()
        pasteStateTimer = nil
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
                    let msgType = (msg.type ?? "").lowercased()
                    let style = (msg.style ?? "info").lowercased()
                    DispatchQueue.main.async {
                        if msgType == "qr_proxy_stopped" {
                            if let rp = msg.remote_port {
                                self.activeQrProxies.removeValue(forKey: rp)
                            }
                            return
                        }
                        if msgType == "notify" {
                            self.handleIncomingDesktopNotification(
                                title: msg.title,
                                subtitle: msg.subtitle,
                                message: msg.message,
                                session: msg.session
                            )
                            return
                        }
                        switch style {
                        case "open_menu":
                            self.resumeIfOffAndPopMenu()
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
            let ifaces = path.availableInterfaces
                .map { $0.name }
                .filter { isRelevantNetworkInterface($0) }
                .sorted()
                .joined(separator: ",")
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
        cachedTabTitle = nil
        syncPasteStateTimer()
    }

    func isSupportedTerminalFrontmost() -> Bool {
        guard let bid = NSWorkspace.shared.frontmostApplication?.bundleIdentifier else {
            return false
        }
        return isSupportedTerminalBundleId(bid)
    }

    func syncPasteStateTimer() {
        let shouldPoll = isServerConfigured() && isWrapClaudeEnabled() && isSupportedTerminalFrontmost()
        if shouldPoll {
            if pasteStateTimer == nil {
                pasteStateTimer = Timer.scheduledTimer(withTimeInterval: 0.15, repeats: true) { [weak self] _ in
                    self?.updateDynamicCmdVHotkey()
                }
            }
            updateDynamicCmdVHotkey()
        } else {
            pasteStateTimer?.invalidate()
            pasteStateTimer = nil
            cachedTabTitle = nil
            disarmCmdVHotkey()
        }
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
            if !force && Date().timeIntervalSince(self.lastHealTime) < 12.0 {
                return
            }
            self.lastHealTime = Date()
            // Send non-destructive SIGUSR1 in-band probe to cc-vps-link first; if a fresh post-poke
            // PONG confirms the link survived the network blip, skip running frontier-shell --reconnect.
            let pokeEpoch = Date().timeIntervalSince1970
            let poked = pokeVpsLinkSupervisor()
            if !force && poked {
                Thread.sleep(forTimeInterval: 2.2)
                if readVpsLinkLastPongEpoch() >= pokeEpoch - 0.1 {
                    DispatchQueue.main.async { self.refreshUI() }
                    return
                }
            }
            let args = force ? ["--reconnect", "--force"] : ["--reconnect", "--no-restart-watcher"]
            _ = runProcess(resolveHelper("frontier-shell"), args: args, timeoutSec: 25.0)
            DispatchQueue.main.async { self.refreshUI() }
        }
        pendingHealWork = work
        netQueue.asyncAfter(deadline: .now() + 2.0, execute: work)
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

    func refreshCachedTabTitleAsync(bundleId bid: String, pid: pid_t) {
        guard !isFetchingTabTitle else { return }
        isFetchingTabTitle = true
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let title = queryActiveTerminalTabTitle(bundleId: bid)
            let now = Date()
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.isFetchingTabTitle = false
                self.cachedTabTitle = (bundleId: bid, pid: pid, title: title, fetchedAt: now)
                self.updateDynamicCmdVHotkey()
            }
        }
    }

    func isTargetTerminalFrontmost() -> Bool {
        guard let app = NSWorkspace.shared.frontmostApplication,
              let bid = app.bundleIdentifier else {
            return false
        }
        guard isSupportedTerminalBundleId(bid) else { return false }
        let pid = app.processIdentifier

        // Fast path: if macOS exposes the active window title directly, trust it immediately
        if let cgTitle = frontmostWindowTitle(pid: pid), !cgTitle.isEmpty {
            return cgTitle.contains("[VPS") || cgTitle.contains("frontier-vps")
        }

        // For terminals with tab-title query APIs (Terminal, iTerm2, WezTerm, Kitty, Ghostty):
        // cache active tab title with 0.5s TTL so local non-VPS tabs NEVER have Cmd+V armed or swallowed.
        if isQueryableTabTitleTerminal(bid) {
            let now = Date()
            if let entry = cachedTabTitle, entry.bundleId == bid, entry.pid == pid {
                let ttlSec: TimeInterval = (entry.title == nil) ? 8.0 : 0.5
                if now.timeIntervalSince(entry.fetchedAt) >= ttlSec {
                    refreshCachedTabTitleAsync(bundleId: bid, pid: pid)
                }
                if let ttl = entry.title, !ttl.isEmpty {
                    return ttl.contains("[VPS") || ttl.contains("frontier-vps")
                }
                // Automation/CLI returned nil (e.g., Automation TCC denied or no windows): fall back conservatively to client lease
                if let leaseMatch = hasLiveClientLease(forBundleId: bid) {
                    return leaseMatch
                }
                return false
            }
            // No cached title yet for this terminal activation: fetch asynchronously and do not arm prematurely
            refreshCachedTabTitleAsync(bundleId: bid, pid: pid)
            return false
        }

        // Terminals without tab-title query API (Warp, Alacritty, Rio, Tabby): disambiguate via live client leases
        if let leaseMatch = hasLiveClientLease(forBundleId: bid) {
            return leaseMatch
        }
        return hasAttachedRemoteSession()
    }

    func hasAttachedRemoteSession() -> Bool {
        guard let st = latest, st.online else { return false }
        if let clients = st.tmuxClientsCount {
            return clients > 0
        }
        return !(st.tmuxSessions?.isEmpty ?? true)
    }

    func updateDynamicCmdVHotkey() {
        guard isServerConfigured() && isWrapClaudeEnabled() else {
            disarmCmdVHotkey()
            return
        }
        let kind = classifyLocalPasteboard()
        // Short-circuit BEFORE querying terminal tab titles so plain-text clipboards never spawn osascript/CLI probes
        guard (kind == .image || kind == .files) && hasAttachedRemoteSession() else {
            disarmCmdVHotkey()
            return
        }
        if isTargetTerminalFrontmost() {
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
        guard (kind == .image || kind == .files), isTargetTerminalFrontmost(), hasAttachedRemoteSession() else {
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
        let cachedTtl = (cachedTabTitle?.bundleId == frontBid && cachedTabTitle?.pid == frontPid) ? cachedTabTitle?.title : nil
        isSmartPasting = true
        setTransientBadge("arrow.triangle.2.circlepath")

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let title = cgTitle ?? queryActiveTerminalTabTitle(bundleId: frontBid) ?? cachedTtl
            if let t = title, !t.isEmpty, !t.contains("[VPS") && !t.contains("frontier-vps") {
                // Active tab in this terminal window is local — never inject into a background remote tab
                DispatchQueue.main.async {
                    guard let self = self else { return }
                    self.cachedTabTitle = (bundleId: frontBid, pid: frontPid, title: t, fetchedAt: Date())
                    self.isSmartPasting = false
                    self.clearTransientBadge()
                    self.disarmCmdVHotkey()
                }
                return
            }
            var args: [String] = []
            if let t = title, let sess = extractVpsSessionFromTitle(t) {
                args = ["--session", sess]
            }
            let (rc, _) = runProcess(resolveHelper("cc-smart-paste"), args: args, timeoutSec: 45.0)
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
            if st.online && st.hygieneOk {
                btn.image = symbolImage(st.claudeLoggedIn == false ? "terminal" : "terminal.fill")
                let label = st.claudeLoggedIn == false
                    ? tr("Frontier · \(country) · нужен вход", "Frontier · \(country) · Sign in required")
                    : "Frontier · \(country)"
                btn.toolTip = label
                btn.setAccessibilityLabel(label)
            } else if st.online {
                btn.image = symbolImage("exclamationmark.triangle.fill", tinted: .systemOrange)
                let label = tr("Frontier · проверьте сервер", "Frontier · Check server")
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
            self.syncPasteStateTimer()
            return
        }
        if let st = loadCachedStatus(maxAgeSec: 20) {
            self.latest = st
            self.updateStatusBarAppearance()
            self.syncPasteStateTimer()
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
                self.syncPasteStateTimer()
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
        let hasAttachedClient = (latest?.tmuxClientsCount ?? 0) > 0
        setTransientBadge("arrow.triangle.2.circlepath")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var uploadedPaths: [String] = []
            for u in items {
                let args = hasAttachedClient ? ["--paste", "--", u.path] : ["--", u.path]
                let (rc, out) = runProcess(resolveHelper("cc-push-drop-file"), args: args, timeoutSec: 120.0)
                if rc == 0 && !out.isEmpty {
                    uploadedPaths.append(out)
                }
            }
            DispatchQueue.main.async {
                guard let self = self else { return }
                if !uploadedPaths.isEmpty {
                    if !hasAttachedClient {
                        let joined = uploadedPaths.joined(separator: " ")
                        let pb = NSPasteboard.general
                        pb.clearContents()
                        pb.setString(joined, forType: .string)
                        self.lastChangeCount = pb.changeCount
                        self.cachedPasteboardKind = .other
                        self.flashBadge("doc.on.clipboard.fill", tint: .systemGreen, clearAfter: 1.8)
                        self.postNativeNotification(
                            title: tr("Загружено на сервер", "Uploaded to Server"),
                            subtitle: tr("Путь скопирован в буфер обмена", "Remote path copied to clipboard"),
                            message: joined,
                            session: nil
                        )
                    } else {
                        self.flashBadge("checkmark.circle.fill", tint: .systemGreen)
                    }
                } else {
                    self.clearTransientBadge()
                    self.showNativeErrorAlert(
                        tr("Не удалось отправить на сервер", "Upload Failed"),
                        tr("Проверьте соединение с сервером и повторите.", "Check the server connection and try again.")
                    )
                }
            }
        }
    }

    // MARK: - Self-Evident 5-State Native macOS Menu (`menuNeedsUpdate`)

    func addDiagnosticsSection(to menu: NSMenu, status st: FrontierStatus?, allDetails: [TmuxSessionDetail]) {
        menu.addItem(NSMenuItem.separator())
        if let st = st {
            let hygShort = st.hygieneOk ? tr("сервер проверен", "server verified") : tr("проверить сервер", "check server")
            addDisabled(menu, "\(st.targetIp) · \(hygShort)")
            var sysMetrics: [String] = []
            if let freeGb = st.diskFreeGb {
                sysMetrics.append(tr("Диск: \(String(format: "%.1f", freeGb)) ГБ", "Disk: \(String(format: "%.1f", freeGb)) GB free"))
            }
            if let l1 = st.load1 {
                sysMetrics.append(tr("Нагрузка: \(String(format: "%.2f", l1))", "Load: \(String(format: "%.2f", l1))"))
            }
            if !sysMetrics.isEmpty {
                addDisabled(menu, sysMetrics.joined(separator: " · "))
            }
        }

        if !allDetails.isEmpty {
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
            menu.addItem(stopSessParent)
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
            addHideIconItem(to: menu)
            return
        }

        let wrapEnabled = isWrapClaudeEnabled()
        // State 1: Turned Off — never read stale cached status or re-arm hotkeys/diagnostics
        if !wrapEnabled {
            latest = nil
            updateStatusBarAppearance()
            updateDynamicCmdVHotkey()
            addDisabled(menu, tr("Frontier выключен", "Frontier Off"))
            menu.addItem(NSMenuItem.separator())
            menu.addItem(makeItem(tr("Включить Frontier", "Turn On Frontier"), action: #selector(toggleServerRouting)))
            menu.addItem(NSMenuItem.separator())
            addHideIconItem(to: menu)
            return
        }

        let st = loadCachedStatus(maxAgeSec: 60) ?? latest
        latest = st
        updateStatusBarAppearance()

        let showDiagnostics = NSEvent.modifierFlags.contains(.option)
        let activeTransfers = loadActiveFolderTransfers()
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
            addActiveTransfersSection(to: menu, transfers: activeTransfers, openFolderOnClick: false)
            menu.addItem(NSMenuItem.separator())
            menu.addItem(makeItem(tr("Переподключить", "Reconnect"), action: #selector(forceReconnect)))
            if showDiagnostics {
                addDiagnosticsSection(to: menu, status: st, allDetails: allDetails)
            }
            menu.addItem(NSMenuItem.separator())
            menu.addItem(makeItem(tr("Выключить Frontier", "Turn Off Frontier"), action: #selector(toggleServerRouting)))
            if showDiagnostics {
                addHideIconItem(to: menu)
            }
            return
        }

        // State 3: Online, Sign-in Needed
        if st.claudeLoggedIn == false {
            addDisabled(menu, "\(country) · \(tr("нужен вход", "Sign in required"))")
            if !st.hygieneOk {
                menu.addItem(makeItem(tr("Проверить сервер…", "Check Server…"), action: #selector(openHygieneCheck)))
            }
            addActiveTransfersSection(to: menu, transfers: activeTransfers, openFolderOnClick: false)
            menu.addItem(NSMenuItem.separator())
            menu.addItem(makeItem(tr("Войти в Claude…", "Sign in to Claude…"), action: #selector(openLoginInTerminal)))
            menu.addItem(makeItem("claude.ai", action: #selector(openAuthBrowser)))
            if showDiagnostics {
                addDiagnosticsSection(to: menu, status: st, allDetails: allDetails)
            }
            menu.addItem(NSMenuItem.separator())
            menu.addItem(makeItem(tr("Выключить Frontier", "Turn Off Frontier"), action: #selector(toggleServerRouting)))
            if showDiagnostics {
                addHideIconItem(to: menu)
            }
            return
        }

        // State 4: Online & Signed In
        if let rtt = st.rttMs {
            addDisabled(menu, "\(country) · \(rtt) \(tr("мс", "ms"))")
        } else {
            addDisabled(menu, country)
        }
        if let em = st.claudeEmail?.trimmingCharacters(in: .whitespacesAndNewlines), !em.isEmpty {
            addDisabled(menu, em)
        }

        if !st.hygieneOk {
            menu.addItem(makeItem(tr("Проверить сервер…", "Check Server…"), action: #selector(openHygieneCheck)))
        }

        if let freeGb = st.diskFreeGb, freeGb < 5.0 {
            addDisabled(
                menu,
                tr("⚠️ Мало места на сервере: \(String(format: "%.1f", freeGb)) ГБ", "⚠️ Low server disk: \(String(format: "%.1f", freeGb)) GB free")
            )
        }

        // Active server sessions directly clickable at top (project sessions prioritized; capped at 5 with overflow submenu)
        let sortedDetails = allDetails.sorted { a, b in
            let ag = isGenericSessionName(a.name) ? 1 : 0
            let bg = isGenericSessionName(b.name) ? 1 : 0
            if ag != bg { return ag < bg }
            return a.name.localizedCaseInsensitiveCompare(b.name) == .orderedAscending
        }
        if !sortedDetails.isEmpty {
            menu.addItem(NSMenuItem.separator())
            for s in sortedDetails.prefix(5) {
                let it = makeItem(formatOpenWindowTitle(session: s), action: #selector(openTmuxSession(_:)))
                it.representedObject = s.name
                menu.addItem(it)

                let killAlt = makeItem(
                    tr("Завершить «\(s.name)»", "Close \"\(s.name)\""),
                    action: #selector(closeTmuxSession(_:))
                )
                killAlt.keyEquivalentModifierMask = [.option]
                killAlt.isAlternate = true
                killAlt.representedObject = s.name
                menu.addItem(killAlt)
            }
            if sortedDetails.count > 5 {
                let allSub = NSMenu()
                for s in sortedDetails {
                    let it = makeItem(formatOpenWindowTitle(session: s), action: #selector(openTmuxSession(_:)))
                    it.representedObject = s.name
                    allSub.addItem(it)

                    let killAlt = makeItem(
                        tr("Завершить «\(s.name)»", "Close \"\(s.name)\""),
                        action: #selector(closeTmuxSession(_:))
                    )
                    killAlt.keyEquivalentModifierMask = [.option]
                    killAlt.isAlternate = true
                    killAlt.representedObject = s.name
                    allSub.addItem(killAlt)
                }
                let moreItem = NSMenuItem(
                    title: "\(tr("Все открытые окна", "All Open Windows")) (\(sortedDetails.count))",
                    action: nil,
                    keyEquivalent: ""
                )
                moreItem.submenu = allSub
                menu.addItem(moreItem)
            }
        }

        addActiveTransfersSection(to: menu, transfers: activeTransfers, openFolderOnClick: true)

        menu.addItem(NSMenuItem.separator())

        let newTermItem = makeItem(tr("Новый терминал", "New Terminal"), action: #selector(openPrimaryTerminal))
        newTermItem.keyEquivalent = "n"
        newTermItem.keyEquivalentModifierMask = [.command]
        menu.addItem(newTermItem)

        let newParallelAlt = makeItem(tr("Новое параллельное окно", "New Parallel Window"), action: #selector(openNewParallelTerminal))
        newParallelAlt.keyEquivalent = "n"
        newParallelAlt.keyEquivalentModifierMask = [.command, .option]
        newParallelAlt.isAlternate = true
        menu.addItem(newParallelAlt)

        // Native server folder switcher + full server folder browser + one-way Mac folder upload
        let folderSub = NSMenu()
        let projects = (st.serverProjects ?? []).filter { isValidServerDirPath($0.path) && !$0.name.isEmpty }
        for proj in projects {
            let it = makeItem(proj.name, action: #selector(openServerProjectFolder(_:)))
            it.representedObject = proj.path
            folderSub.addItem(it)

            let altCode = makeItem(
                tr("Открыть «\(proj.name)» в VS Code", "Open “\(proj.name)” in VS Code"),
                action: #selector(openServerProjectInVSCode(_:))
            )
            altCode.representedObject = proj.path
            altCode.isAlternate = true
            altCode.keyEquivalentModifierMask = [.option]
            folderSub.addItem(altCode)

            let altNew = makeItem(
                tr("Новое окно в «\(proj.name)»", "New Window in “\(proj.name)”"),
                action: #selector(openNewServerProjectFolder(_:))
            )
            altNew.representedObject = proj.path
            altNew.isAlternate = true
            altNew.keyEquivalentModifierMask = [.option, .shift]
            folderSub.addItem(altNew)
        }
        if !projects.isEmpty {
            folderSub.addItem(NSMenuItem.separator())
        }
        let browseItem = makeItem(tr("Выбрать папку на сервере…", "Choose Server Folder…"), action: #selector(openServerFolderBrowser))
        browseItem.keyEquivalent = "o"
        browseItem.keyEquivalentModifierMask = [.command]
        folderSub.addItem(browseItem)
        folderSub.addItem(makeItem(tr("Загрузить папку с Mac…", "Upload Folder from Mac…"), action: #selector(uploadMacFolderAndOpen)))
        folderSub.addItem(NSMenuItem.separator())
        folderSub.addItem(makeItem(tr("Дать серверу доступ к папке Mac…", "Grant Server Access to Mac Folder…"), action: #selector(grantMacFolderToServer)))

        let folderParent = NSMenuItem(title: tr("Открыть папку", "Open Folder"), action: nil, keyEquivalent: "")
        folderParent.submenu = folderSub
        menu.addItem(folderParent)

        let sharedMacDirs = loadSharedMacDirs()
        if !sharedMacDirs.isEmpty {
            let sharedSub = NSMenu()
            for entry in sharedMacDirs {
                let label = (entry.display?.isEmpty == false) ? entry.display! : displayTildePath(entry.path)
                let revItem = makeItem(label, action: #selector(revealSharedMacFolder(_:)))
                revItem.representedObject = entry.path
                sharedSub.addItem(revItem)

                let revokeAlt = makeItem(
                    tr("Закрыть доступ к «\(label)»", "Revoke Access to “\(label)”"),
                    action: #selector(revokeSharedMacFolder(_:))
                )
                revokeAlt.keyEquivalentModifierMask = [.option]
                revokeAlt.isAlternate = true
                revokeAlt.representedObject = entry.path
                sharedSub.addItem(revokeAlt)
            }
            sharedSub.addItem(NSMenuItem.separator())
            sharedSub.addItem(makeItem(tr("Дать доступ к папке…", "Grant Folder Access…"), action: #selector(grantMacFolderToServer)))
            sharedSub.addItem(makeItem(tr("Закрыть доступ ко всем", "Revoke All"), action: #selector(clearAllSharedMacFolders)))
            let sharedParent = NSMenuItem(
                title: "\(tr("Доступ к папкам Mac", "Shared Mac Folders")) (\(sharedMacDirs.count))",
                action: nil,
                keyEquivalent: ""
            )
            sharedParent.submenu = sharedSub
            menu.addItem(sharedParent)
        }

        menu.addItem(makeItem("claude.ai", action: #selector(openAuthBrowser)))

        pruneExpiredQrProxies(mirroredPorts: Set(st.mirroredPorts))
        if !st.mirroredPorts.isEmpty || !activeQrProxies.isEmpty {
            menu.addItem(NSMenuItem.separator())
            for port in st.mirroredPorts {
                let localPort = st.portMappings?[String(port)] ?? port
                let portSub = NSMenu()
                let openItem = makeItem(tr("Открыть в браузере", "Open in Browser"), action: #selector(openPortOnMac(_:)))
                openItem.tag = port
                portSub.addItem(openItem)

                let qrItem = makeItem(tr("QR-код для телефона…", "Phone QR Code…"), action: #selector(showPortQRPopover(_:)))
                qrItem.tag = port
                portSub.addItem(qrItem)

                let owner = st.portOwners?[String(port)]
                let suffix = owner.map { " (\($0))" } ?? ""
                let portTitle = localPort == port
                    ? "localhost:\(port)\(suffix)"
                    : "localhost:\(localPort) (:\(port))\(suffix)"
                let portParent = NSMenuItem(title: portTitle, action: nil, keyEquivalent: "")
                portParent.submenu = portSub
                menu.addItem(portParent)
            }
            for rPort in activeQrProxies.keys.sorted() {
                let stopQr = makeItem(
                    tr("Превью на iPhone :\(rPort) — остановить", "iPhone preview :\(rPort) — Stop"),
                    action: #selector(stopPortQrProxy(_:))
                )
                stopQr.tag = rPort
                menu.addItem(stopQr)
            }
        }

        menu.addItem(NSMenuItem.separator())
        menu.addItem(makeItem(tr("Сменить аккаунт…", "Switch Account…"), action: #selector(switchClaudeAccount)))

        if showDiagnostics {
            addDiagnosticsSection(to: menu, status: st, allDetails: allDetails)
            menu.addItem(makeItem(tr("Выйти из аккаунта", "Sign Out"), action: #selector(signOutClaudeAccount)))
        }

        menu.addItem(NSMenuItem.separator())
        menu.addItem(makeItem(tr("Выключить Frontier", "Turn Off Frontier"), action: #selector(toggleServerRouting)))
        if showDiagnostics {
            addHideIconItem(to: menu)
        }
    }

    func addActiveTransfersSection(to menu: NSMenu, transfers: [ActiveFolderTransfer], openFolderOnClick: Bool) {
        guard !transfers.isEmpty else { return }
        menu.addItem(NSMenuItem.separator())
        for t in transfers.prefix(5) {
            let item: NSMenuItem
            if openFolderOnClick {
                item = makeItem(formatTransferTitle(t), action: #selector(openServerProjectFolder(_:)))
                item.representedObject = t.remoteDir
            } else {
                item = makeItem(formatTransferTitle(t), action: #selector(watchFolderUpload(_:)))
                item.representedObject = t.slug
            }
            menu.addItem(item)

            let cancelAlt = makeItem(
                tr("Остановить загрузку «\(t.slug)»", "Cancel Upload “\(t.slug)”"),
                action: #selector(cancelFolderUpload(_:))
            )
            cancelAlt.keyEquivalentModifierMask = [.option]
            cancelAlt.isAlternate = true
            cancelAlt.representedObject = t.slug
            menu.addItem(cancelAlt)
        }
    }

    func addHideIconItem(to menu: NSMenu) {
        let hideItem = makeItem(tr("Убрать иконку из меню", "Hide Menu Bar Icon"), action: #selector(stopServicesAndQuit))
        hideItem.keyEquivalent = "q"
        hideItem.keyEquivalentModifierMask = [.command]
        menu.addItem(hideItem)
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

    // MARK: - QR Phone Preview (`start_qr_proxy` / `stop_qr_proxy` over `~/.frontier/mac-bridge-local.sock`)

    func pruneExpiredQrProxies(mirroredPorts: Set<Int>) {
        guard !activeQrProxies.isEmpty else { return }
        let now = Date()
        for (port, info) in activeQrProxies {
            if now.timeIntervalSince(info.startedAt) > 1800.0 || !mirroredPorts.contains(port) {
                activeQrProxies.removeValue(forKey: port)
            }
        }
        if !activeQrProxies.isEmpty {
            DispatchQueue.global(qos: .utility).async { [weak self] in
                guard let resp = sendBridgeRequest(["action": "list_qr_proxies"], timeoutSec: 1.0),
                      (resp["ok"] as? Bool) == true,
                      let livePorts = resp["ports"] as? [Int] else { return }
                let liveSet = Set(livePorts)
                DispatchQueue.main.async {
                    guard let self = self else { return }
                    for p in Array(self.activeQrProxies.keys) where !liveSet.contains(p) {
                        self.activeQrProxies.removeValue(forKey: p)
                    }
                }
            }
        }
    }

    func stopAllQrProxies() {
        let hadProxies = !activeQrProxies.isEmpty
        activeQrProxies.removeAll()
        if hadProxies {
            DispatchQueue.global(qos: .utility).async {
                _ = sendBridgeRequest(["action": "stop_qr_proxy"], timeoutSec: 2.0)
            }
        }
    }

    @objc func stopPortQrProxy(_ sender: NSMenuItem) {
        let rPort = sender.tag
        activeQrProxies.removeValue(forKey: rPort)
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            _ = sendBridgeRequest(["action": "stop_qr_proxy", "remote_port": rPort], timeoutSec: 3.0)
            DispatchQueue.main.async {
                self?.flashBadge("checkmark.circle.fill", tint: .systemGreen, clearAfter: 1.0)
            }
        }
    }

    func popoverDidClose(_ notification: Notification) {
        // Keep the LAN QR proxy alive after popover closes so the user can continue testing on iPhone
        qrPopover = nil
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
        let localPort = latest?.portMappings?[String(port)] ?? port
        guard let lanIP = detectLanIPv4() else {
            showNativeErrorAlert(
                tr("Нет Wi-Fi сети", "No Local Wi-Fi IP"),
                tr("Подключите Mac к Wi-Fi, чтобы открыть сайт на телефоне по QR-коду.", "Connect this Mac to Wi-Fi to preview a server port on your phone.")
            )
            return
        }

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

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let resp = sendBridgeRequest([
                "action": "start_qr_proxy",
                "remote_port": port,
                "local_port": localPort,
                "lan_ip": lanIP,
            ], timeoutSec: 4.0)
            DispatchQueue.main.async {
                guard let self = self else { return }
                if let r = resp, (r["ok"] as? Bool) == true, let url = r["url"] as? String, !url.isEmpty {
                    self.activeQrProxies[port] = (url: url, startedAt: Date())
                    vc.showReady(url: url)
                } else {
                    let errMsg = (resp?["error"] as? String)
                        ?? tr("Порт :\(port) недоступен или мост не запущен", "Port :\(port) unavailable or bridge offline")
                    vc.showError(errMsg)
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
                    self.stopAllQrProxies()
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
                self.syncPasteStateTimer()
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
        let remotePort = sender.tag
        let localPort = latest?.portMappings?[String(remotePort)] ?? remotePort
        DispatchQueue.global().async { _ = runProcess("/usr/bin/open", args: ["http://127.0.0.1:\(localPort)"]) }
    }

    @objc func openHygieneCheck() {
        let cmd = "\(shellQuote(resolveHelper("frontier"))) hygiene; printf 'Enter… '; read -r _"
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

    @objc func openLoginInTerminal() {
        let cmd = "clear 2>/dev/null || true; exec \(shellQuote(resolveHelper("frontier-shell"))) --login-and-start"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if !openCommandInTerminal(cmd) {
                self?.showNativeErrorAlert(tr("Не удалось открыть терминал", "Could Not Open Terminal"), tr("Запустите в терминале: frontier login", "Run in Terminal: frontier login"))
            }
        }
    }

    @objc func switchClaudeAccount() {
        let cmd = "clear 2>/dev/null || true; exec \(shellQuote(resolveHelper("frontier-shell"))) --switch-account"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if !openCommandInTerminal(cmd) {
                self?.showNativeErrorAlert(tr("Не удалось открыть терминал", "Could Not Open Terminal"), tr("Запустите в терминале: frontier switch", "Run in Terminal: frontier switch"))
            }
        }
    }

    @objc func signOutClaudeAccount() {
        guard !isSigningOut else { return }
        isSigningOut = true
        setTransientBadge("arrow.triangle.2.circlepath")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let (rc, out) = runProcess(resolveHelper("frontier"), args: ["logout"], timeoutSec: 25.0)
            let updated = loadCachedStatus(maxAgeSec: 60)
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.isSigningOut = false
                if let u = updated { self.latest = u }
                if rc == 0 {
                    self.flashBadge("checkmark.circle.fill", tint: .systemGreen, clearAfter: 1.4)
                } else {
                    self.clearTransientBadge()
                    self.showNativeErrorAlert(
                        tr("Не удалось выйти из аккаунта", "Sign-Out Failed"),
                        out.isEmpty ? tr("Проверьте соединение с сервером и повторите.", "Check the server connection and try again.") : out
                    )
                }
                self.updateStatusBarAppearance()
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

    @objc func openNewParallelTerminal() {
        let cmd = "clear 2>/dev/null || true; exec \(shellQuote(resolveHelper("frontier-shell"))) --new"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if !openCommandInTerminal(cmd) {
                self?.showNativeErrorAlert(tr("Не удалось открыть терминал", "Could Not Open Terminal"), tr("Запустите в терминале: frontier shell --new", "Run in Terminal: frontier shell --new"))
            }
        }
    }

    func launchServerFolder(_ remotePath: String, forceNew: Bool) {
        guard isValidServerDirPath(remotePath) else { return }
        let extra = forceNew ? "--new " : ""
        let cmd = "clear 2>/dev/null || true; exec \(shellQuote(resolveHelper("frontier-shell"))) \(extra)--dir \(shellQuote(remotePath))"
        let detailsSnapshot = self.latest?.tmuxSessionDetails
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if !forceNew,
               let details = detailsSnapshot,
               let attachedMatch = details.first(where: { $0.cwd == remotePath && $0.attached > 0 && isValidSessionName($0.name) }),
               self?.focusExistingSessionTerminal(attachedMatch.name, exactOnly: true) == true {
                return
            }
            if !openCommandInTerminal(cmd) {
                self?.showNativeErrorAlert(tr("Не удалось открыть папку", "Could Not Open Folder"), remotePath)
            }
        }
    }

    @objc func openServerProjectFolder(_ sender: NSMenuItem) {
        guard let path = sender.representedObject as? String else { return }
        launchServerFolder(path, forceNew: false)
    }

    @objc func openNewServerProjectFolder(_ sender: NSMenuItem) {
        guard let path = sender.representedObject as? String else { return }
        launchServerFolder(path, forceNew: true)
    }

    @objc func openServerProjectInVSCode(_ sender: NSMenuItem) {
        guard let path = sender.representedObject as? String, isValidServerDirPath(path) else { return }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let resp = sendBridgeRequest([
                "action": "open_ide",
                "editor": "code",
                "target_type": "dir",
                "remote_path": path,
            ], timeoutSec: 4.0)
            if (resp?["ok"] as? Bool) == true {
                return
            }
            let alias = sshAlias().addingPercentEncoding(withAllowedCharacters: .urlHostAllowed) ?? sshAlias()
            let encPath = path.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? path
            let uri = "vscode://vscode-remote/ssh-remote+\(alias)\(encPath)"
            let (rc, _) = runProcess("/usr/bin/open", args: [uri], timeoutSec: 5.0)
            if rc != 0 {
                self?.showNativeErrorAlert(
                    tr("Не удалось открыть VS Code", "Could Not Open VS Code"),
                    tr("Проверьте, что Visual Studio Code установлен в /Applications.", "Check that Visual Studio Code is installed in /Applications.")
                )
            }
        }
    }

    @objc func openServerFolderBrowser() {
        NSApp.activate(ignoringOtherApps: true)
        let wc = ServerFolderBrowserWindowController(initialPath: "/home/claude/projects")
        wc.onOpenDir = { [weak self] chosenPath in
            self?.launchServerFolder(chosenPath, forceNew: false)
        }
        folderBrowserWC = wc
        wc.showWindow(nil)
        wc.window?.makeKeyAndOrderFront(nil)
    }

    @objc func uploadMacFolderAndOpen() {
        NSApp.activate(ignoringOtherApps: true)
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = false
        panel.prompt = tr("Загрузить и открыть", "Upload & Open")
        panel.message = tr(
            "Выберите папку на Mac — односторонняя копия загрузится в /home/claude/projects/ на сервере (идёт в фоне и докачивается при повторе).",
            "Choose a folder on this Mac — a one-way copy uploads to /home/claude/projects/ on the server (runs in background and resumes automatically)."
        )
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let localPath = url.path
        if !isAllowedLocalUploadDir(localPath) {
            showNativeErrorAlert(
                tr("Эту папку загрузить нельзя", "Folder Not Allowed"),
                tr("Выберите конкретную папку проекта, а не системную, скрытую или домашнюю директорию.", "Choose a specific project folder rather than a system, hidden, or home root directory.")
            )
            return
        }
        let cmd = "clear 2>/dev/null || true; exec \(shellQuote(resolveHelper("frontier-shell"))) --import-mac-dir \(shellQuote(localPath))"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if !openCommandInTerminal(cmd) {
                self?.showNativeErrorAlert(tr("Не удалось открыть терминал", "Could Not Open Terminal"), localPath)
            }
        }
    }

    private func isAllowedLocalUploadDir(_ localPath: String) -> Bool {
        let fm = FileManager.default
        if let attrs = try? fm.attributesOfItem(atPath: localPath),
           (attrs[.type] as? FileAttributeType) == .typeSymbolicLink {
            return false
        }
        let homeReal = (HOME as NSString).resolvingSymlinksInPath
        let realPath = (localPath as NSString).resolvingSymlinksInPath
        let blocked: Set<String> = [
            "/", homeReal, "/Users", "/System", "/Library", "/Applications", "/etc", "/var",
            "/private", "/private/etc", "/private/var", "/tmp", "/private/tmp"
        ]
        if blocked.contains(realPath) { return false }
        for prefix in ["/System/", "/Library/", "/etc/", "/private/etc/"] {
            if realPath.hasPrefix(prefix) { return false }
        }
        let protectedTopDirs: Set<String> = [
            "Desktop", "Documents", "Downloads", "Movies", "Music", "Pictures", "Public", "Library", "Applications"
        ]
        let forbiddenSegments: Set<String> = [
            ".ssh", ".gnupg", ".aws", ".kube", ".claude", ".architect", ".frontier",
            ".codex", "Keychains", ".netrc", ".docker"
        ]
        let forbiddenSuffixes = [".app", ".pkg", ".bundle", ".keychain", ".keychain-db"]
        let relParts: [String]
        if realPath.hasPrefix(homeReal + "/") {
            let rel = String(realPath.dropFirst(homeReal.count + 1))
            relParts = rel.split(separator: "/").map(String.init)
            if relParts.isEmpty { return false }
            if relParts[0] == "Applications" { return false }
            if relParts[0] == "Library" {
                let safeLib: Bool
                if relParts.count >= 4 && (relParts[1] == "Mobile Documents" || relParts[1] == "CloudStorage") {
                    safeLib = true
                } else if relParts.count >= 4 && relParts[1] == "Application Support" && relParts[2] == "Telegram Desktop" && relParts[3] == "chatexport" {
                    safeLib = true
                } else {
                    safeLib = false
                }
                if !safeLib { return false }
            } else if relParts.count == 1 && protectedTopDirs.contains(relParts[0]) {
                return false
            }
        } else {
            relParts = realPath.split(separator: "/").map(String.init)
            if relParts.isEmpty { return false }
        }
        for seg in relParts {
            if seg.isEmpty || seg.hasPrefix(".") || forbiddenSegments.contains(seg) { return false }
            let low = seg.lowercased()
            if low == "tdata" || low == "keychains" || forbiddenSuffixes.contains(where: { low.hasSuffix($0) }) { return false }
        }
        return true
    }

    @objc func grantMacFolderToServer() {
        NSApp.activate(ignoringOtherApps: true)
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = false
        panel.resolvesAliases = false
        panel.treatsFilePackagesAsDirectories = false
        panel.prompt = tr("Разрешить доступ", "Grant Access")
        panel.message = tr(
            "Агент на сервере сможет читать и подгружать файлы из этой папки командой from-mac (без скрытых файлов, секретов и симлинков; только чтение).",
            "Your server agent will be able to list and pull files from this folder via from-mac (read-only; dotfiles, secrets, and symlinks excluded)."
        )
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let localPath = url.path
        if !isAllowedLocalUploadDir(localPath) {
            showNativeErrorAlert(
                tr("Эту папку нельзя открыть для сервера", "Folder Not Allowed"),
                tr("Выберите конкретную рабочую папку проекта или материалов, а не системную, скрытую или домашнюю директорию.", "Choose a specific project or materials folder rather than a system, hidden, or top-level home directory.")
            )
            return
        }
        setTransientBadge("arrow.triangle.2.circlepath")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let (rc, out) = runProcess(
                "/usr/bin/python3",
                args: ["-I", resolveHelper("cc-mac-bridge.py"), "--share-cli", "add", localPath],
                timeoutSec: 8.0
            )
            DispatchQueue.main.async {
                guard let self = self else { return }
                if rc == 0 {
                    self.flashBadge("checkmark.circle.fill", tint: .systemGreen, clearAfter: 1.4)
                } else {
                    self.clearTransientBadge()
                    self.showNativeErrorAlert(
                        tr("Не удалось открыть доступ к папке", "Could Not Share Folder"),
                        out.isEmpty ? localPath : out
                    )
                }
            }
        }
    }

    @objc func revealSharedMacFolder(_ sender: NSMenuItem) {
        guard let path = sender.representedObject as? String, !path.isEmpty else { return }
        DispatchQueue.global(qos: .userInitiated).async {
            _ = runProcess("/usr/bin/open", args: ["-R", path], timeoutSec: 4.0)
        }
    }

    @objc func revokeSharedMacFolder(_ sender: NSMenuItem) {
        guard let path = sender.representedObject as? String, !path.isEmpty else { return }
        setTransientBadge("arrow.triangle.2.circlepath")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let (rc, _) = runProcess(
                "/usr/bin/python3",
                args: ["-I", resolveHelper("cc-mac-bridge.py"), "--share-cli", "remove", path],
                timeoutSec: 8.0
            )
            DispatchQueue.main.async {
                guard let self = self else { return }
                if rc == 0 {
                    self.flashBadge("checkmark.circle.fill", tint: .systemGreen, clearAfter: 1.2)
                } else {
                    self.clearTransientBadge()
                }
            }
        }
    }

    @objc func clearAllSharedMacFolders() {
        setTransientBadge("arrow.triangle.2.circlepath")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let (rc, _) = runProcess(
                "/usr/bin/python3",
                args: ["-I", resolveHelper("cc-mac-bridge.py"), "--share-cli", "clear"],
                timeoutSec: 8.0
            )
            DispatchQueue.main.async {
                guard let self = self else { return }
                if rc == 0 {
                    self.flashBadge("checkmark.circle.fill", tint: .systemGreen, clearAfter: 1.2)
                } else {
                    self.clearTransientBadge()
                }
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
                                    if (selected of t) is true then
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
                                        set selected of t to true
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
        if running.contains("wezterm"), let wezBin = findWezTermBinary() {
            let (rc, out) = runProcess(wezBin, args: ["cli", "list", "--format", "json"], timeoutSec: 0.9, mergeStderr: false)
            if rc == 0, let data = out.data(using: .utf8),
               let panes = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] {
                for pane in panes {
                    let t1 = (pane["tab_title"] as? String) ?? ""
                    let t2 = (pane["title"] as? String) ?? ""
                    let ttl = [t1, t2].filter { !$0.isEmpty }.joined(separator: " ")
                    if titleMatchesVpsSession(ttl, sessionName: sessionName, exactOnly: exactOnly),
                       let paneId = pane["pane_id"] as? Int {
                        let (arc, _) = runProcess(wezBin, args: ["cli", "activate-pane", "--pane-id", String(paneId)], timeoutSec: 0.9, mergeStderr: false)
                        if arc == 0 {
                            activateAppByBundleId("com.github.wez.wezterm")
                            return true
                        }
                    }
                }
            }
        }
        if running.contains("kitty"), let kittenBin = findKittenBinary() {
            let (rc, out) = runProcess(kittenBin, args: ["@", "ls"], timeoutSec: 0.9, mergeStderr: false)
            if rc == 0, let data = out.data(using: .utf8),
               let osWins = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] {
                for osWin in osWins {
                    guard let tabs = osWin["tabs"] as? [[String: Any]] else { continue }
                    for tab in tabs {
                        var parts: [String] = []
                        if let tt = tab["title"] as? String, !tt.isEmpty { parts.append(tt) }
                        if let wins = tab["windows"] as? [[String: Any]] {
                            for w in wins {
                                if let wt = w["title"] as? String, !wt.isEmpty { parts.append(wt) }
                            }
                        }
                        let ttl = parts.joined(separator: " ")
                        if titleMatchesVpsSession(ttl, sessionName: sessionName, exactOnly: exactOnly),
                           let tabId = tab["id"] as? Int {
                            let (frc, _) = runProcess(kittenBin, args: ["@", "focus-tab", "--match", "id:\(tabId)"], timeoutSec: 0.9, mergeStderr: false)
                            if frc == 0 {
                                activateAppByBundleId("net.kovidgoyal.kitty")
                                return true
                            }
                        }
                    }
                }
            }
        }
        if running.contains("ghostty") {
            let script = """
            on run argv
                set sess to item 1 of argv
                set mode to item 2 of argv
                set exactTag to "] " & sess
                set prefTag to "] " & sess & "-"
                tell application "Ghostty"
                    repeat with w in windows
                        set ttl to ""
                        try
                            set ttl to name of w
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
                                set index of w to 1
                                activate
                                return "FOUND"
                            end if
                        end if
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

    @objc func watchFolderUpload(_ sender: NSMenuItem) {
        guard let slug = sender.representedObject as? String, isValidTransferSlug(slug) else { return }
        let cmd = "\(shellQuote(resolveHelper("frontier"))) upload watch \(shellQuote(slug)); printf 'Enter… '; read -r _"
        DispatchQueue.global(qos: .userInitiated).async { _ = openCommandInTerminal(cmd) }
    }

    @objc func cancelFolderUpload(_ sender: NSMenuItem) {
        guard let slug = sender.representedObject as? String, isValidTransferSlug(slug) else { return }
        setTransientBadge("arrow.triangle.2.circlepath")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let (rc, _) = runProcess("/usr/bin/python3", args: [resolveHelper("cc-folder-upload.py"), "--cancel", slug], timeoutSec: 8.0)
            DispatchQueue.main.async {
                guard let self = self else { return }
                if rc == 0 {
                    self.flashBadge("checkmark.circle.fill", tint: .systemGreen, clearAfter: 1.2)
                } else {
                    self.clearTransientBadge()
                }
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
        let killCmd = "if [ -x /usr/local/bin/cc-session-relay ]; then /usr/local/bin/cc-session-relay --kill-session '\(sessionName)'; else tmux kill-session -t '=\(sessionName)'; fi"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let (rc, _) = runProcess("/usr/bin/ssh", args: ["-o", "BatchMode=yes", "-o", "ConnectTimeout=8", sshAlias(), killCmd], timeoutSec: 10.0)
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
                    let reason = humanErrorMessage(out, fallbackRu: "Не удалось открыть браузер входа. Проверьте соединение с сервером.", fallbackEn: "Could not open the sign-in browser. Check the server connection.")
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

    @objc func stopServicesAndQuit() {
        DispatchQueue.global(qos: .userInitiated).async {
            _ = runProcess(resolveHelper("frontier"), args: ["off", "--keep-menubar"], timeoutSec: 12.0)
            DispatchQueue.main.async {
                NSApp.terminate(nil)
            }
        }
    }
}

func signalRunningInstanceOpenMenu() {
    let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { return }
    defer { Darwin.close(fd) }
    var tv = timeval(tv_sec: 0, tv_usec: 500_000)
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let pathBytes = Array(UI_SOCK_PATH.utf8CString)
    let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
    guard pathBytes.count <= maxLen else { return }
    withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
        ptr.withMemoryRebound(to: CChar.self, capacity: maxLen) { dst in
            for (i, b) in pathBytes.enumerated() {
                dst[i] = b
            }
        }
    }
    let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
    let rc = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
            Darwin.connect(fd, sa, addrLen)
        }
    }
    if rc == 0 {
        let msg = Array("{\"style\":\"open_menu\"}\n".utf8)
        _ = msg.withUnsafeBytes { buf in
            Darwin.write(fd, buf.baseAddress, buf.count)
        }
    }
}

if let bid = Bundle.main.bundleIdentifier {
    let myPid = ProcessInfo.processInfo.processIdentifier
    if NSRunningApplication.runningApplications(withBundleIdentifier: bid).contains(where: { $0.processIdentifier != myPid }) {
        signalRunningInstanceOpenMenu()
        exit(0)
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
