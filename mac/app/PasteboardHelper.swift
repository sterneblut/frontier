// Frontier macOS NSPasteboard helper (`cc-pasteboard`)
// Handles explicit Finder Cmd+C (`public.file-url`) for safe files/folders and TIFF/PNG clipboard images via NSBitmapImageRep.
// Security: NEVER auto-uploads plain-text paths (prevents VPS pbcopy -> Mac Cmd+V exfiltration),
// and strictly blocks sensitive OS folders, dotfiles, keychains, and application bundles.
import AppKit
import CoreGraphics
import Foundation

func runTool(_ path: String, args: [String], timeoutSec: Double = 25.0) -> (Int32, String) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: path)
    p.arguments = args
    let outPipe = Pipe()
    p.standardOutput = outPipe
    p.standardError = FileHandle.nullDevice
    do {
        try p.run()
    } catch {
        return (127, "")
    }
    let lock = NSLock()
    var data = Data()
    let done = DispatchSemaphore(value: 0)
    DispatchQueue.global(qos: .userInitiated).async {
        let buf = outPipe.fileHandleForReading.readDataToEndOfFile()
        lock.lock()
        data = buf
        lock.unlock()
        done.signal()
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
        return (124, "")
    }
    p.waitUntilExit()
    guard done.wait(timeout: .now() + 1.0) == .success else {
        return (p.terminationStatus, "")
    }
    lock.lock()
    let copy = data
    lock.unlock()
    return (p.terminationStatus, String(data: copy, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "")
}

func resolveHelper(_ name: String) -> String {
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    let tccSafe = "\(home)/.frontier/bin/\(name)"
    if FileManager.default.isExecutableFile(atPath: tccSafe) {
        return tccSafe
    }
    return "\(home)/.local/bin/\(name)"
}

func extractFileURLs(_ pb: NSPasteboard) -> [String] {
    let opts: [NSPasteboard.ReadingOptionKey: Any] = [.urlReadingFileURLsOnly: true]
    guard let objs = pb.readObjects(forClasses: [NSURL.self], options: opts) as? [URL] else {
        return []
    }
    return objs.filter { $0.isFileURL }.map { $0.path }
}

func isSafeLibrarySubpath(_ relParts: [String], isDir: Bool) -> Bool {
    guard relParts.count >= 2, relParts[0] == "Library" else { return false }
    // 1) macOS iCloud Drive: ~/Library/Mobile Documents/<container>/<subpath...>
    if relParts[1] == "Mobile Documents" {
        if relParts.count < 3 { return false }
        if isDir && relParts.count == 3 { return false }
        return true
    }
    // 2) macOS FileProvider cloud drives (Dropbox, Google Drive, OneDrive, Yandex.Disk):
    //    ~/Library/CloudStorage/<provider>/<subpath...>
    if relParts[1] == "CloudStorage" {
        if relParts.count < 3 { return false }
        if isDir && relParts.count == 3 { return false }
        return true
    }
    // 3) Telegram Desktop chat exports (strictly `chatexport`, NEVER `tdata` or other app data)
    if relParts.count >= 4 && relParts[1] == "Application Support" && relParts[2] == "Telegram Desktop" && relParts[3] == "chatexport" {
        return true
    }
    return false
}

func isAllowedClipboardPath(_ rawPath: String) -> Bool {
    guard !rawPath.isEmpty else { return false }
    let fm = FileManager.default
    guard let attrs = try? fm.attributesOfItem(atPath: rawPath),
          let ftype = attrs[.type] as? FileAttributeType else {
        return false
    }
    guard ftype == .typeRegular || ftype == .typeDirectory else {
        return false
    }
    let isDir = (ftype == .typeDirectory)

    let homeRaw = fm.homeDirectoryForCurrentUser.path
    let homeReal = (homeRaw as NSString).resolvingSymlinksInPath
    let realPath = (rawPath as NSString).resolvingSymlinksInPath

    let blockedExact: Set<String> = [
        "/", homeRaw, homeReal, "/Users", "/System", "/Library", "/Applications",
        "/etc", "/var", "/private", "/private/etc", "/private/var",
        "/usr", "/bin", "/sbin", "/opt", "/Volumes", "/tmp", "/private/tmp",
        "\(homeReal)/Library", "\(homeReal)/Applications",
        "\(homeRaw)/Library", "\(homeRaw)/Applications",
    ]
    if blockedExact.contains(rawPath) || blockedExact.contains(realPath) {
        return false
    }

    let blockedPrefixes = [
        "/System/", "/Library/", "/Applications/", "/etc/", "/private/etc/",
        "/usr/", "/bin/", "/sbin/", "/opt/",
        "\(homeReal)/Applications/",
        "\(homeRaw)/Applications/",
    ]
    for pref in blockedPrefixes {
        if rawPath.hasPrefix(pref) || realPath.hasPrefix(pref) {
            return false
        }
    }
    // Block /var and /private/var except macOS user temp directories (/var/folders, /private/var/folders)
    if (realPath.hasPrefix("/private/var/") && !realPath.hasPrefix("/private/var/folders/"))
        || (rawPath.hasPrefix("/var/") && !rawPath.hasPrefix("/var/folders/")) {
        return false
    }
    // Block top-level /Volumes mount roots as whole directories
    if isDir && realPath.hasPrefix("/Volumes/") {
        let volParts = realPath.split(separator: "/")
        if volParts.count <= 2 {
            return false
        }
    }

    let protectedHomeTopDirs: Set<String> = [
        "Desktop", "Documents", "Downloads", "Movies", "Music", "Pictures", "Public", "Library", "Applications",
    ]
    if realPath.hasPrefix(homeReal + "/") {
        let rel = String(realPath.dropFirst(homeReal.count + 1))
        let relParts = rel.split(separator: "/").map(String.init)
        if relParts.isEmpty { return false }
        if relParts[0] == "Applications" {
            return false
        }
        if relParts[0] == "Library" {
            if !isSafeLibrarySubpath(relParts, isDir: isDir) {
                return false
            }
        } else if isDir && relParts.count == 1 && protectedHomeTopDirs.contains(relParts[0]) {
            return false
        }
    }

    let forbiddenSuffixes = [
        ".app", ".bundle", ".pkg", ".framework", ".dmg",
        ".keychain", ".keychain-db", ".workflow", ".action",
        ".scptd", ".prefpane", ".plugin", ".saver",
    ]
    for candidatePath in [rawPath, realPath] {
        for segSub in candidatePath.split(separator: "/") {
            let seg = String(segSub)
            if seg.isEmpty || seg.hasPrefix(".") {
                return false
            }
            let low = seg.lowercased()
            if low == "keychains" || low == "tdata" || forbiddenSuffixes.contains(where: { low.hasSuffix($0) }) {
                return false
            }
        }
    }

    return true
}

let sensitivePasteboardTypes: Set<NSPasteboard.PasteboardType> = [
    NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"),
    NSPasteboard.PasteboardType("org.nspasteboard.TransientType"),
    NSPasteboard.PasteboardType("org.nspasteboard.AutoGeneratedType"),
]

func isConcealedOrTransient(_ pb: NSPasteboard) -> Bool {
    let types = pb.types ?? []
    return types.contains(where: { sensitivePasteboardTypes.contains($0) })
}

func extractPNGData(_ pb: NSPasteboard) -> Data? {
    // Never touch concealed/transient items (1Password, Keychain, password managers)
    if isConcealedOrTransient(pb) {
        return nil
    }
    // Rich text / spreadsheet cells often include a TIFF preview alongside plain text:
    // treat as image only when PNG/TIFF appears ahead of string (or when no string exists).
    let types = pb.types ?? []
    guard let imgIdx = types.firstIndex(where: { $0 == .png || $0 == .tiff }) else {
        return nil
    }
    if let strIdx = types.firstIndex(of: .string), strIdx < imgIdx {
        return nil
    }
    if let png = pb.data(forType: .png), !png.isEmpty {
        return png
    }
    if let tiff = pb.data(forType: .tiff),
       let rep = NSBitmapImageRep(data: tiff),
       let png = rep.representation(using: .png, properties: [:]) {
        return png
    }
    return nil
}

let args = CommandLine.arguments
var mode = "inspect"
var outPath = ""
var promptText = ""
var i = 1
while i < args.count {
    if args[i] == "-h" || args[i] == "--help" {
        print("Usage: cc-pasteboard --mode [inspect|export-png|smart-paste|activate-pid|pick-paths|window-owners] [--out path|--pid pid|--prompt text]")
        exit(0)
    } else if args[i] == "--mode", i + 1 < args.count {
        mode = args[i + 1]
        i += 2
    } else if (args[i] == "--out" || args[i] == "--pid"), i + 1 < args.count {
        outPath = args[i + 1]
        i += 2
    } else if args[i] == "--prompt", i + 1 < args.count {
        promptText = args[i + 1]
        i += 2
    } else {
        i += 1
    }
}

func isRuLocale() -> Bool {
    if let envLang = ProcessInfo.processInfo.environment["FRONTIER_LANG"]?.lowercased(), !envLang.isEmpty {
        return envLang.hasPrefix("ru")
    }
    return Locale.preferredLanguages.first?.lowercased().hasPrefix("ru") ?? false
}

let pb = NSPasteboard.general

switch mode {
case "activate-pid":
    if let pid = Int32(outPath), pid > 0, let targetApp = NSRunningApplication(processIdentifier: pid) {
        // Include NSApplicationActivateIgnoringOtherApps (1 << 1) on macOS 14+ too so
        // background LaunchAgent callers reliably raise the isolated auth browser window.
        let opts = NSApplication.ActivationOptions(rawValue: (1 << 0) | (1 << 1))
        let ok = targetApp.activate(options: opts)
        exit(ok ? 0 : 1)
    }
    exit(1)

case "inspect":
    if isConcealedOrTransient(pb) {
        print("{\"kind\":\"concealed\"}")
        exit(0)
    }
    let allFiles = extractFileURLs(pb)
    var payload: [String: Any]
    if !allFiles.isEmpty {
        let safeFiles = Array(allFiles.filter { isAllowedClipboardPath($0) }.prefix(20))
        if !safeFiles.isEmpty {
            payload = ["kind": "files", "files": safeFiles, "count": safeFiles.count]
        } else {
            payload = ["kind": "blocked_files", "count": allFiles.count]
        }
    } else if let png = extractPNGData(pb) {
        payload = ["kind": "image", "bytes": png.count]
    } else if let txt = pb.string(forType: .string), !txt.isEmpty {
        payload = ["kind": "text", "bytes": txt.utf8.count]
    } else {
        payload = ["kind": "empty"]
    }
    if let json = try? JSONSerialization.data(withJSONObject: payload, options: []),
       let str = String(data: json, encoding: .utf8) {
        print(str)
    }

case "export-png":
    guard !outPath.isEmpty, extractFileURLs(pb).isEmpty, let png = extractPNGData(pb) else {
        exit(3)
    }
    do {
        try png.write(to: URL(fileURLWithPath: outPath), options: .atomic)
        exit(0)
    } catch {
        fputs("export-png failed: \(error)\n", stderr)
        exit(1)
    }

case "smart-paste":
    if isConcealedOrTransient(pb) {
        print("TEXT")
        exit(0)
    }
    let allFileURLs = extractFileURLs(pb)
    if !allFileURLs.isEmpty {
        let allowedItems = Array(allFileURLs.filter { isAllowedClipboardPath($0) }.prefix(20))
        if !allowedItems.isEmpty {
            let pusher = resolveHelper("cc-push-drop-file")
            var remotePaths: [String] = []
            for f in allowedItems {
                let (rc, out) = runTool(pusher, args: ["--", f], timeoutSec: 90.0)
                if rc == 0 && !out.isEmpty {
                    remotePaths.append(out)
                }
            }
            if !remotePaths.isEmpty {
                print("FILES:" + remotePaths.joined(separator: " "))
                exit(0)
            }
        }
        // Never fall through to extractPNGData when Finder placed file URLs (plus Finder icon TIFF) on pasteboard
        print("TEXT")
        exit(0)
    }

    if let png = extractPNGData(pb) {
        let tmp = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("cc-pb-\(UUID().uuidString).png")
        defer { try? FileManager.default.removeItem(at: tmp) }
        if (try? png.write(to: tmp, options: .atomic)) != nil {
            let (rc, _) = runTool(resolveHelper("cc-push-clip-image"), args: [tmp.path], timeoutSec: 12.0)
            if rc == 0 {
                print("IMAGE_PUSHED")
                exit(0)
            }
        }
        print("IMAGE_FAILED")
        exit(0)
    }

    print("TEXT")

case "pick-paths":
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    app.activate(ignoringOtherApps: true)
    let panel = NSOpenPanel()
    panel.canChooseFiles = true
    panel.canChooseDirectories = true
    panel.allowsMultipleSelection = true
    panel.resolvesAliases = false
    panel.treatsFilePackagesAsDirectories = false
    panel.canCreateDirectories = false
    let ru = isRuLocale()
    panel.prompt = ru ? "Отправить в Claude" : "Send to Claude"
    let cleanPrompt = promptText
        .replacingOccurrences(of: "\r", with: " ")
        .replacingOccurrences(of: "\n", with: " ")
        .trimmingCharacters(in: .whitespacesAndNewlines)
    if !cleanPrompt.isEmpty {
        let clipped = String(cleanPrompt.prefix(160))
        panel.message = ru
            ? "Запрос Claude Code с сервера (только чтение): «\(clipped)»"
            : "Request from Claude Code on server (read-only): “\(clipped)”"
    } else {
        panel.message = ru
            ? "Выберите файлы или папки для отправки в Claude Code на сервере"
            : "Choose files or folders to send to Claude Code on your server"
    }
    let resp = panel.runModal()
    if resp == .OK {
        let picked = Array(panel.urls.filter { $0.isFileURL }.map { $0.path }.filter { isAllowedClipboardPath($0) }.prefix(20))
        let payload: [String: Any] = ["ok": !picked.isEmpty, "paths": picked]
        if let json = try? JSONSerialization.data(withJSONObject: payload, options: []),
           let str = String(data: json, encoding: .utf8) {
            print(str)
        }
        exit(picked.isEmpty ? 1 : 0)
    } else {
        print("{\"ok\":false,\"cancelled\":true}")
        exit(1)
    }

case "window-owners":
    let front = NSWorkspace.shared.frontmostApplication
    var winsOut: [[String: Any]] = []
    if let list = CGWindowListCopyWindowInfo([.optionAll], kCGNullWindowID) as? [[String: Any]] {
        for w in list {
            guard let wid = w[kCGWindowNumber as String] as? Int,
                  let pid = w[kCGWindowOwnerPID as String] as? Int,
                  wid > 0, pid > 0 else {
                continue
            }
            let owner = (w[kCGWindowOwnerName as String] as? String) ?? ""
            let name = (w[kCGWindowName as String] as? String) ?? ""
            let layer = (w[kCGWindowLayer as String] as? Int) ?? 0
            let onscreen = (w[kCGWindowIsOnscreen as String] as? Bool) ?? false
            winsOut.append([
                "id": wid,
                "pid": pid,
                "owner": owner,
                "name": name,
                "layer": layer,
                "onscreen": onscreen,
            ])
        }
    }
    let payload: [String: Any] = [
        "frontmostPid": Int(front?.processIdentifier ?? 0),
        "frontmostBundleId": front?.bundleIdentifier ?? "",
        "frontmostName": front?.localizedName ?? "",
        "windows": winsOut,
    ]
    if let json = try? JSONSerialization.data(withJSONObject: payload, options: []),
       let str = String(data: json, encoding: .utf8) {
        print(str)
    }

default:
    fputs("Usage: cc-pasteboard --mode [inspect|export-png|smart-paste|activate-pid|pick-paths|window-owners] [--out path|--pid pid|--prompt text]\n", stderr)
    exit(2)
}
