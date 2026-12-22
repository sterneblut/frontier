// Frontier macOS NSPasteboard helper (`cc-pasteboard`)
// Handles explicit Finder Cmd+C (`public.file-url`) and TIFF/PNG clipboard images via NSBitmapImageRep.
// Security: NEVER auto-uploads plain-text paths (prevents VPS pbcopy -> Mac Cmd+V exfiltration).
import AppKit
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

func extractPNGData(_ pb: NSPasteboard) -> Data? {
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
var i = 1
while i < args.count {
    if args[i] == "--mode", i + 1 < args.count {
        mode = args[i + 1]
        i += 2
    } else if args[i] == "--out", i + 1 < args.count {
        outPath = args[i + 1]
        i += 2
    } else {
        i += 1
    }
}

let pb = NSPasteboard.general

switch mode {
case "inspect":
    let files = extractFileURLs(pb)
    var payload: [String: Any]
    if !files.isEmpty {
        payload = ["kind": "files", "files": files, "count": files.count]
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
    let allFileURLs = extractFileURLs(pb)
    if !allFileURLs.isEmpty {
        let regularFiles = allFileURLs.filter {
            var isDir: ObjCBool = false
            return FileManager.default.fileExists(atPath: $0, isDirectory: &isDir) && !isDir.boolValue
        }
        if !regularFiles.isEmpty {
            let pusher = resolveHelper("cc-push-drop-file")
            var remotePaths: [String] = []
            for f in regularFiles {
                let (rc, out) = runTool(pusher, args: ["--", f])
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
    }

    print("TEXT")

default:
    fputs("Usage: cc-pasteboard --mode [inspect|export-png|smart-paste] [--out path]\n", stderr)
    exit(2)
}
