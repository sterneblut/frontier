// Generates a native vector macOS AppIcon.iconset (16..1024px) for Frontier.app at build time.
// Zero binary icon assets committed to Git.
import AppKit
import CoreGraphics
import Foundation

guard CommandLine.arguments.count >= 2 else {
    fputs("Usage: icongen <out_iconset_dir>\n", stderr)
    exit(2)
}

let outDir = URL(fileURLWithPath: CommandLine.arguments[1])
try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)

func renderIcon(px: Int) -> Data? {
    let size = CGFloat(px)
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    guard let ctx = CGContext(
        data: nil,
        width: px,
        height: px,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: colorSpace,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else { return nil }

    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)

    // macOS app icon inset (~10% padding around rounded squircle)
    let pad = size * 0.095
    let rect = CGRect(x: pad, y: pad, width: size - pad * 2, height: size - pad * 2)
    let radius = rect.width * 0.225
    let path = CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil)

    // Subtle dark-graphite gradient background (#0F172A -> #1E293B)
    ctx.saveGState()
    ctx.addPath(path)
    ctx.clip()
    let colors = [
        CGColor(red: 0.059, green: 0.090, blue: 0.165, alpha: 1.0),
        CGColor(red: 0.102, green: 0.157, blue: 0.239, alpha: 1.0),
    ] as CFArray
    if let grad = CGGradient(colorsSpace: colorSpace, colors: colors, locations: [0.0, 1.0]) {
        ctx.drawLinearGradient(
            grad,
            start: CGPoint(x: rect.midX, y: rect.minY),
            end: CGPoint(x: rect.midX, y: rect.maxY),
            options: []
        )
    }
    ctx.restoreGState()

    // Crisp inner hairline border
    ctx.saveGState()
    let strokeW = max(1.0, size * 0.014)
    let insetRect = rect.insetBy(dx: strokeW * 0.5, dy: strokeW * 0.5)
    let borderPath = CGPath(roundedRect: insetRect, cornerWidth: radius - strokeW * 0.5, cornerHeight: radius - strokeW * 0.5, transform: nil)
    ctx.addPath(borderPath)
    ctx.setStrokeColor(CGColor(red: 1.0, green: 1.0, blue: 1.0, alpha: 0.14))
    ctx.setLineWidth(strokeW)
    ctx.strokePath()
    ctx.restoreGState()

    // Emerald terminal prompt glyph `>_` (#10B981)
    let lineW = max(1.6, size * 0.072)
    ctx.setStrokeColor(CGColor(red: 0.063, green: 0.725, blue: 0.506, alpha: 1.0))
    ctx.setLineWidth(lineW)
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)

    // Chevron `>`
    let x1 = rect.minX + rect.width * 0.24
    let x2 = rect.minX + rect.width * 0.45
    let cy = rect.midY + rect.height * 0.02
    let dy = rect.height * 0.17
    ctx.beginPath()
    ctx.move(to: CGPoint(x: x1, y: cy + dy))
    ctx.addLine(to: CGPoint(x: x2, y: cy))
    ctx.addLine(to: CGPoint(x: x1, y: cy - dy))
    ctx.strokePath()

    // Underscore cursor `_`
    let ux1 = rect.minX + rect.width * 0.53
    let ux2 = rect.minX + rect.width * 0.76
    let uy = cy - dy
    ctx.setStrokeColor(CGColor(red: 0.945, green: 0.961, blue: 0.976, alpha: 0.95))
    ctx.beginPath()
    ctx.move(to: CGPoint(x: ux1, y: uy))
    ctx.addLine(to: CGPoint(x: ux2, y: uy))
    ctx.strokePath()

    guard let cgImg = ctx.makeImage() else { return nil }
    let rep = NSBitmapImageRep(cgImage: cgImg)
    return rep.representation(using: .png, properties: [:])
}

let specs: [(String, Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]

for (name, px) in specs {
    guard let png = renderIcon(px: px) else {
        fputs("Failed to render \(name)\n", stderr)
        exit(1)
    }
    try png.write(to: outDir.appendingPathComponent(name), options: .atomic)
}
