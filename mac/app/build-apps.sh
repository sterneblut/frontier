#!/usr/bin/env bash
# Compiles macOS Swift tools atomically for the current host architecture (arm64 or x86_64):
#   1. ~/.local/bin/cc-pasteboard (NSPasteboard Finder file-url + TIFF/PNG helper)
#   2. /Applications/Frontier.app (or ~/Applications/Frontier.app if /Applications is not writable)
set -euo pipefail

export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
APP_SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

command -v swiftc >/dev/null 2>&1 || {
  echo "ERROR: Xcode Command Line Tools (swiftc) not found. Install with: xcode-select --install" >&2
  exit 1
}

mkdir -p "$HOME/.local/bin" "$HOME/.frontier/bin"

STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/frontier-build.XXXXXX")"
STAGE_BUNDLE=""
trap 'rm -rf "$STAGE_DIR" "${STAGE_BUNDLE:-}"' EXIT

echo "=== Compiling ~/.local/bin/cc-pasteboard & ~/.frontier/bin/cc-pasteboard (Swift/AppKit) ==="
swiftc -O -framework AppKit -framework Foundation \
  "$APP_SRC/PasteboardHelper.swift" -o "$STAGE_DIR/cc-pasteboard"
chmod 755 "$STAGE_DIR/cc-pasteboard"
codesign --force --sign - "$STAGE_DIR/cc-pasteboard"
# Atomic new-inode replacement on both destinations (prevents Apple Silicon vnode CS cache SIGKILL)
cp -p "$STAGE_DIR/cc-pasteboard" "$HOME/.frontier/bin/.cc-pasteboard.new.$$"
mv -f "$HOME/.frontier/bin/.cc-pasteboard.new.$$" "$HOME/.frontier/bin/cc-pasteboard"
cp -p "$STAGE_DIR/cc-pasteboard" "$HOME/.local/bin/.cc-pasteboard.new.$$"
mv -f "$HOME/.local/bin/.cc-pasteboard.new.$$" "$HOME/.local/bin/cc-pasteboard"

APPS_DIR="/Applications"
if [[ ! -w "$APPS_DIR" ]]; then
  APPS_DIR="$HOME/Applications"
  mkdir -p "$APPS_DIR"
fi
BUNDLE="$APPS_DIR/Frontier.app"
BUILD_SHA_FILE="$BUNDLE/Contents/Resources/.build-sha256"
CUR_APP_SHA=$(python3 - "$APP_SRC/FrontierApp.swift" "$APP_SRC/IconGen.swift" "$APP_SRC/build-apps.sh" <<'PY'
import hashlib, os, sys
h = hashlib.sha256()
for p in sys.argv[1:]:
    if os.path.isfile(p):
        h.update(open(p, "rb").read())
print(h.hexdigest())
PY
)

if [[ "${FRONTIER_FORCE_REBUILD:-0}" != "1" && -x "$BUNDLE/Contents/MacOS/Frontier" && -f "$BUILD_SHA_FILE" ]] && [[ "$(cat "$BUILD_SHA_FILE" 2>/dev/null || true)" == "$CUR_APP_SHA" ]]; then
  echo "BUILD_MAC_APPS_OK (${BUNDLE}, up-to-date, preserving TCC signature)"
  exit 0
fi

STAGE_BUNDLE="$APPS_DIR/.Frontier.app.new.$$"

echo "=== Compiling ${BUNDLE} (LSUIElement Menu Bar app) ==="
mkdir -p "$STAGE_BUNDLE/Contents/MacOS" "$STAGE_BUNDLE/Contents/Resources"
swiftc -O -framework AppKit -framework Foundation -framework AVFoundation -framework Network -framework Carbon -framework CoreImage \
  "$APP_SRC/FrontierApp.swift" -o "$STAGE_BUNDLE/Contents/MacOS/Frontier"
chmod 755 "$STAGE_BUNDLE/Contents/MacOS/Frontier"

if [[ -f "$APP_SRC/IconGen.swift" ]] && command -v iconutil >/dev/null 2>&1; then
  swiftc -O -framework AppKit -framework CoreGraphics -framework Foundation \
    "$APP_SRC/IconGen.swift" -o "$STAGE_DIR/icongen"
  "$STAGE_DIR/icongen" "$STAGE_DIR/AppIcon.iconset"
  iconutil -c icns "$STAGE_DIR/AppIcon.iconset" -o "$STAGE_BUNDLE/Contents/Resources/AppIcon.icns"
fi

printf '%s\n' "$CUR_APP_SHA" > "$STAGE_BUNDLE/Contents/Resources/.build-sha256"

cat > "$STAGE_BUNDLE/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>Frontier</string>
  <key>CFBundleIdentifier</key><string>com.frontier.menubar</string>
  <key>CFBundleName</key><string>Frontier</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundleVersion</key><string>0.1.0</string>
  <key>CFBundleShortVersionString</key><string>0.1.0</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSAppleEventsUsageDescription</key><string>Frontier opens your remote Claude Code session in Terminal, Ghostty, iTerm, or WezTerm when you click Open Claude Code.</string>
  <key>NSMicrophoneUsageDescription</key><string>Frontier uses the microphone only when you start voice dictation to your remote Claude Code session.</string>
</dict>
</plist>
PLIST

codesign --force --deep --sign - "$STAGE_BUNDLE"
rm -rf "$BUNDLE"
mv "$STAGE_BUNDLE" "$BUNDLE"

echo "BUILD_MAC_APPS_OK (${BUNDLE})"
