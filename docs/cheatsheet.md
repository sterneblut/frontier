# Frontier — daily guide

## 1. Open Claude Code, windows, folders and editors
- **Start working:** `cd` into any folder and run `claude` (or `cc`). Project folders (`.git`, `package.json`, etc.) and workspace subdirectories sync automatically; `/usr/bin/cc` and `~/.local/bin/claude` stay untouched (`FRONTIER_LOCAL=1 claude` runs locally). Use `cc --shell` for bash or `cc --mosh` on flaky Wi-Fi; reconnects reattach the exact same live session.
- **Menu bar (macOS):** `Frontier.app` shows server location and latency with **New Terminal**, **Open Folder…**, **claude.ai**, live `localhost:<port>` QR links when running, and **Turn Off** — hold `Option` for IP, folders, sessions, Computer Use and reconnect.
- **VS Code & Cursor:** run `code .` or `cursor src/app.ts:42` on the server to open your local editor over Remote-SSH at that exact file and line (`anthropic.claude-code` stays pinned to the server).
- **Pause / resume:** `frontier off` stops local services and tunnels while server sessions keep running; `frontier on` brings them back.

## 2. Computer Use, clipboard, screenshots, local files and ports
- **Computer Use:** works in the background with your local `cua-driver` (zero cursor/focus theft; blocks `Claude.app` / `claude.ai`, Keychain/password managers and terminals; toggle via `frontier cua on|off`) and keeps a persistent virtual desktop on the server when your laptop is closed.
- **Text & dictation:** `Cmd+C` / `Cmd+V` work both ways (server `pbcopy` and `tmux` copy work even in `Terminal.app`). Newline: `Shift+Enter` in Ghostty/WezTerm (`Ctrl+J` in `Terminal.app`). Use standard macOS Dictation (`Fn Fn`) directly in any terminal, or run `frontier dictate` for offline local `mlx-whisper` / server Whisper.
- **Screenshots:** press `Cmd+V` or `Ctrl+V` directly in `Terminal.app`, Ghostty, iTerm2, WezTerm, Kitty, Alacritty or Warp (or `frontier paste`). Uploads run strictly on demand — never touching text or password managers.
- **Local files:** drag 1–20 files from Finder straight into the terminal (paths rewrite automatically; dotfiles/secrets refused), copy in Finder + `Ctrl+V`, drop on the menu bar icon, or run `frontier push <file>`.
- **`open` & `localhost`:** `open report.pdf` and `open .` run locally (flushing sync first; executables, `.html` and `.svg` refused). Real user dev ports appear on `localhost:<port>` (internal Claude/IDE sockets filtered out); share on phone via **localhost:3000 → Phone QR Code…** or `frontier preview 3000`.

## 3. Keeping one static IPv4 for Anthropic
- **One egress IP:** the server drops all IPv6 traffic, enforces DNS-over-TLS and blocks cloud metadata for non-root users. Mandatory hooks and settings are root-locked, and startup is blocked automatically if IP, DNS, timezone, environment or settings drift.
- **No second client IP:** close local `Claude.app` and sign out of mobile Claude on your phone (optional `frontier quarantine on` / `off` moves local browser-extension manifests and URL handlers aside).
- **Sign-in & billing:** use `frontier login`, `frontier browser`, or **claude.ai** in `Frontier.app` — a separate Chromium window routed through the server's SSH tunnel that refuses to start if the tunnel drops.

## 4. Updates, Telegram bot, backups and moving servers
- `frontier status [--json]` / `frontier cua [status|on|off]` / `frontier hygiene` / `frontier reconnect` / `frontier doctor` / `frontier ssh-key` — status, Computer Use toggle, checks, reconnect and server GitHub key.
- `frontier telegram setup` — optional Telegram bot (hidden token stored under an isolated user + one-tap pairing link).
- `frontier update` / `frontier rollback` — CI-verified atomic update and instant rollback.
- `frontier backup` — `age`-encrypted archive of transcripts and bot state.
- `frontier migrate 198.51.100.20` — check new host, back up, sign out old server, set up the new one and restore history (wait 15 min before `frontier login`).
