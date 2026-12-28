# Frontier — daily guide

## 1. Open Claude Code, workspaces and editors
- **Start working:** run `claude` (or `cc`). Server workspaces under `/home/claude` stay independent of your local folders by default (no background two-way folder mirroring, so server cleanups never touch local files; opt-in sync: `frontier sync add`). Auto-Mosh keeps sessions alive across sleep and Wi-Fi switches with automatic TCP SSH fallback; `/usr/bin/cc` and `~/.local/bin/claude` stay untouched (`FRONTIER_LOCAL=1 claude` runs locally). Use `cc --shell` for bash.
- **Menu bar (macOS):** `Frontier.app` shows server location and latency with **New Terminal**, **claude.ai**, live `localhost:<port>` QR links when running, and **Turn Off** — drop files or folders onto the icon to upload; hold `Option` for IP, sessions, Computer Use and reconnect.
- **VS Code & Cursor:** run `code .` or `cursor src/app.ts:42` on the server to open your local editor over Remote-SSH at that exact file and line (`anthropic.claude-code` stays pinned to the server).
- **Pause / resume:** `frontier off` stops local services and tunnels while server sessions keep running; `frontier on` brings them back.

## 2. Computer Use, clipboard, screenshots, files and ports
- **Computer Use:** works in the background with your local `cua-driver` (zero cursor/focus theft; blocks `Claude.app` / `claude.ai`, Keychain/password managers and terminals; toggle via `frontier cua on|off`) and keeps a persistent virtual desktop on the server when your laptop is closed.
- **Text & dictation:** `Cmd+C` / `Cmd+V` work both ways (server `pbcopy` and `tmux` copy work even in `Terminal.app`). Newline: `Shift+Enter` in Ghostty/WezTerm (`Ctrl+J` in `Terminal.app`). Use standard macOS Dictation (`Fn Fn`) directly in any terminal, or run `frontier dictate` for offline local `mlx-whisper` / server Whisper.
- **Screenshots:** press `Cmd+V` or `Ctrl+V` directly in `Terminal.app`, Ghostty, iTerm2, WezTerm, Kitty, Alacritty or Warp (or `frontier paste`). Uploads run strictly on demand — never touching text or password managers.
- **Send to server:** drag 1–20 files or folders from Finder straight into the terminal or onto the menu bar icon (uploaded one-way to `~/.frontier/inbox/`; dotfiles/secrets refused), copy in Finder + `Ctrl+V`, or run `frontier push [--dest <dir>] <path...>`.
- **Open, download & `localhost`:** on the server, `open report.pdf` previews safe documents, images or URLs locally (executables, `.html` and `.svg` refused); `to-mac <file_or_dir>` (or `open -R`) saves any file or folder of any size straight into `~/Downloads` and reveals it in Finder. From your computer: `frontier pull [-R] <remote> [dest]`. User dev ports appear on `localhost:<port>` (internal Claude/IDE sockets filtered out); share on phone via **localhost:3000 → Phone QR Code…** or `frontier preview 3000`.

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
