# Frontier — daily guide

## 1. Open Claude Code, windows, folders and editors
- **Start working:** `cd` into any folder and run `claude` (or `cc`). Project folders (`.git`, `package.json`, etc.) and workspace subdirectories sync automatically; `/usr/bin/cc` stays untouched (`FRONTIER_LOCAL=1 claude` runs locally). Use `cc --shell` for bash or `cc --mosh` on flaky Wi-Fi; reconnects reattach the exact same live session.
- **Menu bar (macOS):** `Frontier.app` keeps only plain actions: live status, **Open Windows** (click to attach, `Option`-click to close), **Synced Folders** (**Add Folder Manually…**), **Server Web Ports** (real dev ports with process names and QR), and **Open claude.ai (via Server IP)** — plus drop-to-icon uploads (`Option`-click the menu for **Computer Use on This Mac** and **Reconnect Tunnel**).
- **VS Code & Cursor:** run `code .` or `cursor src/app.ts:42` on the server to open your local editor over Remote-SSH at that exact file and line (`anthropic.claude-code` stays pinned to the server).
- **Pause / resume:** `frontier off` stops local services and tunnels while server sessions keep running; `frontier on` brings them back.

## 2. Computer Use, clipboard, screenshots, local files and ports
- **Computer Use:** two MCP servers: `cua-driver` bridges over a `0600` Unix socket to your local Mac/Linux `cua-driver` in background mode (zero cursor/focus theft; mechanically blocks `Claude.app` / `claude.ai`, Keychain/password managers, terminals and foreground focus; toggle via `frontier cua on|off`); `cua-linux` drives the server's 24/7 `2560×1440` Openbox `:99` desktop.
- **Text & dictation:** `Cmd+C` / `Cmd+V` work both ways (server `pbcopy` and `tmux` copy work even in `Terminal.app`). Newline: `Shift+Enter`. Use standard macOS Dictation (`Fn Fn`) directly in any terminal, or run `frontier dictate` for offline local `mlx-whisper` / server Whisper.
- **Screenshots:** press `Cmd+V` or `Ctrl+V` directly in `Terminal.app`, Ghostty, iTerm2 or WezTerm. Uploads run strictly on demand — zero background clipboard mirroring.
- **Local files:** drag 1–20 files from Finder straight into the terminal (paths rewrite automatically; dotfiles/secrets refused), copy in Finder + `Ctrl+V`, drop on the menu bar icon, or run `frontier push <file>`.
- **`open` & `localhost`:** `open report.pdf` and `open .` run locally (flushing sync first; executables, `.html` and `.svg` refused). Real user dev ports appear on `localhost:<port>` (internal Claude/IDE sockets filtered out); share on phone via **Server Web Ports → Open on Phone :3000 (QR)…** or `frontier preview 3000`.

## 3. Keeping one static IPv4 for Anthropic
- **One egress IP:** the server drops all IPv6 traffic, pins DNS to strict DoT (`:853`) and blocks cloud metadata (`169.254.0.0/16`) for non-root users. Mandatory hooks live in `/etc/claude-code/managed-settings.json` (`root:root`), and `cc-hygiene` checks IPv4, IPv6, DNS, timezone, environment and settings hashes before every launch (`exit 77` on drift).
- **Pause browser extensions:** run `frontier quarantine on` (restore with `frontier quarantine off`), close `Claude.app` and sign out of mobile Claude on your phone.
- **Sign-in & billing:** use `frontier login`, `frontier browser`, or **Open claude.ai (via Server IP)** — a separate Chromium profile routed through the server's SSH SOCKS5 tunnel that refuses to start if the tunnel drops.

## 4. Updates, Telegram bot, backups and moving servers
- `frontier status [--json]` / `frontier cua [status|on|off]` / `frontier hygiene` / `frontier reconnect` / `frontier doctor` / `frontier ssh-key` — status, Computer Use toggle, checks, reconnect and server GitHub key.
- `frontier telegram setup` — optional Telegram bot (hidden token under `architect` `0600` + 128-bit pairing link).
- `frontier update` / `frontier rollback` — CI-verified atomic update and instant rollback.
- `frontier backup` — `age`-encrypted archive of transcripts and bot state.
- `frontier migrate 198.51.100.20` — check new host, back up, sign out old server, set up the new one and restore history (wait 15 min before `frontier login`).
