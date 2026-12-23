# Frontier — daily guide

## 1. Open Claude Code, projects and editors
- **Start working:** `cd` into any folder and run `claude` (or `cc`). Project folders (`.git`, `package.json`, etc.) and subdirectories under `~/Desktop` or workspace dirs sync automatically; `/usr/bin/cc` stays untouched (`FRONTIER_LOCAL=1 claude` runs locally). Use `cc --shell` for bash or `cc --mosh` on flaky Wi-Fi.
- **Menu bar (macOS):** `Frontier.app` shows live server/quarantine status, launches Claude Code in your active terminal, connects folders (**Projects → Add Folder…**), shows non-activating HUD pills and accepts dropped files or folders on its icon.
- **VS Code & Cursor:** run `code .` or `cursor src/app.ts:42` on the server to open your local editor over Remote-SSH at that exact file and line (`anthropic.claude-code` stays pinned to the server).
- **Pause / resume:** `frontier off` stops local services and tunnels while server sessions keep running; `frontier on` brings them back.

## 2. Clipboard, screenshots, local files, voice and ports
- **Text & voice:** `Cmd+C` / `Cmd+V` work both ways (server `pbcopy` and `tmux` copy work even in `Terminal.app`). Newline: `Shift+Enter`. Dictate via local `mlx-whisper` (or server Whisper): **Voice Input** (`Ctrl+Option+D`) or `frontier dictate`.
- **Screenshots:** press `Cmd+V` or `Ctrl+V` directly in `Terminal.app`, Ghostty, iTerm2 or WezTerm. Uploads run strictly on demand — zero background clipboard mirroring.
- **Local files:** drag 1–20 files from Finder straight into the terminal (paths rewrite automatically; dotfiles/secrets refused), copy in Finder + `Ctrl+V`, drop on the menu bar icon, or run `frontier push <file>`.
- **`open` & `localhost`:** `open report.pdf`, `open .` and `cc-notify` run locally (flushing sync first; executables, `.html` and `.svg` refused). Dev ports opened by Claude appear on `localhost:<port>` automatically.
- **Phone preview:** click **Ports → Phone Preview :3000 (QR)…** in `Frontier.app` for a QR window, or run `frontier preview 3000`. Traffic stays on your Wi-Fi; your phone does not contact Anthropic.

## 3. Keeping one static IPv4 for Anthropic
- **One egress IP:** the server drops all IPv6 traffic, pins DNS to strict DoT (`:853`) and blocks cloud metadata (`169.254.0.0/16`) for non-root users. Mandatory hooks live in `/etc/claude-code/managed-settings.json` (`root:root`), and `cc-hygiene` checks IPv4, IPv6, DNS, timezone, environment and settings hashes before every launch (`exit 77` on drift).
- **Pause browser extensions:** run `frontier quarantine on` (or click **Local Plugins Paused** in `Frontier.app`; restore with `frontier quarantine off`), close `Claude.app` and sign out of mobile Claude on your phone.
- **Sign-in & billing:** use `frontier login` or `frontier browser` — a separate Chromium profile routed through the server's SSH SOCKS5 tunnel that refuses to start if the tunnel drops.

## 4. Updates, Telegram bot, backups and moving servers
- `frontier status [--json]` / `frontier hygiene` / `frontier reconnect` / `frontier doctor` / `frontier ssh-key` — status, checks, reconnect and server GitHub key.
- `frontier telegram setup` — optional Telegram bot (hidden token under `architect` `0600` + pairing link).
- `frontier update` / `frontier rollback` — CI-verified atomic update and instant rollback.
- `frontier backup` — `age`-encrypted archive of transcripts and bot state.
- `frontier migrate 198.51.100.20` — check new host, back up, sign out old server, set up the new one and restore history (wait 15 min before `frontier login`).
