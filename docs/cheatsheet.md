# Frontier — daily guide

## 1. Open Claude Code, projects and editors
- **Start working:** `cd` into any folder and run `claude` (or `cc`). Native flags, pipes and `.git` work on the server; `/usr/bin/cc` stays untouched (`FRONTIER_LOCAL=1 claude` runs locally). Use `cc --shell` for bash or `cc --mosh` on flaky Wi-Fi.
- **Menu bar (macOS):** `Frontier.app` shows server status and latency. Use **Projects → Add Project Folder…** to pick a folder visually, or drag any file onto the icon to upload it.
- **VS Code & Cursor:** run `code .` or `cursor src/app.ts:42` on the server to open your local editor over Remote-SSH at that exact file and line (`anthropic.claude-code` stays pinned to the server).
- **Pause / resume:** `frontier off` stops local services and tunnels while server sessions keep running; `frontier on` brings them back.

## 2. Clipboard, screenshots, local files, voice and ports
- **Text & voice:** `Cmd+C` / `Cmd+V` work both ways (server `pbcopy` and `tmux` copy work even in `Terminal.app`). Newline: `Shift+Enter`. Dictate via server Whisper: `Ctrl+Option+D` or `frontier dictate`.
- **Screenshots:** press `Ctrl+Option+V` (`frontier paste`) in any terminal, `Cmd+V` in WezTerm, or `Ctrl+V`. Only pure images mirror automatically — never text or passwords.
- **Local files:** drag a file into your terminal (outside synced folders, a confirmation dialog asks before uploading right away), copy in Finder + `Ctrl+Option+V`, drop on the menu bar icon, or run `frontier push <file>`.
- **`open` & `localhost`:** `open report.pdf` and `cc-notify` run locally (executables, `.html` and `.svg` refused). Dev ports opened by Claude appear on `localhost:<port>` automatically.
- **Phone preview:** click **Ports → Phone Preview :3000 (QR)…** in `Frontier.app` for a QR window, or run `frontier preview 3000`. Traffic stays on your Wi-Fi; your phone does not contact Anthropic.

## 3. Keeping one static IPv4 for Anthropic
- **One egress IP:** the server drops all IPv6 traffic and blocks cloud metadata (`169.254.0.0/16`) for non-root users. Before every launch, `cc-hygiene` checks IPv4, IPv6, DNS, timezone, environment and `settings.json` (`exit 77` on drift).
- **Pause browser extensions:** run `frontier quarantine on` (or toggle **Safety & Settings → Mac Quarantine**; restore with `frontier quarantine off`), close `Claude.app` and sign out of mobile Claude on your phone.
- **Sign-in & billing:** use `frontier login` or `frontier browser` — a separate Chromium profile routed through the server's SSH SOCKS5 tunnel that refuses to start if the tunnel drops.

## 4. Updates, Telegram bot, backups and moving servers
- `frontier status [--json]` / `frontier hygiene` / `frontier reconnect` / `frontier doctor` / `frontier ssh-key` — status, checks, reconnect and server GitHub key.
- `frontier telegram setup` — optional Telegram bot (hidden token under `architect` `0600` + pairing link).
- `frontier update` / `frontier rollback` — CI-verified atomic update and instant rollback.
- `frontier backup` — `age`-encrypted archive of transcripts and bot state.
- `frontier migrate 198.51.100.20` — check new host, back up, sign out old server, set up the new one and restore history (wait 15 min before `frontier login`).
