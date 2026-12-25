#set document(
  title: "Frontier — 1-page guide",
  author: "Frontier",
)
#set page(
  paper: "a4",
  margin: (top: 8.4mm, bottom: 8.0mm, left: 11.5mm, right: 11.5mm),
)
#set text(
  font: ("Helvetica Neue", "Arial", "Liberation Sans", "DejaVu Sans"),
  size: 8.8pt,
  fill: rgb("#111827"),
  lang: "en",
)
#set par(leading: 0.45em, justify: false)
#show raw: set text(font: ("Menlo", "Monaco", "DejaVu Sans Mono"), size: 7.6pt, fill: rgb("#0f172a"))

#let mono(body) = box(text(font: ("Menlo", "Monaco", "DejaVu Sans Mono"), size: 7.6pt, fill: rgb("#0f172a"), body))
#let sec(title) = {
  v(4.2pt)
  text(size: 10.1pt, weight: "bold", fill: rgb("#0f172a"), title)
  v(1.0pt)
  line(length: 100%, stroke: 0.6pt + rgb("#cbd5e1"))
  v(1.8pt)
}

#grid(
  columns: (1fr, auto),
  column-gutter: 12pt,
  align: (left + bottom, right + bottom),
  [
    #text(size: 14.8pt, weight: "bold", fill: rgb("#0f172a"))[Frontier — daily guide]
    #v(1pt)
    #text(size: 8.3pt, fill: rgb("#475569"))[Run Claude Code on your Linux server as if it were local]
  ],
  [
    #text(size: 8.5pt, weight: "medium", fill: rgb("#475569"))[1-page reference]
  ],
)
#v(2.5pt)
#line(length: 100%, stroke: 1.2pt + rgb("#0f172a"))

#sec("1. Open Claude Code, windows, folders and editors")
#table(
  columns: (28%, 72%),
  inset: (x: 5pt, y: 3.1pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [*Start working*], [`cd` into any folder and run #mono("claude") (or #mono("cc")). Project folders (`.git`, `package.json`, etc.) and workspace subdirectories sync automatically; `/usr/bin/cc` stays untouched. Use #mono("cc --shell") for bash or #mono("cc --mosh") on flaky Wi-Fi; reconnects reattach the same live session.],
  [*Menu bar (macOS)*], [`Frontier.app` keeps only plain actions: live status, *Open Windows* (click to attach, `Option`-click to close), *Synced Folders*, *Server Web Ports* (real dev ports with owner & QR), and *Open claude.ai (via Server IP)* — plus drop-to-icon uploads (`Option`-click for *Computer Use on This Mac* and *Reconnect Tunnel*).],
  [*VS Code & Cursor*], [Run #mono("code .") or #mono("cursor src/app.ts:42") on the server to open your local editor over Remote-SSH at that exact file and line. `anthropic.claude-code` stays pinned to the server.],
  [*Pause / resume*], [#mono("frontier off") stops local services and tunnels while server sessions keep running; #mono("frontier on") brings them back.],
)

#sec("2. Computer Use, clipboard, screenshots, files and ports")
#table(
  columns: (28%, 72%),
  inset: (x: 5pt, y: 3.1pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [*Computer Use*], [Two MCP servers: #mono("cua-driver") bridges over a `0600` Unix socket to your local Mac/Linux `cua-driver` in background mode (zero cursor theft; blocks `Claude.app`, Keychain, terminals and foreground focus; toggle via #mono("frontier cua on|off")); #mono("cua-linux") drives the server's 24/7 `2560×1440` Openbox `:99` desktop.],
  [*Text & dictation*], [Normal #mono("Cmd+C") / #mono("Cmd+V") work both ways (server `pbcopy` and `tmux` copy work even in `Terminal.app`). Newline: #mono("Shift+Enter"). Use standard macOS Dictation (#mono("Fn Fn")) in any terminal, or CLI #mono("frontier dictate") for offline `mlx-whisper` / server Whisper.],
  [*Screenshots*], [Take a screenshot and press #mono("Cmd+V") or #mono("Ctrl+V") directly in `Terminal.app`, Ghostty, iTerm2 or WezTerm. Uploads run strictly on demand — zero background clipboard mirroring.],
  [*Local files*], [Drag 1–20 files from Finder straight into the terminal (paths rewrite to `~/.frontier/inbox/` automatically; dotfiles/secrets refused), copy in Finder + #mono("Ctrl+V"), drop on the menu bar icon, or run #mono("frontier push <file>").],
  [*`open` & `localhost`*], [On the server, #mono("open report.pdf") and #mono("open .") open locally (flushing sync first; executables, `.html` and `.svg` refused). User dev ports appear on `localhost:<port>` (internal Claude/IDE sockets filtered out); use *Server Web Ports → Open on Phone (QR)…* or #mono("frontier preview 3000").],
)

#sec("3. Keeping one static IPv4 for Anthropic")
#set list(spacing: 4.5pt, indent: 4pt)
- *One egress IP:* the server drops all IPv6 traffic, pins DNS to strict DoT (`:853`) and blocks cloud metadata (`169.254.0.0/16`) for non-root users. Mandatory hooks live in `/etc/claude-code/managed-settings.json` (`root:root`), and `cc-hygiene` checks IPv4, IPv6, DNS, timezone, environment and settings hashes before every launch (`exit 77` on drift).
- *Pause browser extensions:* run #mono("frontier quarantine on") (restore with #mono("frontier quarantine off")), close `Claude.app` and sign out of mobile Claude on your phone.
- *Sign-in & billing:* always open `claude.ai` via #mono("frontier login"), #mono("frontier browser"), or *Open claude.ai (via Server IP)* — a separate Chromium profile routed through the server's SSH SOCKS5 tunnel that refuses to start if the tunnel drops.

#sec("4. Updates, Telegram bot, backups and moving servers")
#table(
  columns: (41%, 59%),
  inset: (x: 5pt, y: 2.9pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [#mono("frontier status") · #mono("frontier cua")], [Check latency, egress, sync, Computer Use and open windows, or toggle the local Computer Use bridge (#mono("on|off")).],
  [#mono("frontier doctor") · #mono("frontier reconnect")], [Run end-to-end live checks, or heal the SSH tunnel after sleep / Wi-Fi switch (GitHub key: #mono("frontier ssh-key")).],
  [#mono("frontier telegram setup")], [Enable optional Telegram Architect (token stored hidden under `architect`, `0600`; 128-bit pairing link).],
  [#mono("frontier update") · #mono("frontier rollback")], [Deploy a CI-verified commit atomically, or roll back to the previous release.],
  [#mono("frontier backup")], [Save and decrypt-test an `age`-encrypted archive of transcripts and bot state.],
  [#mono("frontier migrate 198.51.100.20")], [Check new host, back up, sign out old server, set up the new one and restore history. Wait 15 min before #mono("frontier login").],
)
