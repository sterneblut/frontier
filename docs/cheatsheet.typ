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

#sec("1. Open Claude Code, workspaces and editors")
#table(
  columns: (28%, 72%),
  inset: (x: 5pt, y: 3.1pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [*Start working*], [Run #mono("claude") (or #mono("cc")). Server workspaces under `/home/claude` stay independent of local folders by default (no background two-way mirroring, so server cleanups never touch local files; opt-in sync: #mono("frontier sync add")). Auto-Mosh keeps sessions alive across Wi-Fi switches with automatic TCP SSH fallback; `/usr/bin/cc` and `~/.local/bin/claude` stay untouched.],
  [*Menu bar (macOS)*], [`Frontier.app` shows server location and latency with *New Terminal*, *claude.ai*, live `localhost:<port>` QR links when running, and *Turn Off* — drop files or folders onto the icon to upload; hold `Option` for IP, sessions, Computer Use and reconnect.],
  [*VS Code & Cursor*], [Run #mono("code .") or #mono("cursor src/app.ts:42") on the server to open your local editor over Remote-SSH at that exact file and line. `anthropic.claude-code` stays pinned to the server.],
  [*Pause / resume*], [#mono("frontier off") stops local services and tunnels while server sessions keep running; #mono("frontier on") brings them back.],
)

#sec("2. Computer Use, clipboard, screenshots, files and ports")
#table(
  columns: (28%, 72%),
  inset: (x: 5pt, y: 3.1pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [*Computer Use*], [Connects in the background to your local `cua-driver` (zero cursor/focus theft; blocks `Claude.app`, Keychain, password managers and terminals; toggle via #mono("frontier cua on|off")) and keeps a persistent virtual desktop on the server when your laptop is closed.],
  [*Text & dictation*], [Normal #mono("Cmd+C") / #mono("Cmd+V") work both ways (server `pbcopy` and `tmux` copy work even in `Terminal.app`). Newline: #mono("Shift+Enter") in Ghostty/WezTerm (#mono("Ctrl+J") in `Terminal.app`). Use macOS Dictation (#mono("Fn Fn")) inline, or #mono("frontier dictate") for offline Whisper.],
  [*Screenshots*], [Take a screenshot and press #mono("Cmd+V") or #mono("Ctrl+V") directly in `Terminal.app`, Ghostty, iTerm2, WezTerm, Kitty, Alacritty or Warp (or #mono("frontier paste")). Uploads run strictly on demand.],
  [*Send to server*], [Drag 1–20 files or folders from Finder straight into the terminal or onto the menu bar icon (uploaded one-way to `~/.frontier/inbox/`; dotfiles/secrets refused), copy in Finder + #mono("Ctrl+V"), or run #mono("frontier push <path...>").],
  [*Open & take back*], [On the server, #mono("open report.pdf") previews safe docs/images/URLs locally; #mono("to-mac <file_or_dir>") (or #mono("open -R")) saves any file or folder of any size straight to `~/Downloads` and reveals it in Finder. From your computer: #mono("frontier pull [-R] <remote> [dest]"). User dev ports appear on `localhost:<port>` (phone QR: #mono("frontier preview 3000")).],
)

#sec("3. Keeping one static IPv4 for Anthropic")
#set list(spacing: 4.5pt, indent: 4pt)
- *One egress IP:* the server drops all IPv6 traffic, enforces DNS-over-TLS and blocks cloud metadata for non-root users. Mandatory hooks and settings are root-locked, and startup blocks automatically if IP, DNS, timezone, environment or settings drift.
- *No second client IP:* close local `Claude.app` and sign out of mobile Claude on your phone (optional #mono("frontier quarantine on") / #mono("off") moves local browser-extension manifests and URL handlers aside).
- *Sign-in & billing:* always open `claude.ai` via #mono("frontier login"), #mono("frontier browser"), or *claude.ai* in `Frontier.app` — a separate Chromium window routed through the server's SSH tunnel that refuses to start if the tunnel drops.

#sec("4. Updates, Telegram bot, backups and moving servers")
#table(
  columns: (41%, 59%),
  inset: (x: 5pt, y: 2.9pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [#mono("frontier status") · #mono("frontier cua")], [Check latency, egress, sync, Computer Use and open windows, or toggle local Computer Use (#mono("on|off")).],
  [#mono("frontier doctor") · #mono("frontier reconnect")], [Run end-to-end live checks, or heal the SSH tunnel after sleep / Wi-Fi switch (GitHub key: #mono("frontier ssh-key")).],
  [#mono("frontier telegram setup")], [Enable optional Telegram Architect (token stored hidden under an isolated user + one-tap pairing link).],
  [#mono("frontier update") · #mono("frontier rollback")], [Deploy a CI-verified commit atomically, or roll back to the previous release.],
  [#mono("frontier backup")], [Save and decrypt-test an `age`-encrypted archive of transcripts and bot state.],
  [#mono("frontier migrate 198.51.100.20")], [Check new host, back up, sign out old server, set up the new one and restore history. Wait 15 min before #mono("frontier login").],
)
