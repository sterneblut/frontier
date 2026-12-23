#set document(
  title: "Frontier — 1-page guide",
  author: "Frontier",
)
#set page(
  paper: "a4",
  margin: (top: 9.5mm, bottom: 9.0mm, left: 12mm, right: 12mm),
)
#set text(
  font: ("Helvetica Neue", "Arial", "Liberation Sans", "DejaVu Sans"),
  size: 9.2pt,
  fill: rgb("#111827"),
  lang: "en",
)
#set par(leading: 0.48em, justify: false)
#show raw: set text(font: ("Menlo", "Monaco", "DejaVu Sans Mono"), size: 7.9pt, fill: rgb("#0f172a"))

#let mono(body) = box(text(font: ("Menlo", "Monaco", "DejaVu Sans Mono"), size: 7.9pt, fill: rgb("#0f172a"), body))
#let sec(title) = {
  v(5.5pt)
  text(size: 10.5pt, weight: "bold", fill: rgb("#0f172a"), title)
  v(1.2pt)
  line(length: 100%, stroke: 0.6pt + rgb("#cbd5e1"))
  v(2.2pt)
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

#sec("1. Open Claude Code, projects and editors")
#table(
  columns: (28%, 72%),
  inset: (x: 5pt, y: 3.3pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [*Start working*], [`cd` into any folder and run #mono("claude") (or #mono("cc")). Project folders (`.git`, `package.json`, etc.) and subdirectories under `~/Desktop` or workspace dirs sync automatically; `/usr/bin/cc` stays untouched. Use #mono("cc --shell") for bash or #mono("cc --mosh") on flaky Wi-Fi.],
  [*Menu bar (macOS)*], [`Frontier.app` shows live server/quarantine status, opens Claude Code in your active terminal, connects folders (*Projects → Add Folder…*), shows non-activating HUD pills and accepts dropped files or folders on its icon.],
  [*VS Code & Cursor*], [Run #mono("code .") or #mono("cursor src/app.ts:42") on the server to open your local editor over Remote-SSH at that exact file and line. `anthropic.claude-code` stays pinned to the server.],
  [*Pause / resume*], [#mono("frontier off") stops local services and tunnels while server sessions keep running; #mono("frontier on") brings them back.],
)

#sec("2. Clipboard, screenshots, local files, voice and ports")
#table(
  columns: (28%, 72%),
  inset: (x: 5pt, y: 3.3pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [*Text & voice*], [Normal #mono("Cmd+C") / #mono("Cmd+V") work both ways (server `pbcopy` and `tmux` copy work even in `Terminal.app`). Newline: #mono("Shift+Enter"). Voice input via local `mlx-whisper` (or server Whisper): *Voice Input* (#mono("Ctrl+Option+D")) or #mono("frontier dictate").],
  [*Screenshots*], [Take a screenshot and press #mono("Cmd+V") or #mono("Ctrl+V") directly in `Terminal.app`, Ghostty, iTerm2 or WezTerm. Uploads run strictly on demand — zero background clipboard mirroring.],
  [*Local files*], [Drag 1–20 files from Finder straight into the terminal (paths rewrite to `~/.frontier/inbox/` automatically; dotfiles/secrets refused), copy in Finder + #mono("Ctrl+V"), drop on the menu bar icon, or run #mono("frontier push <file>").],
  [*`open` & `localhost`*], [On the server, #mono("open report.pdf"), #mono("open .") and #mono("cc-notify") run locally (flushing sync first; executables, `.html` and `.svg` refused). Dev ports opened by Claude appear on `localhost:<port>` automatically.],
  [*Phone preview*], [Click *Ports → Phone Preview :3000 (QR)…* in `Frontier.app` for a QR window, or run #mono("frontier preview 3000"). Stays on your Wi-Fi; your phone does not contact Anthropic.],
)

#sec("3. Keeping one static IPv4 for Anthropic")
#set list(spacing: 5pt, indent: 4pt)
- *One egress IP:* the server drops all IPv6 traffic, pins DNS to strict DoT (`:853`) and blocks cloud metadata (`169.254.0.0/16`) for non-root users. Mandatory hooks live in `/etc/claude-code/managed-settings.json` (`root:root`), and `cc-hygiene` checks IPv4, IPv6, DNS, timezone, environment and settings hashes before every launch (`exit 77` on drift).
- *Pause browser extensions:* run #mono("frontier quarantine on") (or click *Local Plugins Paused* in `Frontier.app`; restore with #mono("frontier quarantine off")), close `Claude.app` and sign out of mobile Claude on your phone.
- *Sign-in & billing:* always open `claude.ai` via #mono("frontier login") or #mono("frontier browser") — a separate Chromium profile routed through the server's SSH SOCKS5 tunnel that refuses to start if the tunnel drops.

#sec("4. Updates, Telegram bot, backups and moving servers")
#table(
  columns: (41%, 59%),
  inset: (x: 5pt, y: 3.1pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [#mono("frontier status") · #mono("frontier reconnect")], [Check latency, egress check, sync and ports (`--json` supported) or reconnect after sleep / Wi-Fi switch.],
  [#mono("frontier doctor") · #mono("frontier ssh-key")], [Run end-to-end live checks; copy the server's dedicated GitHub SSH public key.],
  [#mono("frontier telegram setup")], [Enable optional Telegram Architect (token stored hidden under `architect`, `0600`) and print the pairing link.],
  [#mono("frontier update") · #mono("frontier rollback")], [Deploy a CI-verified commit atomically, or roll back to the previous release.],
  [#mono("frontier backup")], [Save and decrypt-test an `age`-encrypted archive of transcripts and bot state.],
  [#mono("frontier migrate 198.51.100.20")], [Check new host, back up, sign out old server, set up the new one and restore history. Wait 15 min before #mono("frontier login").],
)
