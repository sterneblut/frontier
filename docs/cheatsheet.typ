#set document(
  title: "Frontier — 1-page guide",
  author: "Frontier",
)
#set page(
  paper: "a4",
  margin: (top: 8.6mm, bottom: 8.2mm, left: 11.5mm, right: 11.5mm),
)
#set text(
  font: ("Helvetica Neue", "Arial", "Liberation Sans", "DejaVu Sans"),
  size: 9.0pt,
  fill: rgb("#111827"),
  lang: "en",
)
#set par(leading: 0.46em, justify: false)
#show raw: set text(font: ("Menlo", "Monaco", "DejaVu Sans Mono"), size: 7.8pt, fill: rgb("#0f172a"))

#let mono(body) = box(text(font: ("Menlo", "Monaco", "DejaVu Sans Mono"), size: 7.8pt, fill: rgb("#0f172a"), body))
#let sec(title) = {
  v(4.8pt)
  text(size: 10.3pt, weight: "bold", fill: rgb("#0f172a"), title)
  v(1.0pt)
  line(length: 100%, stroke: 0.6pt + rgb("#cbd5e1"))
  v(2.0pt)
}

#grid(
  columns: (1fr, auto),
  column-gutter: 12pt,
  align: (left + bottom, right + bottom),
  [
    #text(size: 15.0pt, weight: "bold", fill: rgb("#0f172a"))[Frontier — daily guide]
    #v(1pt)
    #text(size: 8.4pt, fill: rgb("#475569"))[Run Claude Code on your Linux server as if it were local]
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
  inset: (x: 5pt, y: 3.4pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [*Start working*], [Run #mono("claude") (or #mono("cc")). Server workspaces under `/home/claude` stay independent of local folders (no background two-way mirroring, so server cleanups never touch local files). Auto-Mosh keeps sessions alive across sleep and Wi-Fi switches with automatic TCP SSH fallback; `/usr/bin/cc` and `~/.local/bin/claude` stay untouched.],
  [*Menu bar (macOS)*], [`Frontier.app` shows server country and latency with *New Terminal*, *claude.ai*, live `localhost:<port>` QR links when running, and *Turn Off* — drop files or folders onto the icon to upload; hold `Option` for IP, sessions, Computer Use and reconnect.],
  [*VS Code & Cursor*], [Run #mono("code .") or #mono("cursor src/app.ts:42") on the server to open your local editor over Remote-SSH at that exact file and line. `anthropic.claude-code` stays pinned to the server.],
  [*Pause / resume*], [#mono("frontier off") stops local services and tunnels while server sessions keep running; #mono("frontier on") brings them back.],
)

#sec("2. Clipboard, screenshots, files, ports and Computer Use")
#table(
  columns: (28%, 72%),
  inset: (x: 5pt, y: 3.4pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [*Text*], [Normal #mono("Cmd+C") / #mono("Cmd+V") work both ways (server `pbcopy` and `tmux` copy work even in `Terminal.app`). Newline: #mono("Shift+Enter") in Ghostty/WezTerm (#mono("Ctrl+J") in `Terminal.app`).],
  [*Screenshots*], [Take a screenshot and press #mono("Cmd+V") or #mono("Ctrl+V") directly in `Terminal.app`, Ghostty, iTerm2, WezTerm, Kitty, Alacritty or Warp. Uploads run strictly on demand.],
  [*Send to server*], [Drag 1–20 files or folders from Finder straight into the terminal or onto the menu bar icon (uploaded one-way to `~/.frontier/inbox/`; dotfiles/secrets refused), copy in Finder + #mono("Ctrl+V"), or run #mono("frontier push <path...>").],
  [*Open & take back*], [On the server, #mono("open report.pdf") previews safe docs/images/URLs locally; #mono("to-mac <file_or_dir>") (or #mono("open -R")) saves any file or folder of any size straight into `~/Downloads` (resumable across VPN drops) and reveals it in Finder. From your computer: #mono("frontier pull [-R] <remote> [dest]"). User dev ports appear on `localhost:<port>` (phone QR: #mono("frontier preview 3000")).],
  [*Computer Use*], [Connects in the background to your local `cua-driver` (zero cursor/focus theft; blocks `Claude.app`, Keychain, password managers and terminals; toggle via #mono("frontier cua on|off")) and keeps a persistent virtual desktop on the server when your laptop is closed.],
)

#sec("3. Keeping one static IPv4 for Anthropic")
#set list(spacing: 4.8pt, indent: 4pt)
- *One egress IP:* the server drops all IPv6 traffic, enforces DNS-over-TLS and blocks cloud metadata for non-root users. Mandatory guards (`cc-prompt-guard.py`, `cc-tool-guard.py`) and settings are root-locked, and startup blocks automatically if IP, DNS, timezone, environment or settings drift.
- *No second client IP:* close local `Claude.app` and sign out of mobile Claude on your phone so only the server talks to Anthropic.
- *Sign-in & billing:* always open `claude.ai` via #mono("frontier login"), #mono("frontier browser"), or *claude.ai* in `Frontier.app` — a separate Chromium window routed through the server's SSH tunnel that refuses to start if the tunnel drops.

#sec("4. Updates, backups and moving servers")
#table(
  columns: (42%, 58%),
  inset: (x: 5pt, y: 3.2pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [#mono("frontier status") · #mono("frontier cua")], [Check latency, egress, Computer Use and open windows, or toggle local Computer Use (#mono("on|off")).],
  [#mono("frontier doctor") · #mono("frontier reconnect")], [Run end-to-end live checks, or heal the SSH tunnel after sleep / Wi-Fi switch (GitHub key: #mono("frontier ssh-key")).],
  [#mono("frontier update") · #mono("frontier rollback")], [Deploy a CI-verified commit atomically, or roll back to the previous release.],
  [#mono("frontier upgrade-claude")], [Update the server's official native Claude Code binary safely as root.],
  [#mono("frontier backup")], [Save and decrypt-test an `age`-encrypted archive of server transcripts.],
  [#mono("frontier migrate 198.51.100.20")], [Check new host, back up, sign out old server, set up the new one and restore history. Wait 15 min before #mono("frontier login").],
)
