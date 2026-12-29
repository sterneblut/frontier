#set document(
  title: "Frontier — 1-page guide",
  author: "Frontier",
)
#set page(
  paper: "a4",
  margin: (top: 8.2mm, bottom: 7.8mm, left: 11.5mm, right: 11.5mm),
)
#set text(
  font: ("Helvetica Neue", "Arial", "Liberation Sans", "DejaVu Sans"),
  size: 8.85pt,
  fill: rgb("#111827"),
  lang: "en",
)
#set par(leading: 0.45em, justify: false)
#show raw: set text(font: ("Menlo", "Monaco", "DejaVu Sans Mono"), size: 7.7pt, fill: rgb("#0f172a"))

#let mono(body) = box(text(font: ("Menlo", "Monaco", "DejaVu Sans Mono"), size: 7.7pt, fill: rgb("#0f172a"), body))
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

#sec("1. Open Claude Code, folders and editors")
#table(
  columns: (27%, 73%),
  inset: (x: 5pt, y: 3.1pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [*Start working*], [Run #mono("claude") (or #mono("cc")). Lossless broker (`cc-session-relay` + `tmux` + `:22`/`:443`) with native mouse click/select survives sleep and Wi-Fi/VPN switches silently. `Cmd+W` or terminal crash keeps active 24/7 sessions alive in background (`attached=0`, zero `-2` dupes; `<60s` unused scratch tabs auto-discard; end explicitly via `/exit`, `Option`-click, or #mono("frontier close")).],
  [*Open any folder*], [Run #mono("frontier open"), #mono("frontier open my-app"), or #mono("frontier open --import ./dir") (detached background upload — survives terminal crash, resumes in place without `-2` duplicates; progress & `Option`-cancel in `Frontier.app` / #mono("frontier upload")). Workspaces under `/home/claude/projects` stay independent of local folders.],
  [*Menu bar (macOS)*], [`Frontier.app` shows server region, latency, active email, 1-click live sessions right at top (`Option`-click to close any session), *New Terminal*, *Open Folder ▸* (projects, native server browser, upload from Mac), *claude.ai*, `localhost:<port>` QR links, *Switch Account…* and *Turn Off Frontier* (Spotlight `⌘Space → Frontier`).],
  [*VS Code & Cursor*], [Run #mono("code .") or #mono("cursor src/app.ts:42") on the server to open your local editor over Remote-SSH at that exact file and line. `anthropic.claude-code` stays pinned to the server.],
)

#sec("2. Clipboard, screenshots, files, ports and Computer Use")
#table(
  columns: (27%, 73%),
  inset: (x: 5pt, y: 3.1pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [*Text*], [Normal #mono("Cmd+C") / #mono("Cmd+V") work both ways (server `pbcopy` and `tmux` copy work even in `Terminal.app`). Newline: #mono("Shift+Enter") in Ghostty/WezTerm (#mono("Ctrl+J") in `Terminal.app`).],
  [*Screenshots*], [Take a screenshot and press #mono("Cmd+V") or #mono("Ctrl+V") directly in `Terminal.app`, Ghostty, iTerm2, WezTerm, Kitty, Alacritty or Warp. Uploads run strictly on demand.],
  [*Send & `from-mac`*], [Drag 1–20 files/folders (incl. iCloud, CloudStorage, Telegram `chatexport`) into terminal or menu icon, or #mono("frontier push"). From server: #mono("from-mac <path>"), #mono("from-mac -l"), or #mono("from-mac --pick") (zero popup on #mono("frontier share") folders; read-only, dotfiles/secrets excluded).],
  [*Open & take back*], [On server: #mono("open report.pdf") previews locally (`.html`/`.svg` in read-only `127.0.0.1` preview); #mono("to-mac <path>") (`open -R`) saves any size to `~/Downloads` (`rsync --partial`) & reveals in Finder. From Mac: #mono("frontier pull [-R]"). Ports: `localhost:<port>`, QR: #mono("frontier preview 3000").],
  [*Computer Use*], [Auto-reconnecting local `cua-driver` (`run_script`, `run_steps`, live `window_id`, background-first + foreground fallback when occluded; blocks Keychain, vaults, System Settings, terminals & restricted sessions; #mono("frontier cua on|off")), plus 24/7 `2560x1440` server desktop.],
)

#sec("3. Headless server sign-in and security boundaries")
#set list(spacing: 4.0pt, indent: 4pt)
- *Server hardening:* Claude Code runs as unprivileged `claude` (no `sudo`). Mandatory hooks (`cc-prompt-guard.py`, `cc-tool-guard.py`) and `settings.json` are root-locked, `nftables` enforces DNS-over-TLS, and cloud metadata (`169.254.0.0/16`) is blocked.
- *Dedicated sign-in browser:* #mono("frontier login"), #mono("frontier switch"), #mono("frontier browser"), or *claude.ai* in `Frontier.app` opens a separate Chromium window tunneled cleanly over SSH without touching your personal browser cookies.
- *Accounts & pause:* #mono("frontier switch") / #mono("frontier logout") switches or signs out cleanly (returning to your background server session); #mono("frontier off") / #mono("frontier on") pauses or resumes local services while server sessions keep running.

#sec("4. Updates, backups and moving servers")
#table(
  columns: (42%, 58%),
  inset: (x: 5pt, y: 2.9pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [#mono("frontier status") · #mono("frontier cua")], [Check latency, server status, Computer Use and open windows, or toggle local Computer Use (#mono("on|off")).],
  [#mono("frontier doctor") · #mono("frontier reconnect")], [Run end-to-end live checks, or refresh background tunnels after sleep / Wi-Fi switch (GitHub key: #mono("frontier ssh-key")).],
  [#mono("frontier update") · #mono("frontier rollback")], [Deploy a CI-verified commit atomically (preserving Claude settings & plugins), or roll back to the previous release.],
  [#mono("frontier upgrade-claude")], [Update the server's official native Claude Code binary safely as root.],
  [#mono("frontier backup")], [Save and decrypt-test an `age`-encrypted archive of server transcripts.],
  [#mono("frontier migrate 198.51.100.20")], [Check new host, back up, sign out old server, set up the new one and restore history.],
)
