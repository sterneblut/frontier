# Frontier — daily guide

## 1. Open Claude Code, workspaces and editors
- **Start working:** run `claude` (or `cc`). Server workspaces under `/home/claude` stay independent of your local folders (no background two-way mirroring, so server cleanups never touch local files). Auto-Mosh keeps sessions alive across sleep and Wi-Fi switches with automatic TCP SSH fallback; `/usr/bin/cc` and `~/.local/bin/claude` stay untouched (`FRONTIER_LOCAL=1 claude` runs locally). Use `cc --shell` for bash.
- **Menu bar (macOS):** `Frontier.app` shows server country and latency with **New Terminal**, **claude.ai**, live `localhost:<port>` QR links when running, and **Turn Off** — drop files or folders onto the icon to upload; hold `Option` for IP, sessions, Computer Use and reconnect.
- **VS Code & Cursor:** run `code .` or `cursor src/app.ts:42` on the server to open your local editor over Remote-SSH at that exact file and line (`anthropic.claude-code` stays pinned to the server).
- **Pause / resume:** `frontier off` stops local services and tunnels while server sessions keep running; `frontier on` brings them back.

## 2. Clipboard, screenshots, files, ports and Computer Use
- **Text:** `Cmd+C` / `Cmd+V` work both ways (server `pbcopy` and `tmux` copy work even in `Terminal.app`). Newline: `Shift+Enter` in Ghostty/WezTerm (`Ctrl+J` in `Terminal.app`).
- **Screenshots:** press `Cmd+V` or `Ctrl+V` directly in `Terminal.app`, Ghostty, iTerm2, WezTerm, Kitty, Alacritty or Warp. Uploads run strictly on demand — never touching text or password managers.
- **Send to server:** drag 1–20 files or folders from Finder straight into the terminal or onto the menu bar icon (uploaded one-way to `~/.frontier/inbox/`; dotfiles/secrets refused), copy in Finder + `Ctrl+V`, or run `frontier push [--dest <dir>] <path...>`.
- **Open, download & `localhost`:** on the server, `open report.pdf` previews safe documents, images or URLs locally (executables, `.html` and `.svg` refused); `to-mac <file_or_dir>` (or `open -R`) saves any file or folder of any size straight into `~/Downloads` (resumable across VPN drops) and reveals it in Finder. From your computer: `frontier pull [-R] <remote> [dest]`. User dev ports appear on `localhost:<port>` (internal Claude/IDE sockets filtered out); share on phone via **localhost:3000 → Phone QR Code…** or `frontier preview 3000`.
- **Computer Use:** connects in the background to your local `cua-driver` (zero cursor/focus theft; blocks `Claude.app` / `claude.ai`, Keychain/password managers and terminals; toggle via `frontier cua on|off`) and keeps a persistent virtual desktop on the server when your laptop is closed.

## 3. Keeping one static IPv4 for Anthropic
- **One egress IP:** the server drops all IPv6 traffic, enforces DNS-over-TLS and blocks cloud metadata for non-root users. Mandatory guards are root-locked, and startup blocks automatically if IP, DNS, timezone, environment or settings drift.
- **No second client IP:** close local `Claude.app` and sign out of mobile Claude on your phone.
- **Sign-in & billing:** use `frontier login`, `frontier browser`, or **claude.ai** in `Frontier.app` — a separate Chromium window routed through the server's SSH tunnel that refuses to start if the tunnel drops.

## 4. Updates, backups and moving servers
- `frontier status [--json]` / `frontier cua [status|on|off]` / `frontier hygiene` / `frontier reconnect` / `frontier doctor` / `frontier ssh-key` — status, Computer Use toggle, checks, reconnect and server GitHub key.
- `frontier update` / `frontier rollback` / `frontier upgrade-claude` — CI-verified atomic update, rollback, and root-isolated Claude Code upgrades.
- `frontier backup` — `age`-encrypted archive of server transcripts.
- `frontier migrate 198.51.100.20` — check new host, back up, sign out old server, set up the new one and restore history (wait 15 min before `frontier login`).
