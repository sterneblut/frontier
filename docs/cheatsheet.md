# Frontier — daily guide

## 1. Open Claude Code, folders and editors
- **Start working:** run `claude` (or `cc`). Interactive tabs run through a sequenced session broker (`cc-session-relay` + `tmux` + Happy-Eyeballs `:22`/`:443`), surviving sleep, Wi-Fi ↔ hotspot handoffs and VPN switches silently in place with zero lost or duplicate keystrokes. Closing a terminal window (`Cmd+W`) closes its server session cleanly while keeping transcripts for `claude -r` / `/resume`; press `Ctrl+B, d` to detach to the background intentionally. `/usr/bin/cc` and `~/.local/bin/claude` stay untouched (`FRONTIER_LOCAL=1 claude` runs locally); use `cc --shell` for bash or `--new` for a parallel window.
- **Open any server folder:** run `frontier open` (interactive picker), `frontier open my-app`, or `frontier open --import ./dir` (one-way upload). Server workspaces under `/home/claude/projects` stay independent of local folders, so server cleanups never touch local files.
- **Menu bar (macOS):** `Frontier.app` shows server region, latency, active account, 1-click live sessions right at top (hold `Option` to close any session), **New Terminal**, **Open Folder ▸** (projects, native server folder browser, and upload from Mac), **claude.ai**, live `localhost:<port>` QR links, **Switch Account…**, and **Turn Off Frontier** (reopen anytime via Spotlight `⌘Space → Frontier`; hold `Option` for diagnostics).
- **VS Code & Cursor:** run `code .` or `cursor src/app.ts:42` on the server to open your local editor over Remote-SSH at that exact file and line (`anthropic.claude-code` stays pinned to the server).

## 2. Clipboard, screenshots, files, ports and Computer Use
- **Text:** `Cmd+C` / `Cmd+V` work both ways (server `pbcopy` and `tmux` copy work even in `Terminal.app`). Newline: `Shift+Enter` in Ghostty/WezTerm (`Ctrl+J` in `Terminal.app`).
- **Screenshots:** press `Cmd+V` or `Ctrl+V` directly in `Terminal.app`, Ghostty, iTerm2, WezTerm, Kitty, Alacritty or Warp. Uploads run strictly on demand — never touching text or password managers.
- **Send to server:** drag 1–20 files or folders from Finder straight into the terminal or onto the menu bar icon (uploaded one-way to `~/.frontier/inbox/`; dotfiles/secrets refused), copy in Finder + `Ctrl+V`, or run `frontier push [--dest <dir>] <path...>`.
- **Open, download & `localhost`:** on the server, `open report.pdf` previews safe documents, images or URLs locally (`.html` and `.svg` open in an isolated read-only `127.0.0.1` preview; executables and macro formats are refused); `to-mac <file_or_dir>` (or `open -R`) saves any file or folder of any size straight into `~/Downloads` (resumable via `rsync --partial`) and reveals it in Finder. From your computer: `frontier pull [-R] <remote> [dest]`. User dev ports appear on `localhost:<port>` (phone QR: **localhost:3000 → Phone QR Code…** or `frontier preview 3000`).
- **Computer Use:** connects in the background to your local `cua-driver` (zero cursor/focus theft; blocks Keychain, password managers, terminals and restricted sessions; toggle via `frontier cua on|off`) and keeps a persistent `2560x1440` virtual desktop on the server when your laptop is closed.

## 3. Headless server sign-in and security boundaries
- **Server hardening:** Claude Code runs as unprivileged `claude` (no `sudo`). Mandatory hooks (`cc-prompt-guard.py`, `cc-tool-guard.py`) and `settings.json` are root-locked, `nftables` enforces clean networking and encrypted DNS-over-TLS, and cloud metadata (`169.254.0.0/16`) is blocked.
- **Dedicated sign-in browser:** `frontier login`, `frontier switch`, `frontier browser`, or **claude.ai** in `Frontier.app` opens a separate Chromium window tunneled cleanly over SSH without touching your personal browser cookies.
- **Account switching & pause:** `frontier switch` / `frontier logout` switches or signs out cleanly (returning you to your background server session); `frontier off` / `frontier on` pauses or resumes local services while server sessions keep running.

## 4. Updates, backups and moving servers
- `frontier status [--json]` / `frontier cua [status|on|off]` / `frontier hygiene` / `frontier reconnect` / `frontier doctor` / `frontier ssh-key` — status, Computer Use toggle, checks, reconnect and server GitHub key.
- `frontier update` / `frontier rollback` / `frontier upgrade-claude` — CI-verified atomic update (preserving Claude settings and plugins), rollback, and root-isolated Claude Code upgrades.
- `frontier backup` — `age`-encrypted archive of server transcripts.
- `frontier migrate 198.51.100.20` — check new host, back up, sign out old server, set up the new one and restore history.
