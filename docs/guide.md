# Frontier — user guide

Frontier runs the official native Claude Code binary on a Linux server while keeping daily work on macOS and Linux feeling local.

## 1. First setup

1. Create a fresh Ubuntu 24.04/26.04 LTS or Debian server (`x86_64` or `arm64`) in a supported region with a dedicated static IPv4 address.
2. Run the one-command installer (or `/frontier:connect` inside Claude Code):

```sh
curl -fsSL https://raw.githubusercontent.com/sterneblut/frontier/main/bin/install.sh | sh -s -- 203.0.113.10
```

Or from a local git clone: `./bin/frontier connect 203.0.113.10`.

`frontier connect` detects the server's CPU architecture, Cloudflare country code and timezone automatically (pass `--user`, `--key`, `--country` or `--tz` to override). If the server still uses password login, it offers to copy your SSH key in one step.

During setup, Frontier:
- locks outbound traffic to IPv4 (blocking IPv6 in `nftables` while keeping DHCPv4 open for cloud reboots, plus `cc-ipv6-lock.service` after boot), enforces strict DNS-over-TLS (`1.1.1.1` / `9.9.9.9` / `8.8.8.8` on TCP `:853`, suppressing ISP DHCP DNS) and blocks cloud metadata (`169.254.0.0/16`) for non-root users;
- installs hardened OpenSSH rules at `/etc/ssh/sshd_config.d/00-frontier.conf` (ahead of cloud-init defaults) and separates the `claude` user (no `sudo`) from the optional `architect` bot user;
- enforces mandatory security hooks and environment via root-owned `/etc/claude-code/managed-settings.json`, wraps the official Claude Code binary behind `cc-hygiene preflight` and hashes local `~/.claude.json` device IDs with a random salt so accidental cloning onto the server is blocked;
- installs server-side browser, document, desktop Computer Use, data and offline voice tools (`Playwright`, `LibreOffice`, `Typst`, `Xvfb :99` `2560×1440` + `Openbox` + `AT-SPI`, Linux `cua-driver` + `cc-cua-mcp`, `DuckDB`, `faster-whisper`, `mosh`, `tmux`);
- installs the local client services (`mac-bridge`, `cua-bridge`, `vps-link`, `port-watcher`), shell integration (`~/.frontier/shell/init.zsh` / `init.bash` — keeping `/usr/bin/cc` untouched for compilers and builds), completions and VS Code / Cursor remote pinning (backing up existing editor settings before updating, and leaving existing WezTerm/Ghostty configs untouched).

## 2. Working across projects

Just `cd` into any folder and run `claude` (or `cc`):

```sh
cd ~/work/my-api
claude
```

All native Claude Code flags and pipes work transparently (`claude -c`, `claude -r`, `claude -w feat`, `claude agents`, `git diff | claude -p "review"`), and if the server is unreachable the wrapper fails closed instead of silently falling back to your local IP (bypass with `FRONTIER_LOCAL=1 claude` or toggle with `frontier wrap off`).

If the folder is not synced yet, Frontier syncs project folders (those with markers like `.git` or `package.json`, as well as dedicated workspace subdirectories such as `~/Desktop/<project>` or `~/work/<project>`) automatically, or asks once for other folders (including `~/Documents` and `~/Downloads`), starts two-way Mutagen sync, mirrors the path on the server and opens Claude Code straight inside that directory. You can also pick any folder from **Open Folder…** in `Frontier.app`, drop a folder onto the menu bar icon, or run `frontier sync add .`. Pass `cc --shell` for a plain server bash shell instead of launching `claude` directly.

Mutagen keeps `.git` synced (skipping only transient lockfiles and local `fsmonitor` sockets) so `git status`, `git diff`, `git commit` and `claude --worktree` work natively on the server, while excluding heavy cross-OS build directories (`node_modules`, `target`, `.next`, `.build`, `.venv`, `__pycache__`, etc.). Add extra per-project exclusions in `.frontierignore`. For GitHub SSH auth on the server, `frontier ssh-key` copies `/home/claude/.ssh/id_ed25519_github.pub` to your clipboard.

## 3. Computer Use, clipboard, screenshots, local files, editors and ports

- **Dual-plane native Computer Use:** Frontier configures two MCP servers in `/home/claude/.claude.json`:
  - `cua-driver` (`cc-cua-mcp --target auto`) bridges over a `0600` reverse Unix socket (`~/.frontier/cua-mcp.sock`) to your Mac/Linux `CuaDriver.app` / `cua-driver` in background mode (`delivery_mode: "background"` — zero cursor or window-focus theft), falling back seamlessly to the VPS `:99` desktop when your laptop is offline or paused. Client-side JSON-RPC guardrails (`cc-cua-bridge.py`) and `policy.ts` (`mcp__cua*`) mechanically verify PID/window ownership and block `Claude.app` / Anthropic domains, password managers / Keychain, `clipboard_read`, `run_script`, foreground focus actions (`bring_to_front`, `kill_app`, `delivery_mode: "foreground"`, `focus: true`), and local terminal apps. Toggle via `Option`-click in `Frontier.app` (**Computer Use on This Mac**, shown automatically if paused) or `frontier cua on|off|status`.
  - `cua-linux` (`cc-cua-mcp --target vps`) always drives the server's 24/7 `2560×1440` Openbox + AT-SPI desktop on `DISPLAY=:99`, so automated desktop/browser QA runs even with the laptop lid closed.
- **Text:** `Cmd+C` / `Cmd+V` work both ways. Server `pbcopy` and `tmux` mouse selection push UTF-8 back to your computer over the reverse bridge, so copying works even in Apple `Terminal.app`. Use `Shift+Enter` for a newline.
- **Screenshots:** take a screenshot and press `Cmd+V` or `Ctrl+V` directly in `Terminal.app`, Ghostty, iTerm2 or WezTerm. Frontier uploads images strictly on demand (no background clipboard mirroring, never touching text or password managers).
- **Local files:** three ways, without manual `scp`:
  1. Drag 1–20 files from Finder straight into your terminal — `cc-pty-wrap.py` uploads them into `~/.frontier/inbox/` (auto-cleaned after 14 days) and rewrites the local paths in-flight (dotfiles, symlinks and secret folders like `~/.ssh` are refused).
  2. Copy files in Finder (`Cmd+C`) and press `Ctrl+V` in your terminal, or drop files/folders onto the `Frontier.app` menu bar icon.
  3. Run `frontier push <file>`.
- **Dictation:** standard macOS Dictation (`Fn Fn`) works directly inside any terminal. For offline local `mlx-whisper` (Apple Silicon) or server Whisper from the CLI, run `frontier dictate [--lang ru|en]`.
- **Opening files, editors and ports:** on the server, `open report.pdf` and `open .` open synced files and folders locally (flushing Mutagen first so edits never land in an ephemeral cache), and `code .`, `code src/app.ts:42`, `code -d old.ts new.ts` or `cursor .` opens local VS Code or Cursor over Remote-SSH at that exact file, line or side-by-side diff (with `vscode://` / `cursor://` URI fallback on macOS if CLI binaries are not in `PATH`). Real user dev servers opened by Claude appear on `localhost:<port>` within seconds while internal Claude OAuth/IDE sockets are filtered out by `/proc` owner.
- **Phone preview:** click **localhost:3000 → Open on Phone (QR)…** in `Frontier.app` for a QR window (closes its LAN tunnel when dismissed), or run `frontier preview 3000` in a terminal. Traffic stays on your local Wi-Fi; your phone never contacts Anthropic.

## 4. Keeping one static IP and signing in

1. Pause local Claude browser extensions and URL handlers: `frontier quarantine on` (or click **Pause Browser Claude Extension** / **Quit Local Claude.app** in `Frontier.app` when detected). Restore anytime with `frontier quarantine off`.
2. Close `/Applications/Claude.app` on your computer and sign out of the mobile Claude app on your phone.
3. Run `frontier login` (or click **Sign in to Claude…** / **Open claude.ai** in `Frontier.app`). OAuth opens in a separate Chromium profile routed strictly through the server's SSH SOCKS5 tunnel (`127.0.0.1:10880`) with non-proxied WebRTC UDP and QUIC disabled. Complete login and 2FA yourself in that window.
4. Use `frontier browser` whenever you need `claude.ai` or billing later.

## 5. Optional 24/7 Telegram bot (Architect)

Frontier includes a Linux port of [Architect](https://github.com/sternblut/architect) with the bot token isolated in `/etc/architect-secrets/private/telegram-bot.token` (`architect:architect 0600`) behind a local proxy (`127.0.0.1:47301`).

```sh
frontier telegram setup
```

`frontier telegram setup` reads your `@BotFather` token without echoing it, stores it under `architect` (`0600`) on the server, starts the proxy and bot, and prints the one-tap Telegram pairing link. Manage it anytime with `frontier telegram status|pair|logs|off`.

Your folders, sites and GitHub settings stay in `/etc/architect-secrets/config.local.json` (root-owned, readable by `claude` and `architect`) and survive updates.

## 6. Pause, update, roll back, back up and move servers

- **Pause / resume locally:** `frontier off` stops local services and tunnels while sessions on the server keep running; `frontier on` starts them back up.
- **Update the server:** from a git checkout, push to `main`, wait for GitHub Actions CI to pass, then run `frontier update` (alias: `deploy`). Releases unpack under `/opt/frontier/releases/<sha>/` and swap `/opt/frontier/current` atomically; if a post-swap check fails, it rolls back automatically.
- **Roll back:** `frontier rollback` returns to the previous release and re-verifies `cc-hygiene`.
- **Back up transcripts:** `frontier backup` saves `~/.claude/projects`, `history.jsonl` and `~/.architect/state` into an `age`-encrypted archive under `~/.frontier/backups` and verifies decryption.
- **Change locked server settings:** `frontier settings --theme light --effort high --mode plan` updates `/home/claude/.claude/settings.json` over your admin SSH account, refreshes its integrity hash and re-locks the file. Run `frontier settings` with no flags to inspect current values.
- **Move to a new server:** `frontier migrate 198.51.100.20` checks SSH access to the new server first, backs up transcripts, signs out cleanly on the old host, sets up the new host and restores history without `.claude.json` or credentials. If the old server is unreachable and you already have a local backup, pass `--offline-old` and keep the old host powered off. Wait 15 minutes before running `frontier login` on the new IP so the two IPs do not overlap.

## 7. Troubleshooting

- **Check everything:** `frontier doctor` (or `frontier status` and `frontier hygiene`).
- **UDP blocked on hotel/corporate Wi-Fi:** `cc --mosh` falls back to `ssh + tmux` automatically.
- **After sleep or Wi-Fi/hotspot switch:** `Frontier.app` reconnects automatically; manually run `frontier reconnect --force`.
- **Multiple GitHub accounts on the server:** add `includeIf "gitdir:/home/claude/projects/work/"` entries to `/home/claude/.gitconfig.local` (never overwritten by updates; `ForwardAgent` stays off).
- **Extra protected local ports or sync ignores:** set `FRONTIER_PROTECTED_PORTS="8080,9222,5432"` or `FRONTIER_SYNC_IGNORES="scratch,notes"` in `~/.frontier/target.env`.
