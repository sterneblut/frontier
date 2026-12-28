# Frontier — user guide

Frontier runs the official native Claude Code binary on a Linux server while keeping daily work on macOS and Linux feeling local.

## 1. One-command setup

1. Create a fresh Ubuntu 24.04/26.04 LTS or Debian server (`x86_64` or `arm64`) in a supported region with a dedicated static IPv4 address.
2. Run the one-command installer (or `/frontier:connect` inside Claude Code):

```sh
curl -fsSL https://raw.githubusercontent.com/sterneblut/frontier/main/bin/install.sh | sh -s -- 203.0.113.10
```

Or from a local git clone: `./bin/frontier connect 203.0.113.10`. Pass `--no-login` to stop right before the interactive sign-in step, or `--user`, `--key`, `--country`, `--tz` to override defaults.

During setup, Frontier automatically:
- installs `mosh` via Homebrew if missing on macOS and copies your SSH key to the server if password auth is still active;
- locks outbound server traffic to IPv4 (blocking IPv6 in `nftables` while keeping DHCPv4 open for cloud reboots), enforces DNS-over-TLS (`1.1.1.1` / `9.9.9.9` / `8.8.8.8`, suppressing ISP DHCP DNS) and blocks cloud metadata (`169.254.0.0/16`) for non-root users;
- hardens OpenSSH (`00-frontier.conf`, ahead of cloud-init defaults) with dual-port `:22`/`:443` and separates the unprivileged `claude` user (no `sudo`);
- locks mandatory fail-closed guards under `root` (`/etc/claude-code/managed-settings.json` with `cc-prompt-guard.py` and `cc-tool-guard.py`), verifies egress and settings hashes before every launch, blocks `--restricted`/`--bare`/custom `--settings`, and hashes local `~/.claude.json` device IDs so accidental cloning onto the server is prevented;
- installs server-side browser, document, virtual desktop and data tools (`Playwright`, `LibreOffice`, `Typst`, virtual desktop + Linux `cua-driver`, `DuckDB`, `qsv`, `mosh`, `tmux`) — servers with under `3.5 GB` RAM automatically use the lighter `core` profile unless `FRONTIER_PROFILE=full` is set;
- sets up background local services, `Frontier.app` (macOS), shell integration (`~/.zshrc` / `~/.bashrc` + `~/.frontier/bin/claude`, leaving `/usr/bin/cc` and `~/.local/bin/claude` untouched), completions, and VS Code / Cursor remote pinning;
- registers the server's GitHub SSH key automatically if `gh` is signed in, and opens the isolated server-IP sign-in browser followed by a live Claude Code session.

## 2. Workspaces and file transfer

Run `claude` (or `cc`) from any terminal:

```sh
claude
```

All native Claude Code flags and pipes work transparently (`claude -c`, `claude -r`, `claude -w feat`, `claude agents`, `git diff | claude -p "review"`). If the server is unreachable, the wrapper fails closed instead of falling back to your local IP (override with `FRONTIER_LOCAL=1 claude` or toggle with `frontier wrap off`). Interactive sessions use auto-Mosh UDP with automatic TCP SSH fallback and reattach the exact live session on reconnect with zero duplicates. Pass `cc --shell` for a plain server bash shell.

Server workspaces under `/home/claude` are completely independent of local folders on your computer — there is no background two-way mirroring, so moving, reorganizing or deleting files on the server (or working across multiple concurrent sessions) never touches local files on your laptop. If you launch `claude` from a local folder whose name matches an existing `/home/claude/projects/<name>` directory, Frontier opens directly in that server directory. For GitHub SSH auth on the server, `frontier ssh-key` copies `/home/claude/.ssh/id_ed25519_github.pub` to your clipboard.

## 3. Clipboard, screenshots, files, editors, ports and Computer Use

- **Text:** `Cmd+C` / `Cmd+V` work both ways. Server `pbcopy` and `tmux` mouse selection push UTF-8 back to your computer automatically, so copying works even in Apple `Terminal.app`. For a newline, use `Shift+Enter` in Ghostty/WezTerm (`Ctrl+J` in `Terminal.app`).
- **Screenshots:** take a screenshot and press `Cmd+V` or `Ctrl+V` directly in `Terminal.app`, Ghostty, iTerm2, WezTerm, Kitty, Alacritty or Warp. Uploads run strictly on demand — never touching text or password managers, and clearing automatically on the server after pasting.
- **One-way file & folder transfer (no size cap):**
  1. **Computer → Server:** drag 1–20 files *or folders* from Finder straight into your terminal or onto the `Frontier.app` menu bar icon — Frontier uploads them one-way to `~/.frontier/inbox/` (auto-cleaned after 14 days; dotfiles, symlinks and secret folders like `~/.ssh` are refused) and rewrites the paths automatically; or copy in Finder (`Cmd+C`) + `Ctrl+V`; or run `frontier push [--dest <remote_dir>] <file_or_dir...>`.
  2. **Server → Computer:** run `open <file_or_url>` to preview safe documents, images, audio or URLs locally; run `to-mac <file_or_dir>` (or `open -R <file_or_dir>`) to deliver any file or folder of any size straight into `~/Downloads` (with exec bits stripped and macOS quarantine applied, surviving mid-transfer VPN reconnects via `rsync --partial`) and reveal it in Finder; or pull from your computer via `frontier pull [-R] <remote_path> [local_dest]`.
- **Editors and ports:** on the server, `code .`, `code src/app.ts:42`, `code -d old.ts new.ts` or `cursor .` opens local VS Code or Cursor over Remote-SSH at that exact file, line or diff (delegating directly to VS Code's own `remote-cli` inside Remote-SSH terminals so `code --wait` works with Git). User dev servers appear on `localhost:<port>` automatically while internal Claude/IDE sockets are filtered out.
- **Phone preview:** click **localhost:3000 → Phone QR Code…** in `Frontier.app` for a QR window (closes its LAN tunnel when dismissed), or run `frontier preview 3000` in a terminal. Traffic stays on your local Wi-Fi; your phone never contacts Anthropic.
- **Native Computer Use (your computer + server):** `cua-driver` connects in the background to your local `CuaDriver.app` / `cua-driver` without stealing your cursor or active window, and falls back to the server's virtual desktop when your laptop is closed or paused. Both client (`cc-cua-bridge.py`) and server (`cc-tool-guard.py`) guardrails block `Claude.app`, Anthropic domains, password managers, Keychain, clipboard reads, foreground focus stealing and local terminals. Toggle anytime via `Option`-click in `Frontier.app` (**Computer Use on This Mac**) or `frontier cua on|off|status`.

## 4. Keeping one static IP and signing in

1. Close `/Applications/Claude.app` on your computer and sign out of the mobile Claude app on your phone so only the server talks to Anthropic.
2. Run `frontier login` (or click **Sign in to Claude…** / **claude.ai** in `Frontier.app`). OAuth opens in a separate Chromium window routed strictly through the server's SSH tunnel without QUIC or direct WebRTC UDP. Complete login and 2FA yourself in that window.
3. Use `frontier browser` whenever you need `claude.ai` or billing later.

## 5. Pause, update, roll back, back up and move servers

- **Pause / resume locally:** `frontier off` stops local services and tunnels while sessions on the server keep running; `frontier on` starts them back up.
- **Update the server:** from a git checkout, push to `main`, wait for GitHub Actions CI to pass, then run `frontier update` (alias: `deploy`). Releases unpack under `/opt/frontier/releases/<sha>/` and swap `/opt/frontier/current` atomically; if a post-swap check fails, it rolls back automatically.
- **Update Claude Code binary:** `frontier upgrade-claude` (or `claude update`) installs the latest official native binary cleanly in a root-isolated staging directory and swaps it atomically.
- **Roll back:** `frontier rollback` returns to the previous release and re-verifies `cc-hygiene`.
- **Back up transcripts:** `frontier backup` saves `~/.claude/projects` and `history.jsonl` into an `age`-encrypted archive under `~/.frontier/backups` and verifies decryption.
- **Move to a new server:** `frontier migrate 198.51.100.20` checks SSH access to the new server first, backs up transcripts, signs out cleanly on the old host, sets up the new host and restores history without `.claude.json` or credentials. If the old server is unreachable and you already have a local backup, pass `--offline-old` and keep the old host powered off. Wait 15 minutes before running `frontier login` on the new IP so the two IPs do not overlap.
- **Shell completions & uninstall:** print completions manually with `frontier completion zsh` or `frontier completion bash`. To remove all local services, menu bar app and shell hooks without touching your projects or backups, run `frontier uninstall`.

## 6. Troubleshooting

- **Check everything:** `frontier doctor` (or `frontier status` and `frontier hygiene`).
- **UDP blocked on hotel/corporate Wi-Fi:** Mosh falls back to `ssh + tmux` automatically.
- **After sleep or Wi-Fi/hotspot switch:** `Frontier.app` reconnects automatically; manually run `frontier reconnect --force`.
- **Multiple GitHub accounts on the server:** add `includeIf "gitdir:/home/claude/projects/work/"` entries to `/home/claude/.gitconfig.local` (never overwritten by updates; `ForwardAgent` stays off).
- **Extra protected local ports:** set `FRONTIER_PROTECTED_PORTS="8080,9222,5432"` in `~/.frontier/target.env`.
