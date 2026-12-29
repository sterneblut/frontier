# Frontier — user guide

Frontier runs the official native Claude Code binary on a Linux server while keeping daily work on macOS and Linux feeling local.

## 1. One-command setup

1. Create a fresh Ubuntu 24.04/26.04 LTS or Debian server (`x86_64` or `arm64`) with a public IPv4 address.
2. Run the one-command installer (or `/frontier:connect` inside Claude Code):

```sh
curl -fsSL https://raw.githubusercontent.com/sterneblut/frontier/main/bin/install.sh | sh -s -- 203.0.113.10
```

Or from a local git clone: `./bin/frontier connect 203.0.113.10`. Pass `--no-login` to stop right before the interactive sign-in step, or `--user`, `--key`, `--country`, `--tz` to override defaults.

During setup, Frontier automatically:
- copies your SSH key to the server if password auth is still active and configures dual-port Happy-Eyeballs SSH (`:22` / `:443`);
- hardens the server firewall (`nftables`, keeping DHCPv4 open for cloud reboots), enforces encrypted DNS-over-TLS (`1.1.1.1` / `9.9.9.9` / `8.8.8.8`), and blocks cloud metadata (`169.254.0.0/16`) for non-root users;
- hardens OpenSSH (`00-frontier.conf`, ahead of cloud-init defaults) and separates the unprivileged `claude` user (no `sudo`);
- locks mandatory guards under `root` (`/etc/claude-code/managed-settings.json` with `cc-prompt-guard.py` and `cc-tool-guard.py`), verifies server configuration and settings integrity before every launch, and blocks `--restricted`/`--bare`/custom `--settings`;
- installs server-side browser, document, virtual desktop and data tools (`Playwright`, `LibreOffice`, `Typst`, virtual desktop + Linux `cua-driver`, `DuckDB`, `qsv`, `tmux`) — servers with under `3.5 GB` RAM automatically use the lighter `core` profile unless `FRONTIER_PROFILE=full` is set;
- sets up background local services, `Frontier.app` (macOS), shell integration (`~/.zshrc` / `~/.bashrc` + `~/.frontier/bin/claude`, leaving `/usr/bin/cc` and `~/.local/bin/claude` untouched), completions, and VS Code / Cursor remote pinning;
- registers the server's GitHub SSH key automatically if `gh` is signed in, and opens the dedicated sign-in browser followed by a live Claude Code session.

## 2. Workspaces, folders and roaming sessions

Run `claude` (or `cc`) from any terminal, or open a specific folder directly:

```sh
claude
frontier open                 # interactive picker of live sessions and server folders
frontier open my-app          # open /home/claude/projects/my-app directly
frontier open --import ./app  # detached background resumable upload & open
frontier upload status        # check / watch / cancel active folder uploads
```

All native Claude Code flags and pipes work transparently (`claude -c`, `claude -r`, `claude -w feat`, `claude agents`, `git diff | claude -p "review"`). Interactive tabs run through a sequenced session broker (`cc-session-relay` + `tmux` + dual-port Happy-Eyeballs `:22`/`:443`) with Make-Before-Break handoffs and native terminal mouse clicking/selection (no `tmux` copy-mode click hijack). Sleep, Wi-Fi ↔ hotspot switches and VPN rotations recover silently in place with zero lost or duplicate keystrokes. Closing a terminal window (`Cmd+W`) or a terminal crash never kills active 24/7 sessions — the relay detaches cleanly (`attached=0`) and reopening reattaches 1:1 without `-2` duplicates (only unused `<60s` scratch tabs with zero prompts auto-discard; end any session explicitly via `/exit`, `Option`-click in `Frontier.app`, or `frontier close <session>`). Pass `cc --shell` for a plain server bash shell, or `--new` for a fresh parallel session in the same folder. If the server is unreachable at startup, the wrapper fails closed instead of running locally (override with `FRONTIER_LOCAL=1 claude` or toggle with `frontier wrap off`).

Server workspaces under `/home/claude/projects` are completely independent of local folders on your computer — there is no background two-way mirroring, so moving, reorganizing or deleting files on the server (or working across dozens of concurrent sessions) never touches local files on your laptop. Launching `claude` from `$HOME` or a top-level system folder opens `/home/claude/projects/workspace` (avoiding `$HOME` trust prompts); launching from a named project folder opens `/home/claude/projects/<name>` (or `/home/claude/<name>` if present). On macOS, **Frontier.app** lists active sessions right at the top and provides **Open Folder ▸** (project shortcuts, native **Choose Server Folder…** browser with `+ New Folder…`, and **Upload Folder from Mac…**). For GitHub SSH auth on the server, `frontier ssh-key` copies `/home/claude/.ssh/id_ed25519_github.pub` to your clipboard.

## 3. Clipboard, screenshots, files, editors, ports and Computer Use

- **Text:** `Cmd+C` / `Cmd+V` work both ways. Server `pbcopy` and `tmux` mouse selection push UTF-8 back to your computer automatically, so copying works even in Apple `Terminal.app`. For a newline, use `Shift+Enter` in Ghostty/WezTerm (`Ctrl+J` in `Terminal.app`).
- **Screenshots:** take a screenshot and press `Cmd+V` or `Ctrl+V` directly in `Terminal.app`, Ghostty, iTerm2, WezTerm, Kitty, Alacritty or Warp. Uploads run strictly on demand — never touching text or password managers, and clearing automatically on the server after pasting.
- **One-way file & folder transfer (no size cap):**
  1. **Computer → Server:** drag 1–20 files *or folders* from Finder (including iCloud Drive, CloudStorage drives, and Telegram Desktop `chatexport`) straight into your terminal or onto the `Frontier.app` menu bar icon — Frontier uploads them one-way to `~/.frontier/inbox/` (auto-cleaned after 14 days; dotfiles, symlinks and secret folders like `~/.ssh` are refused) and rewrites the paths automatically; or copy in Finder (`Cmd+C`) + `Ctrl+V`; or run `frontier push [--dest <remote_dir>] <file_or_dir...>`. Large project imports via **Upload Folder from Mac…** or `frontier open --import <dir>` run detached in the background, survive terminal crashes or closed windows, resume in place on re-run without creating `-2` duplicates, and show live progress (`↑ slug · %`) in `Frontier.app` and `frontier upload [status|start|watch|cancel]`.
  2. **Server-initiated pull (`from-mac`):** from the server, Claude Code can run `from-mac -l [mac_dir]`, `from-mac <mac_path...> [-d <dest>]`, or `from-mac --pick [--prompt "..."]`. Pre-shared Mac folders (granted via `frontier share add <dir>` or **Open Folder ▸ Grant Server Access to Mac Folder…** in `Frontier.app`, managed in **Shared Mac Folders (N) ▸**) transfer with zero popups (read-only; dotfiles, `.env`, keys and symlinks excluded); unshared paths always trigger a native local dialog (`Cancel` default / `Allow Once` / `Allow “<folder>”`).
  3. **Server → Computer:** run `open <file_or_url>` to preview safe documents, images, audio or URLs locally (`.html` and `.svg` open in an isolated read-only `127.0.0.1` tokenized preview, while executables and macro formats are refused); run `to-mac <file_or_dir>` (or `open -R <file_or_dir>`) to deliver any file or folder of any size straight into `~/Downloads` (with exec bits stripped and macOS quarantine applied, surviving mid-transfer reconnects via `rsync --partial`) and reveal it in Finder; or pull from your computer via `frontier pull [-R] <remote_path> [local_dest]`.
- **Editors and ports:** on the server, `code .`, `code src/app.ts:42`, `code -d old.ts new.ts` or `cursor .` opens local VS Code or Cursor over Remote-SSH at that exact file, line or diff (delegating directly to VS Code's own `remote-cli` inside Remote-SSH terminals so `code --wait` works with Git). User dev servers appear on `localhost:<port>` automatically while internal IDE/daemon sockets are filtered out.
- **Phone preview:** click **localhost:3000 → Phone QR Code…** in `Frontier.app` for a QR window (closes its LAN tunnel when dismissed), or run `frontier preview 3000` in a terminal. Preview traffic stays on your local Wi-Fi.
- **Native Computer Use (your computer + server):** `cua-driver` connects over an auto-reconnecting reverse socket to your local `CuaDriver.app` / `cua-driver` with full native capabilities (`run_script`, `run_steps`, live `window_id` resolution, `browser_*`, `agent_display`, and foreground fallback when an occluded window stops repainting — preferring background mode first), falling back to the server's `2560x1440` virtual desktop when your laptop is closed or paused. Both client (`cc-cua-bridge.py`) and server (`cc-tool-guard.py`) guardrails block password managers, Keychain, System Settings, clipboard reads, local terminals/IDEs and restricted sessions. Toggle anytime via `Option`-click in `Frontier.app` (**Computer Use on This Mac**) or `frontier cua on|off|status`.

## 4. Signing in and switching accounts

1. Run `frontier login` (or click **Sign in to Claude…** / **claude.ai** in `Frontier.app`). OAuth opens in a dedicated Chromium window tunneled cleanly over SSH to your headless server without touching your personal browser profile. Complete login and 2FA yourself in that window.
2. To switch to another Claude account cleanly, click **Switch Account…** in `Frontier.app` or run `frontier switch` (`frontier logout` signs out only). Frontier signs out on the server, resets the dedicated sign-in browser profile (without touching your personal Chrome or server transcripts), opens a fresh sign-in window, and returns you to your most recent background server session.
3. Use `frontier browser` whenever you want to open `claude.ai` or account billing in that dedicated browser.

## 5. Pause, update, roll back, back up and move servers

- **Pause / resume locally:** `frontier off` (or **Turn Off Frontier** in `Frontier.app`, keeping the dimmed icon in the menu bar) stops local services and tunnels while sessions on the server keep running; `frontier on` or opening **Frontier** via Spotlight (`⌘Space → Frontier`) brings everything back and pops open the menu.
- **Update the server:** from a git checkout, push to `main`, wait for GitHub Actions CI to pass, then run `frontier update` (alias: `deploy`). Releases unpack under `/opt/frontier/releases/<sha>/` and swap `/opt/frontier/current` atomically while preserving your Claude settings and plugins; if a post-swap check fails, it rolls back automatically.
- **Update Claude Code binary:** `frontier upgrade-claude` (or `claude update`) installs the latest official native binary cleanly in a root-isolated staging directory and swaps it atomically.
- **Roll back:** `frontier rollback` returns to the previous release and re-verifies server checks.
- **Back up transcripts:** `frontier backup` saves `~/.claude/projects` and `history.jsonl` into an `age`-encrypted archive under `~/.frontier/backups` and verifies decryption.
- **Move to a new server:** `frontier migrate 198.51.100.20` checks SSH access to the new server first, backs up transcripts, signs out cleanly on the old host, sets up the new host and restores history without credentials. If the old server is unreachable and you already have a local backup, pass `--offline-old` and keep the old host powered off.
- **Shell completions & uninstall:** print completions manually with `frontier completion zsh` or `frontier completion bash`. To remove all local services, menu bar app and shell hooks without touching your projects or backups, run `frontier uninstall`.

## 6. Troubleshooting

- **Check everything:** `frontier doctor` (or `frontier status` and `frontier hygiene`).
- **After sleep or Wi-Fi/hotspot switch:** roaming SSH reconnects automatically in place; to refresh background tunnels manually, run `frontier reconnect --force`.
- **Multiple GitHub accounts on the server:** add `includeIf "gitdir:/home/claude/projects/work/"` entries to `/home/claude/.gitconfig.local` (never overwritten by updates; `ForwardAgent` stays off).
- **Extra protected local ports:** set `FRONTIER_PROTECTED_PORTS="8080,9222,5432"` in `~/.frontier/target.env`.
