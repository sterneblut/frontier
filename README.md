<div align="center">

# Frontier

**Run Claude Code on a Linux server as if it were local.**

One command sets up your Linux server, roaming SSH tunnels, macOS menu bar app and headless sign-in browser. Long sessions stay alive 24/7 on your server while your computer keeps native folder switching, clipboard, screenshots, file drag-and-drop, `open`, `code .`, `localhost` ports and background desktop control.

[![CI](https://github.com/sterneblut/frontier/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sterneblut/frontier/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-555?labelColor=333)](LICENSE)
[![Linux x86_64 & ARM64](https://img.shields.io/badge/server-Linux_x86__64_%7C_ARM64-555?labelColor=333)](#quick-start)
[![macOS & Linux client](https://img.shields.io/badge/client-macOS_%7C_Linux-555?labelColor=333)](#quick-start)

[Quick start](#quick-start) · [How it works](#how-it-works) · [Commands](#commands) · [Security](#security) · [Русский](README.ru.md)

</div>

<p align="center">
  <img src="docs/demo.gif" alt="Frontier demo: one-command setup, server OAuth sign-in, native folder switching, and remote Claude Code on macOS" width="820">
</p>

You move Claude Code to a Linux server so long runs, heavy builds, browsers and multi-project sessions keep running after you close your laptop lid. Plain SSH breaks the feel right away: terminals hang on Wi-Fi or VPN switches, screenshots do not paste, `open report.pdf` fails, `localhost:3000` stays stuck on the server, and opening specific server folders takes manual `cd` gymnastics.

Frontier wires your Linux server and your computer together using the official native Claude Code binary and standard SSH, `tmux`, `rsync` and `nftables`.

## Quick start

You need a fresh Ubuntu 24.04/26.04 LTS or Debian server (x86_64 or ARM64) and a Mac (macOS 12+) or Linux workstation.

### One command

```sh
curl -fsSL https://raw.githubusercontent.com/sterneblut/frontier/main/bin/install.sh | sh -s -- 203.0.113.10
```

That single command handles everything automatically:
1. Installs Frontier into `~/.frontier/app` and wires your shell (`~/.zshrc` / `~/.bashrc`) without replacing `/usr/bin/cc` or `~/.local/bin/claude`.
2. Copies your SSH key to the server if needed and configures fast Happy-Eyeballs dual-port SSH (`:22` / `:443`).
3. Detects the server's architecture and environment, hardens the Linux server (firewall, DNS-over-TLS, unprivileged `claude` user, root-locked managed guards, Playwright/LibreOffice/DuckDB toolchain), and installs `Frontier.app` and local background tunnels.
4. Opens the dedicated sign-in browser for headless server OAuth and lands straight in a live Claude Code session.

Open any new terminal tab and type `claude` (or `cc`), or pick any server project via `frontier open` or **Open Folder** in the menu bar. Pass `FRONTIER_LOCAL=1 claude` whenever you explicitly want the local binary, or toggle wrapping with `frontier wrap off`.

### Or as a Claude Code plugin

```
/plugin install frontier --marketplace sterneblut/frontier
/frontier:connect
```

`/frontier:off` pauses local services while server sessions keep running.

### From source

```sh
git clone https://github.com/sterneblut/frontier.git
cd frontier
./bin/frontier connect 203.0.113.10
```

## What you get

- **Lossless roaming sessions & 24/7 smart window lifecycle.** Interactive tabs run through a sequenced session broker (`cc-session-relay` + `tmux` + dual-port Happy-Eyeballs `:22`/`:443`) with Make-Before-Break carrier handoffs and native terminal mouse clicking/selection. Sleep, Wi-Fi ↔ hotspot switches and VPN rotations recover silently in place with zero lost or duplicate keystrokes. Closing a terminal window (`Cmd+W`) or a terminal crash never kills active 24/7 agents — sessions detach cleanly to background (`в фоне`) and reopen 1:1 without `-2` duplicates (only unused `<60s` scratch tabs auto-discard; end any session explicitly via `/exit`, `Option`-click in `Frontier.app`, or `frontier close <session>`). Flags and stdin pipes (`git diff | claude -p "review"`) work transparently.
- **Native folder & session switching.** Live sessions appear right at the top of `Frontier.app` for 1-click reattach. **Open Folder ▸** lists server projects under `/home/claude/projects`, opens a native macOS folder browser for any directory on the server (with `+ New Folder…`), or uploads a one-way copy of a local Mac folder and opens Claude straight inside it. Folder uploads run detached in the background — surviving terminal crashes or closed windows, resuming in place automatically without `-2` duplicates, with live progress (`↑ slug · %`) and `Option`-click cancel in `Frontier.app` (`frontier upload`). Server workspaces stay independent of local folders so server cleanups never touch local files.
- **Headless server sign-in browser.** `frontier login`, `frontier switch` and `frontier browser` open a dedicated Chromium profile tunneled cleanly to the server over SSH so headless OAuth works without touching your personal browser cookies or profile.
- **Clipboard, screenshots and one-way file transfer.** `Cmd+V` / `Ctrl+V` pastes screenshots on demand in `Terminal.app`, Ghostty, iTerm2, WezTerm, Kitty, Alacritty and Warp. Drag 1–20 files or folders from Finder straight into the terminal or onto the menu bar icon to upload one-way and rewrite paths automatically. Server `pbcopy` and `tmux` copy back to your clipboard even in `Terminal.app`.
- **`open`, `to-mac`, `from-mac`, `code .` and `localhost` work locally.** `open report.pdf` previews safe files and URLs locally (`.html` and `.svg` open in an isolated read-only local preview on `127.0.0.1` with a one-time token); `to-mac <file_or_dir>` (or `open -R`) saves any file or folder of any size straight into `~/Downloads` and reveals it in Finder; `from-mac <mac_path...>` / `from-mac -l` / `from-mac --pick` lets server agents pull files from your Mac safely (read-only on pre-shared folders via `frontier share` or `Frontier.app`, or via a native confirmation dialog / file picker, excluding dotfiles, secrets and symlinks); `code src/app.ts:42` and `cursor .` open locally over Remote-SSH. User dev ports appear on `localhost:<port>` automatically, with a QR code for your phone over local Wi-Fi.
- **Native Computer Use (Mac + server).** Connects to your local `cua-driver` with full native capabilities (`run_script`, `run_steps`, `browser_*`, `agent_display`, and foreground fallback when an occluded window needs focus — preferring background mode first; blocking password managers, Keychain, System Settings, local terminals and restricted sessions) and keeps a persistent `2560x1440` virtual desktop on the server when your laptop is closed.
- **Quiet macOS menu bar app.** `Frontier.app` sits as a clean icon showing server region, latency, active account, 1-click live sessions (hold `Option` to close any session), **New Terminal**, **Open Folder ▸**, `claude.ai`, live `localhost:<port>` links, **Switch Account…**, and **Turn Off Frontier** (reopen anytime via Spotlight `⌘Space → Frontier`; drop files or folders onto the icon to upload; hold `Option` for diagnostics and Sign Out).
- **Safe updates, rollback and server moves.** `frontier update` deploys CI-verified commits atomically while preserving your Claude settings and plugins, `frontier rollback` reverts cleanly, and `frontier migrate <new-ip>` backs up transcripts with `age` and rebuilds on a new host.

## How it works

```mermaid
flowchart LR
    subgraph laptop ["Your computer (macOS / Linux)"]
        cli["claude · frontier open<br>Terminal / Ghostty / iTerm2"]
        app["Frontier.app (macOS)<br>menu bar, folders, QR, Cmd+V"]
        bridge["Local bridges (0600)<br>mac-bridge + cua-bridge"]
        browser["Dedicated sign-in browser<br>SSH tunnel"]
    end

    subgraph vps ["Your Linux server"]
        guard["Root-locked guards<br>firewall + managed hooks"]
        cc["Official Claude Code<br>tmux + hooks + CUA MCP"]
        tools["Playwright · LibreOffice<br>Xvfb :99 Openbox · DuckDB"]
    end

    cli <-->|"Roaming SSH :22/:443"| cc
    cc <-->|"open · to-mac · code · pbcopy · CUA"| bridge
    browser -->|"SSH tunnel"| vps
    guard --> cc
```

- **Separated accounts.** Server setup runs under your admin account (`ubuntu` by default). Claude Code runs as an unprivileged `claude` user with no `sudo`.
- **Root-locked guards & firewall.** Mandatory hooks live in root-owned `/etc/claude-code/managed-settings.json` (`cc-prompt-guard.py` and `cc-tool-guard.py`), `/home/claude/.claude/settings.json` is owned by `root:claude` and locked immutable, `nftables` enforces clean networking and blocks cloud metadata (`169.254.0.0/16`), and the server wrapper verifies settings and environment integrity before every launch.
- **Controlled client bridge.** The reverse socket lets the server preview safe documents (`.html` and `.svg` open in an isolated read-only `127.0.0.1` tokenized preview), deliver files/folders to `~/Downloads` (with exec bits stripped and macOS quarantine applied), open URLs, launch VS Code/Cursor and copy text to your clipboard. Executables and macro-enabled formats are refused; out-of-project uploads require an explicit click on a confirmation dialog with Cancel as the default button.
- **Personal values stay out of Git.** Server IP, region, timezone and protected ports live in `~/.frontier/target.env` and `/home/claude/.gitconfig.local`.

## Commands

| Command | What it does |
|---|---|
| `frontier connect [ip]` | Automatic setup for a new server and this computer (`--no-login` to skip sign-in) |
| `claude` / `cc` / `frontier shell` | Run Claude Code on the server (`--dir <path>`, `--new`, `--shell`, all native flags & pipes) |
| `frontier open [folder]` | Pick or open a server folder interactively, or upload a local folder (`--import <dir>`) |
| `frontier on` / `off` | Start or pause local services (server sessions keep running) |
| `frontier login` / `switch` / `logout` | Sign in, switch accounts (clearing sign-in browser cookies), or sign out cleanly |
| `frontier browser [url]` | Open `claude.ai` or billing in the dedicated sign-in browser |
| `frontier status [--json]` | Show latency, server status, Computer Use, mirrored ports and open windows |
| `frontier push [--dest <dir>] <path...>` | Upload files or folders one-way to the server |
| `frontier pull [-R] <remote> [dest]` | Download any file or folder from the server (`to-mac` works from the server) |
| `frontier share [list\|add\|remove\|clear]` | Grant or revoke read-only Mac folders for server `from-mac` pulls |
| `frontier upload [status\|start\|watch\|cancel]` | Manage detached resumable background folder uploads |
| `frontier close <session>` | Close a named server session cleanly (transcript stays for `/resume`) |
| `frontier preview <port>` | Share a server dev port on local Wi-Fi with a QR code |
| `frontier cua [status\|on\|off]` | Check, enable or disable Computer Use bridge to this computer's desktop |
| `frontier wrap [status\|on\|off]` | Toggle transparent remote `claude` shell integration |
| `frontier update` / `rollback` | Deploy a CI-verified update or roll back to the previous release |
| `frontier upgrade-claude` | Update the server's official native Claude Code binary safely as root |
| `frontier backup` / `migrate <ip>` | Save an `age`-encrypted backup or move cleanly to a new server |

Additional commands (`frontier reconnect`, `frontier hygiene`, `frontier ssh-key`, `frontier doctor`, `frontier completion`, `frontier uninstall`) are covered in [docs/guide.md](docs/guide.md).

## Security

- Uses only the official native Claude Code binary — no third-party OAuth proxies, browser spoofing or CAPTCHA automation.
- The `claude` user cannot edit firewall rules, managed hooks or `settings.json`, bypass `PreToolUse` / `UserPromptSubmit` guards, or reach cloud metadata (`169.254.0.0/16`).
- The server cannot silently read files from your computer: out-of-project uploads are limited to user folders, exclude dotfiles and symlinks, and always require clicking Share in a local dialog whose default button is Cancel.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Docs

- [User guide (English)](docs/guide.md) · [Подробная инструкция (Русский)](docs/guide.ru.md)
- [1-page guide (PDF)](docs/cheatsheet.pdf) · [Памятка на 1 страницу (PDF)](docs/cheatsheet.ru.pdf)
- [Contributing](CONTRIBUTING.md)

## License

[MIT](LICENSE)
