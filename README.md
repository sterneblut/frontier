<div align="center">

# Frontier

**Run Claude Code on a Linux server as if it were local.**

One command sets up the server, tunnels, menu bar app and isolated sign-in browser. Sessions stay alive on one static IPv4 while your computer keeps native clipboard, screenshots, file drag-and-drop, `open`, `code .`, `localhost` ports and desktop control.

[![CI](https://github.com/sterneblut/frontier/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sterneblut/frontier/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-555?labelColor=333)](LICENSE)
[![Linux x86_64 & ARM64](https://img.shields.io/badge/server-Linux_x86__64_%7C_ARM64-555?labelColor=333)](#quick-start)
[![macOS & Linux client](https://img.shields.io/badge/client-macOS_%7C_Linux-555?labelColor=333)](#quick-start)

[Quick start](#quick-start) · [How it works](#how-it-works) · [Commands](#commands) · [Security](#security) · [Русский](README.ru.md)

</div>

<p align="center">
  <img src="docs/demo.gif" alt="Frontier demo: one-command setup, server-IP Claude login, and native remote Claude Code on macOS" width="820">
</p>

You move Claude Code to a Linux server so every request to Anthropic leaves from one static IPv4 and long runs survive closing the lid. Plain SSH breaks the feel right away: terminals freeze after Wi-Fi switches, screenshots do not paste, `open report.pdf` fails, `localhost:3000` stays stuck on the server, and signing into `claude.ai` from your main browser mixes a second IP into the account.

Frontier wires the server and your computer together using the official native Claude Code binary and standard SSH, Mosh, `tmux`, `rsync` and `nftables`.

## Quick start

You need a fresh Ubuntu 24.04/26.04 LTS or Debian server (x86_64 or ARM64) and a Mac (macOS 12+) or Linux workstation.

### One command

```sh
curl -fsSL https://raw.githubusercontent.com/sterneblut/frontier/main/bin/install.sh | sh -s -- 203.0.113.10
```

That single command handles everything automatically:
1. Installs Frontier into `~/.frontier/app` and wires your shell (`~/.zshrc` / `~/.bashrc`) without replacing `/usr/bin/cc` or `~/.local/bin/claude`.
2. Installs `mosh` via Homebrew if missing on macOS and copies your SSH key to the server if needed.
3. Detects the server's architecture, country and timezone, hardens the Linux server (IPv4 only, IPv6 dropped, DNS-over-TLS, `nftables`, unprivileged `claude` user, root-locked fail-closed guards), and installs `Frontier.app` and local background tunnels.
4. Opens the isolated server-IP browser so you sign in to Claude and lands straight in a live Claude Code session.

Open any new terminal tab and type `claude` (or `cc`). Pass `FRONTIER_LOCAL=1 claude` whenever you explicitly want the local binary, or toggle wrapping with `frontier wrap off`.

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

- **One static IP for Anthropic.** Outbound Anthropic traffic leaves strictly from your server's IPv4 address. Before `claude` starts and before every tool call, `cc-hygiene` checks the egress IP, IPv6 lock, DNS, timezone, environment and settings file, blocking execution if anything drifted.
- **Isolated sign-in browser.** `frontier login` and `frontier browser` open a separate Chromium profile routed through the server's SSH tunnel (with QUIC and non-proxied WebRTC UDP disabled). If the tunnel drops, the browser refuses to open. Your everyday browser and VPN stay untouched.
- **Type `claude` as usual.** Interactive sessions run over auto-Mosh UDP with automatic TCP SSH fallback, survive sleep and Wi-Fi switches, and reattach the exact live session with zero duplicates. Flags and stdin pipes (`git diff | claude -p "review"`) work transparently, and server workspaces under `/home/claude` stay independent of your local folders so server cleanups never touch local files.
- **Clipboard, screenshots and one-way file transfer.** `Cmd+V` / `Ctrl+V` pastes screenshots on demand in `Terminal.app`, Ghostty, iTerm2, WezTerm, Kitty, Alacritty and Warp. Drag 1–20 files or folders from Finder straight into the terminal or onto the menu bar icon to upload one-way and rewrite paths automatically. Server `pbcopy` and `tmux` copy back to your clipboard even in `Terminal.app`.
- **`open`, `to-mac`, `code .` and `localhost` work locally.** `open report.pdf` previews safe files and URLs locally; `to-mac <file_or_dir>` (or `open -R`) saves any file or folder of any size straight into `~/Downloads` and reveals it in Finder; `code src/app.ts:42` and `cursor .` open locally over Remote-SSH. User dev ports appear on `localhost:<port>` automatically, with a QR code for your phone over local Wi-Fi.
- **Background desktop control (Computer Use).** Connects to your local `cua-driver` in background mode without stealing cursor or focus (blocking `Claude.app`, `claude.ai`, password managers and local terminals) and keeps a persistent virtual desktop on the server when your laptop is closed.
- **Quiet macOS menu bar app.** `Frontier.app` sits as a clean icon showing server country and latency, with `New Terminal`, `claude.ai`, live `localhost:<port>` links when a dev server is running, and `Turn Off` (drop files or folders onto the icon to upload; hold `Option` for IP, sessions, Computer Use and reconnect).
- **Safe updates, rollback and server moves.** `frontier update` deploys CI-verified commits atomically, `frontier rollback` reverts cleanly, and `frontier migrate <new-ip>` backs up transcripts with `age`, signs out on the old host and rebuilds on the new server.

## How it works

```mermaid
flowchart LR
    subgraph laptop ["Your computer (macOS / Linux)"]
        cli["claude · frontier CLI<br>Terminal / Ghostty / iTerm2"]
        app["Frontier.app (macOS)<br>menu bar, QR, Cmd+V"]
        bridge["Local bridges (0600)<br>mac-bridge + cua-bridge"]
        browser["Isolated browser<br>SSH SOCKS5 :10880"]
    end

    subgraph vps ["Your Linux server (IPv4 only)"]
        hyg["cc-hygiene (root)<br>pre-flight + PreToolUse guard"]
        cc["Official Claude Code<br>tmux + hooks + CUA MCP"]
        tools["Playwright · LibreOffice<br>Xvfb :99 Openbox · DuckDB"]
    end

    anthropic(["Anthropic<br>single static IPv4"])

    cli <-->|"Mosh / SSH"| cc
    cc <-->|"open · to-mac · code · pbcopy · CUA"| bridge
    browser -->|"SOCKS5 tunnel"| vps
    hyg --> cc
    cc --> anthropic
```

- **Separated accounts.** Server setup runs under your admin account (`ubuntu` by default). Claude Code runs as an unprivileged `claude` user with no `sudo`.
- **Locked settings.** Mandatory fail-closed guards live in root-owned `/etc/claude-code/managed-settings.json` (`cc-prompt-guard.py` and `cc-tool-guard.py`), `/home/claude/.claude/settings.json` is owned by `root:claude` and locked immutable, `cc-hygiene` verifies both hashes before every launch, and the server wrapper blocks `--restricted`, `--bare` and custom `--settings` overrides.
- **Controlled client bridge.** The reverse socket lets the server preview safe documents, deliver files/folders to `~/Downloads` (with exec bits stripped and macOS quarantine applied), open URLs, launch VS Code/Cursor and copy text to your clipboard. Executables, `.html` and `.svg` are refused; Anthropic domains always open in the isolated SOCKS5 browser; out-of-project uploads require an explicit click on a confirmation dialog with Cancel as the default button.
- **Personal values stay out of Git.** Server IP, country, timezone and protected ports live in `~/.frontier/target.env` and `/home/claude/.gitconfig.local`.

## Commands

| Command | What it does |
|---|---|
| `frontier connect [ip]` | Automatic setup for a new server and this computer (`--no-login` to skip sign-in) |
| `claude` / `cc` / `frontier shell` | Run Claude Code on the server (`--mosh`, `--ssh`, `--shell`, all native flags & pipes) |
| `frontier on` / `off` | Start or pause local services (server sessions keep running) |
| `frontier login` | Sign in to Claude Code through the isolated server browser |
| `frontier browser [url]` | Open `claude.ai` or billing through the server IP |
| `frontier status [--json]` | Show latency, egress check, Computer Use, mirrored ports and open windows |
| `frontier push [--dest <dir>] <path...>` | Upload files or folders one-way to the server |
| `frontier pull [-R] <remote> [dest]` | Download any file or folder from the server (`to-mac` works from the server) |
| `frontier preview <port>` | Share a server dev port on local Wi-Fi with a QR code |
| `frontier cua [status\|on\|off]` | Check, enable or disable Computer Use bridge to this computer's desktop |
| `frontier wrap [status\|on\|off]` | Toggle transparent remote `claude` shell integration |
| `frontier update` / `rollback` | Deploy a CI-verified update or roll back to the previous release |
| `frontier upgrade-claude` | Update the server's official native Claude Code binary safely as root |
| `frontier backup` / `migrate <ip>` | Save an `age`-encrypted backup or move cleanly to a new server |

Additional commands (`frontier reconnect`, `frontier hygiene`, `frontier ssh-key`, `frontier doctor`, `frontier completion`, `frontier uninstall`) are covered in [docs/guide.md](docs/guide.md).

## Security

- Uses only the official native Claude Code binary — no third-party OAuth proxies, browser spoofing or CAPTCHA automation.
- The `claude` user cannot edit `cc-hygiene`, firewall rules or `settings.json`, bypass `PreToolUse` / `UserPromptSubmit` guards, or reach cloud metadata (`169.254.0.0/16`).
- Local `.claude.json` device IDs are hashed with a random salt during setup so accidental cloning onto the server is blocked.
- The server cannot silently read files from your computer: out-of-project uploads are limited to user folders, exclude dotfiles and symlinks, and always require clicking Share in a local dialog whose default button is Cancel.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Docs

- [User guide (English)](docs/guide.md) · [Подробная инструкция (Русский)](docs/guide.ru.md)
- [1-page guide (PDF)](docs/cheatsheet.pdf) · [Памятка на 1 страницу (PDF)](docs/cheatsheet.ru.pdf)
- [Contributing](CONTRIBUTING.md)

## License

[MIT](LICENSE)
