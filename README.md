<div align="center">

# Frontier

**Run Claude Code on a Linux server as if it were local.**

Sessions stay alive on one static IPv4 server while your computer keeps native clipboard, screenshots, local files, `open`, `code .`, `localhost` ports and desktop app control.

[![CI](https://github.com/sterneblut/frontier/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sterneblut/frontier/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-555?labelColor=333)](LICENSE)
[![Linux x86_64 & ARM64](https://img.shields.io/badge/server-Linux_x86__64_%7C_ARM64-555?labelColor=333)](#quick-start)
[![macOS & Linux client](https://img.shields.io/badge/client-macOS_%7C_Linux-555?labelColor=333)](#quick-start)

[Quick start](#quick-start) · [How it works](#how-it-works) · [Commands](#commands) · [Security](#security) · [Русский](README.ru.md)

</div>

You move Claude Code to a Linux server so every request to Anthropic leaves from one static IPv4 and long runs survive closing the lid. Plain SSH breaks the feel right away: terminals freeze after Wi-Fi switches, screenshots do not paste, `open report.pdf` fails, `localhost:3000` stays stuck on the server, and signing into `claude.ai` or running local `Claude.app` mixes a second IP into the account.

Frontier wires the server and your computer together using the official native Claude Code binary and standard SSH, Mosh, `tmux`, `rsync` and `nftables`.

## What you get

- **One static IP for Anthropic.** Outbound Anthropic traffic leaves strictly from your server's IPv4 address. Before `claude` starts, `cc-hygiene` checks the egress IP, IPv6 lock, DNS, timezone, environment and settings file, and blocks startup if anything drifted.
- **Isolated sign-in browser.** `frontier login` and `frontier browser` open a separate Chromium profile routed through the server's SSH tunnel. If the tunnel drops, the browser refuses to open. Your everyday browser and VPN stay untouched.
- **Type `claude` as usual.** Run `claude` (or `cc`). Frontier keeps `/usr/bin/cc` untouched, runs interactive sessions over auto-Mosh UDP with automatic TCP SSH fallback, keeps server workspaces independent of your local folders by default (no background two-way mirroring unless you opt in with `frontier sync add`), forwards flags and stdin pipes (`git diff | claude -p "review"`), and reattaches the exact live session after sleep or Wi-Fi switches.
- **Desktop control works on Linux.** Frontier connects to your local `cua-driver` in background mode (without stealing your cursor or focus, and blocking `Claude.app`, password managers and local terminals) and keeps a persistent virtual desktop on the server when your laptop is closed.
- **Clipboard, screenshots, files and dictation.** `Cmd+V` / `Ctrl+V` pastes screenshots on demand in `Terminal.app`, Ghostty, iTerm2, WezTerm, Kitty, Alacritty and Warp. Drag 1–20 files or folders from Finder straight into the terminal or onto the menu bar icon to upload one-way and rewrite paths automatically. Server `pbcopy` and `tmux` copy back to your clipboard even in `Terminal.app`. macOS Dictation (`Fn Fn`) works inline, and `frontier dictate` runs offline Whisper.
- **`open`, `to-mac`, `code .` and `localhost` work locally.** `open report.pdf` previews safe files and URLs locally; `to-mac <file_or_dir>` (or `open -R`) delivers any file or folder of any size straight to `~/Downloads` and reveals it in Finder; `code src/app.ts:42` and `cursor .` open locally over Remote-SSH. Server dev ports appear on `localhost:<port>` automatically, with a QR code for your phone over local Wi-Fi.
- **Quiet macOS menu bar app.** `Frontier.app` sits as a clean icon showing server location and latency, with `New Terminal`, `claude.ai`, live `localhost:<port>` links when a dev server is running, and `Turn Off` (drop files or folders onto the icon to upload; hold `Option` for IP, sessions, Computer Use and reconnect).
- **Optional 24/7 Telegram control.** Linux port of [Architect](https://github.com/sterneblut/architect) with the bot token isolated under a separate system user behind a local proxy.
- **Safe updates, rollback and server moves.** `frontier update` deploys CI-verified commits atomically, `frontier rollback` reverts cleanly, and `frontier migrate <new-ip>` backs up transcripts with `age`, signs out on the old host and rebuilds on the new server.

## Quick start

You need a fresh Ubuntu 24.04/26.04 LTS or Debian server (x86_64 or ARM64) and a Mac (macOS 12+) or Linux workstation.

### One command

```sh
curl -fsSL https://raw.githubusercontent.com/sterneblut/frontier/main/bin/install.sh | sh -s -- 203.0.113.10
```

The installer puts Frontier in `~/.frontier/app`, wires your shell (`~/.zshrc` or `~/.bashrc`) without replacing `/usr/bin/cc` or `~/.local/bin/claude`, detects the server's CPU architecture, country and timezone, copies your SSH key if needed, hardens the server, sets up local services, opens the isolated browser for Claude sign-in, registers the server's GitHub SSH key if `gh` is signed in, and optionally pairs the Telegram bot.

Open a new terminal tab and work with `claude` (or `cc`) in any folder. Pass `FRONTIER_LOCAL=1 claude` whenever you explicitly want the local binary, or toggle wrapping with `frontier wrap off`.

### Or as a Claude Code plugin

In Claude Code:

```
/plugin install frontier --marketplace sterneblut/frontier
/frontier:connect
```

`/frontier:off` stops local services while server sessions keep running.

### From source

```sh
git clone https://github.com/sterneblut/frontier.git
cd frontier
./bin/frontier connect 203.0.113.10
```

To connect or manage the optional Telegram bot later:

```sh
frontier telegram setup
```

## How it works

```mermaid
flowchart LR
    subgraph laptop ["Your computer (macOS / Linux)"]
        cli["cc · frontier CLI<br>Terminal / WezTerm / Ghostty"]
        app["Frontier.app (macOS)<br>menu bar, QR, Cmd+V"]
        bridge["Local bridges (0600)<br>mac-bridge + cua-bridge"]
        browser["Isolated browser<br>SSH SOCKS5 :10880"]
    end

    subgraph vps ["Your Linux server (IPv4 only)"]
        hyg["cc-hygiene (root)<br>pre-flight check"]
        cc["Official Claude Code<br>tmux + hooks + CUA MCP"]
        tools["Playwright · LibreOffice<br>Xvfb :99 Openbox · DuckDB"]
        arch["Architect (optional)<br>isolated bot proxy"]
    end

    anthropic(["Anthropic<br>single static IPv4"])

    cli <-->|"SSH / Mosh"| cc
    cc <-->|"open · code · pbcopy · CUA"| bridge
    browser -->|"SOCKS5 tunnel"| vps
    hyg --> cc
    cc --> anthropic
    cc <--> arch
```

- **Separated accounts.** Server setup runs under your admin account (`ubuntu` by default). Claude Code runs as an unprivileged `claude` user with no `sudo`. If you turn on the Telegram bot, its token belongs to a separate `architect` user (`0600`) behind a local proxy.
- **Locked settings.** Mandatory security hooks and environment live in root-owned `/etc/claude-code/managed-settings.json`, `/home/claude/.claude/settings.json` is owned by `root:claude` and locked immutable, `cc-hygiene` verifies both hashes before every launch, and the server wrapper blocks `--restricted`, `--bare` and custom `--settings` overrides before Claude Code starts.
- **Controlled client bridge.** The reverse socket lets the server open synced files, safe documents, URLs, VS Code/Cursor and clipboard text locally. Executables, `.html` and `.svg` are refused; Anthropic domains always open in the isolated SOCKS5 browser; out-of-project files require an explicit click on a confirmation dialog with Cancel as the default button.
- **Personal values stay out of Git.** Server IP, country, timezone, synced folders and bot config live in `~/.frontier/target.env`, `~/.frontier/projects.json` and `/etc/architect-secrets/config.local.json`.

## Commands

| Command | What it does |
|---|---|
| `frontier connect [ip]` | Guided setup for a new server and this computer |
| `claude` / `cc` / `frontier shell` | Run Claude Code on the server in the current folder (supports all flags, pipes, `--mosh`, `--shell`) |
| `frontier on` / `off` | Start or stop local services (server sessions keep running) |
| `frontier login` | Sign in to Claude Code through the isolated server browser |
| `frontier browser [url]` | Open `claude.ai` or billing through the server IP |
| `frontier sync add [dir]` | Optional two-way folder sync (`list`, `flush`, `rm <name>`) — off by default |
| `frontier status [--json]` | Show latency, egress check, Computer Use, mirrored ports and open windows |
| `frontier cua [status\|on\|off]` | Check, enable or disable Computer Use bridge to this computer's desktop |
| `frontier quarantine [status\|on\|off]` | Check, pause or restore local browser Claude extensions |
| `frontier wrap [status\|on\|off]` | Toggle transparent remote `claude` shell integration |
| `frontier telegram [setup\|status\|pair\|off]` | Set up or manage the optional Telegram Architect bot |
| `frontier preview <port>` | Share a server dev port on local Wi-Fi with a QR code |
| `frontier push [--dest <dir>] <path...>` | Upload files or folders one-way to the server |
| `frontier pull [-R] <remote> [dest]` | Download any file or folder from the server (`to-mac` works from the server) |
| `frontier update` / `rollback` | Deploy a CI-verified update or roll back to the previous release |
| `frontier backup` / `migrate <ip>` | Save an `age`-encrypted backup or move cleanly to a new server |

Additional commands (`frontier dictate`, `frontier paste`, `frontier reconnect`, `frontier hygiene`, `frontier ssh-key`, `frontier doctor`, `frontier completion`, `frontier uninstall`) are covered in [docs/guide.md](docs/guide.md).

## Security

- Uses only the official native Claude Code binary — no third-party OAuth proxies, browser spoofing or CAPTCHA automation.
- The `claude` user cannot edit `cc-hygiene`, firewall rules or `settings.json`, read the Telegram bot token or reach cloud metadata (`169.254.0.0/16`).
- Local `.claude.json` device IDs are hashed with a random salt during setup so accidental cloning onto the server is blocked.
- The server cannot silently read files from your computer: out-of-project uploads are limited to user folders, exclude dotfiles, symlinks and synced directories, and always require clicking Share in a local dialog whose default button is Cancel.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Docs

- [User guide (English)](docs/guide.md) · [Подробная инструкция (Русский)](docs/guide.ru.md)
- [1-page guide (PDF)](docs/cheatsheet.pdf) · [Памятка на 1 страницу (PDF)](docs/cheatsheet.ru.pdf)
- [Contributing](CONTRIBUTING.md)

## License

[MIT](LICENSE)
