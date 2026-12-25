<div align="center">

# Frontier

**Run Claude Code on a Linux server as if it were local.**

Sessions stay alive on one static IPv4 server while your computer keeps native clipboard, screenshots, local files, `open`, `code .`, `localhost` ports and dual-plane Computer Use.

[![CI](https://github.com/sterneblut/frontier/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sterneblut/frontier/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-555?labelColor=333)](LICENSE)
[![Linux x86_64 & ARM64](https://img.shields.io/badge/server-Linux_x86__64_%7C_ARM64-555?labelColor=333)](#quick-start)
[![macOS & Linux client](https://img.shields.io/badge/client-macOS_%7C_Linux-555?labelColor=333)](#quick-start)

[Quick start](#quick-start) · [How it works](#how-it-works) · [Commands](#commands) · [Security](#security) · [Русский](README.ru.md)

</div>

You move Claude Code to a Linux server so every request to Anthropic leaves from one static IPv4 and long runs survive closing the lid. Plain SSH breaks the feel right away: terminals freeze after Wi-Fi switches, screenshots do not paste, `open report.pdf` fails, `localhost:3000` stays stuck on the server, and forgotten browser extensions on your computer keep contacting Anthropic from a second IP.

Frontier wires the server and your computer together using the official native Claude Code binary and standard SSH, Mosh, `tmux`, Mutagen and `nftables`.

## What you get

- **One static IP for Anthropic.** All Anthropic traffic leaves from your server's IPv4 address. Before `claude` starts, the server checks its egress IP, IPv6 lock, DNS, timezone, environment and settings file. If anything drifted, `claude` refuses to start.
- **Sign in without touching your main browser.** `frontier login` and `frontier browser` open a separate Chromium profile routed through the server's SSH tunnel. If the tunnel drops, the browser refuses to open. Your everyday browser and VPN stay as they are.
- **Pause local Claude extensions in one command.** `frontier quarantine on` finds Claude browser extensions and URL handlers across installed browsers and puts them aside reversibly (`frontier quarantine off` brings them back), so your computer does not mix a second IP into the account.
- **Type `claude` as usual.** `cd` into any project folder and run `claude` (or `cc`). Frontier wires interactive shell integration automatically without touching `/usr/bin/cc`. Your flags, `-c`, `-r`, `claude agents` and stdin pipes (`git diff | claude -p "review"`) run on the server in the synced folder — with `.git` intact and platform build folders skipped. When you wake your laptop or switch Wi-Fi, the tunnel heals on its own and reattaches the exact same session without re-running your prompt.
- **Dual-plane native Computer Use.** Remote Claude Code ships with two `cua-driver` MCP servers out of the box: `cua-driver` tunnels over a `0600` reverse Unix socket to your local Mac/Linux `cua-driver` in background mode (no cursor or focus theft) so Claude can operate local desktop apps while mechanically blocking `Claude.app` / `claude.ai`, password managers / Keychain, foreground focus steals and local terminals (toggle instantly in `Frontier.app` or via `frontier cua on|off`); `cua-linux` drives the server's 24/7 `2560×1440` Openbox + AT-SPI desktop on `:99` even when your laptop lid is closed.
- **Screenshots, local files and dictation work natively in any terminal.** Take a screenshot and press `Cmd+V` or `Ctrl+V` directly in `Terminal.app`, Ghostty, iTerm2 or WezTerm — uploads happen strictly on demand (no background clipboard mirroring). Drag 1–20 files from Finder straight into the terminal (or copy in Finder and press `Ctrl+V`) and their paths rewrite to server files automatically (dotfiles and secret directories are refused). Standard OS Dictation (`Fn Fn` on macOS) works right inside the terminal, or run `frontier dictate` for offline local `mlx-whisper` / server Whisper. Server `pbcopy` and `tmux` selection copy UTF-8 back to your computer even in Apple `Terminal.app`.
- **`open`, `code .` and `localhost` feel local.** Running `open report.pdf`, `open .`, `code src/app.ts:42` or `cursor .` on the server opens the synced file, folder or editor locally (flushing sync first so you always edit the real file). Real user dev servers opened by Claude appear on `localhost:<port>` automatically (internal Claude/IDE sockets are filtered out by `/proc` owner), and a QR popover lets you open them on your phone over local Wi-Fi.
- **Native menu bar app on macOS.** `Frontier.app` keeps the menu bar clean and self-explanatory: live server status, open windows (`Открытые окна` / `Open Windows`, click to attach or `Option`-click to close), synced folders (`Folders: Mac ↔ Server`), live dev sites with process names and QR preview, one-click `claude.ai` through the server IP, and the `Computer Use on This Mac` toggle — plus drag-and-drop onto the menu bar icon.
- **Optional 24/7 Telegram control.** Includes a Linux port of [Architect](https://github.com/sternblut/architect) with the bot token isolated under a separate system user behind a local proxy.
- **Safe updates, rollback and server moves.** `frontier update` deploys only commits that passed GitHub Actions CI, `frontier rollback` returns to the previous version, and `frontier migrate <new-ip>` backs up transcripts with `age`, signs out cleanly on the old host and rebuilds on the new server.

## Quick start

You need a fresh Ubuntu 24.04/26.04 LTS or Debian server (x86_64 or ARM64) and a Mac (macOS 12+) or Linux workstation.

### One command

```sh
curl -fsSL https://raw.githubusercontent.com/sterneblut/frontier/main/bin/install.sh | sh -s -- 203.0.113.10
```

The installer puts Frontier in `~/.frontier/app`, wires your shell (`~/.zshrc` or `~/.bashrc`) without replacing `/usr/bin/cc`, detects the server's CPU architecture, country and timezone, copies your SSH key if needed, hardens the server, sets up local services, offers to pause local browser extensions, opens the isolated browser for Claude sign-in and optionally pairs the Telegram bot.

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
- **Locked settings.** Mandatory security hooks and environment live in root-owned `/etc/claude-code/managed-settings.json` (enforced by Claude Code even under `--restricted` or custom `--settings`), `/home/claude/.claude/settings.json` is owned by `root:claude` with `chattr +i`, and `cc-hygiene` verifies both hashes before every launch.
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
| `frontier sync add [dir]` | Add a project folder to two-way sync (`list`, `flush`, `rm <name>`) |
| `frontier status [--json]` | Show latency, egress check, sync, Computer Use, mirrored ports and open windows |
| `frontier cua [status\|on\|off]` | Check, enable or disable Computer Use bridge to this computer's desktop |
| `frontier quarantine [status\|on\|off]` | Check, pause or restore local browser Claude extensions |
| `frontier wrap [status\|on\|off]` | Toggle transparent remote `claude` shell integration |
| `frontier telegram [setup\|status\|pair\|off]` | Set up or manage the optional Telegram Architect bot |
| `frontier preview <port>` | Share a server dev port on local Wi-Fi with a QR code |
| `frontier push <file...>` | Upload a file to the server and paste its path into `tmux` |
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
