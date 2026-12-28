---
name: connect
description: Connect this computer to a dedicated Linux server for Frontier so Claude Code runs remotely from one static IPv4 while feeling local. Use when the user asks to connect, set up, or move Claude Code onto a VPS.
---

# Connect Frontier to your Linux server

The user wants to run Claude Code on a Linux server as if it were local. Talk in the user's language, one short step at a time, and run the commands yourself. Never ask the user to paste passwords or tokens into this chat. Resolve the CLI as `FRONTIER_CLI=$(command -v frontier || echo "${CLAUDE_PLUGIN_ROOT:-.}/bin/frontier")` before running commands.

1. **Already connected?** Run `"$FRONTIER_CLI" status`. If the server is online and verified, report that in one line and stop.
2. **Server details.** Ask for the server's static IPv4 address (and SSH user if not `ubuntu`).
3. **Provision & connect automatically.** Run `"$FRONTIER_CLI" connect <ip> --user <user>`. On macOS, it installs `mosh` via Homebrew if missing, copies the SSH key if needed, hardens the Linux server (static IPv4, IPv6 blocked, DoT DNS, fail-closed guards), sets up local tunnels and the menu bar app, and launches the server-IP sign-in browser. If it exits with code `3` because SSH key copy needs an interactive password prompt, tell the user to run `"$FRONTIER_CLI" connect <ip>` in their terminal.
4. **Shell integration.** Setup writes `~/.frontier/shell/init.zsh` / `init.bash` and `~/.frontier/bin/claude` (leaving `/usr/bin/cc` and `~/.local/bin/claude` untouched). Open a new terminal tab so `claude` and `cc` route to the server automatically (`FRONTIER_LOCAL=1 claude` runs locally if needed).
5. **Sign in.** Remind the user to close local `Claude.app` and sign out of the mobile Claude app so only the server talks to Anthropic. Complete OAuth/2FA in the opened isolated browser window (or run `"$FRONTIER_CLI" login` anytime). `/frontier:off` pauses local services anytime.

If a step fails, show its last lines and stop.
