---
name: connect
description: Connect this computer to a dedicated Linux server for Frontier so Claude Code runs remotely while feeling local. Use when the user asks to connect, set up, or move Claude Code onto a Linux server.
---

# Connect Frontier to your Linux server

The user wants to run Claude Code on a Linux server as if it were local. Talk in the user's language, one short step at a time, and run the commands yourself. Never ask the user to paste passwords or tokens into this chat. Resolve the CLI as `FRONTIER_CLI=$(command -v frontier || echo "${CLAUDE_PLUGIN_ROOT:-.}/bin/frontier")` before running commands.

1. **Already connected?** Run `"$FRONTIER_CLI" status`. If the server is online and verified, report that in one line and stop.
2. **Server details.** Ask for the server's IPv4 address (and SSH user if not `ubuntu`).
3. **Provision & connect automatically.** Run `"$FRONTIER_CLI" connect <ip> --user <user>`. It copies your SSH key if needed, hardens the Linux server (firewall, encrypted DNS, unprivileged `claude` user, root-locked managed guards), sets up roaming SSH tunnels and the macOS menu bar app, and launches the sign-in browser for headless server OAuth. If it exits with code `3` because SSH key copy needs an interactive password prompt, tell the user to run `"$FRONTIER_CLI" connect <ip>` in their terminal.
4. **Shell integration.** Setup writes `~/.frontier/shell/init.zsh` / `init.bash` and `~/.frontier/bin/claude` (leaving `/usr/bin/cc` and `~/.local/bin/claude` untouched). Open a new terminal tab so `claude` and `cc` route to the server automatically (`frontier open` picks or creates a server folder; `FRONTIER_LOCAL=1 claude` runs locally if needed).
5. **Sign in.** Complete OAuth/2FA in the opened sign-in browser window (or run `"$FRONTIER_CLI" login` anytime). `/frontier:off` pauses local services while server sessions keep running.

If a step fails, show its last lines and stop.
