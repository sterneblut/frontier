---
name: connect
description: Connect this computer to a dedicated Linux server for Frontier so Claude Code runs remotely from one static IPv4 while feeling local. Use when the user asks to connect, set up, or move Claude Code onto a VPS.
---

# Connect Frontier to your Linux server

The user wants to run Claude Code on a Linux server as if it were local. Talk in the user's language, one short step at a time, and run the commands yourself. Never ask the user to paste passwords or tokens into this chat. Resolve the CLI as `FRONTIER_CLI=$(command -v frontier || echo "${CLAUDE_PLUGIN_ROOT:-.}/bin/frontier")` before running commands.

1. **Already connected?** Run `"$FRONTIER_CLI" status`. If the server is online and verified, report that in one line and stop.
2. **Server details.** Ask for the server's static IPv4 address (and SSH user if not `ubuntu`).
3. **Dependencies.**
   - On macOS, check `mutagen`, `age`, and `mosh`. If any are missing, ask whether to install them with `brew install mutagen-io/mutagen/mutagen age mosh` and run it only after a yes.
   - On Linux, check `mutagen`, `age`, `mosh`, `zenity`, and `wl-copy` or `xclip`, and point out any missing package before proceeding.
4. **Provision & connect.** Run `"$FRONTIER_CLI" connect <ip> --user <user>`. If it exits with code `3` because the server does not have the SSH key yet, show the printed public key and tell the user to run `ssh-copy-id` (or `"$FRONTIER_CLI" connect <ip>` in an interactive terminal), then re-run. Wait for provisioning to finish and show the detected country and timezone.
5. **Shell integration.** Setup writes `~/.frontier/shell/init.zsh` / `init.bash` (keeping `/usr/bin/cc` untouched for compilers). Remind the user to open a new terminal tab so `claude` and `cc` route to the server automatically (`FRONTIER_LOCAL=1 claude` runs locally if needed).
6. **Pause local browser extensions.** Run `"$FRONTIER_CLI" quarantine status`. If any local Claude browser extensions or URL handlers are active (`[ACTIVE`), ask whether to pause them with `"$FRONTIER_CLI" quarantine on` (reversible via `"$FRONTIER_CLI" quarantine off`). Remind the user to close `Claude.app` and sign out of the mobile Claude app.
7. **Sign in & optional Telegram.** Tell the user to run `"$FRONTIER_CLI" login` in their terminal — it opens the isolated server-IP browser so they can complete OAuth and 2FA themselves. If they also want the Telegram bot, run `"$FRONTIER_CLI" telegram setup --dialog`. After that, running `claude` (or `cc`) inside any project folder works on the server automatically. `/frontier:off` pauses local services anytime.

If a step fails, show its last lines and stop.
