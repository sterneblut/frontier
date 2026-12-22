---
name: connect
description: Connect this computer to a dedicated Linux server for Frontier so Claude Code runs remotely from one static IPv4 while feeling local. Use when the user asks to connect, set up, or move Claude Code onto a VPS.
---

# Connect Frontier to your Linux server

The user wants to run Claude Code on a Linux server as if it were local. Talk in the user's language, one short step at a time, and run the commands yourself. Never ask the user to paste passwords or tokens into this chat.

1. **Already connected?** Run `frontier status` (or `./bin/frontier status`). If the server is online and verified, report that in one line and stop.
2. **Server details.** Ask for the server's static IPv4 address (and SSH user if not `ubuntu`).
3. **Dependencies.**
   - On macOS, check `mutagen`, `age`, and `mosh`. If any are missing, ask whether to install them with `brew install mutagen-io/mutagen/mutagen age mosh` and run it only after a yes.
   - On Linux, check `mutagen`, `age`, `mosh`, `zenity`, and `wl-copy` or `xclip`, and point out any missing package before proceeding.
4. **Provision & connect.** Run `frontier connect <ip> --user <user>`. If it exits with code `3` because the server does not have the SSH key yet, show the printed public key and tell the user to run `ssh-copy-id` (or `frontier connect <ip>` in an interactive terminal), then re-run. Wait for provisioning to finish and show the detected country and timezone.
5. **Shell PATH.** Check `command -v cc` and `command -v frontier`. If `~/.local/bin` is not ahead of `/usr/bin` in `PATH` (so `cc` would invoke `/usr/bin/cc` Clang/GCC), remind the user to add `export PATH="$HOME/.local/bin:$PATH"` to their shell profile, or use `frontier shell`.
6. **Pause local browser extensions.** Run `frontier quarantine status`. If any local Claude browser extensions or URL handlers are active (`[ACTIVE]`), ask whether to pause them with `frontier quarantine on` (reversible via `frontier quarantine off`). Remind the user to close `Claude.app` and sign out of the mobile Claude app.
7. **Sign in & start.** Tell the user to run `frontier login` in their terminal — it opens the isolated server-IP browser so they can complete OAuth and 2FA themselves. After that, running `cc` (or `frontier shell`) inside any project folder starts Claude Code on the server. `/frontier:off` pauses local services anytime.

If a step fails, show its last lines and stop.
