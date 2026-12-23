---
name: off
description: Stop Frontier's local background services on this computer while leaving remote server sessions running. Use when the user asks to pause, stop, or disconnect Frontier locally.
---

Resolve the CLI as `FRONTIER_CLI=$(command -v frontier || echo "${CLAUDE_PLUGIN_ROOT:-.}/bin/frontier")` and run `"$FRONTIER_CLI" off`: local tunnels, bridge, and port forwarding stop while Claude Code sessions on the server keep running. If the user also wants local browser Claude extensions restored, run `"$FRONTIER_CLI" quarantine off`. Report the result in one line. Turning services back on is `"$FRONTIER_CLI" on`; removing everything locally is `"$FRONTIER_CLI" uninstall` followed by `/plugin uninstall frontier@frontier`.
