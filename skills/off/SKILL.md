---
name: off
description: Stop Frontier's local background services on this computer while leaving remote server sessions running. Use when the user asks to pause, stop, or disconnect Frontier locally.
---

Run `frontier off`: local tunnels, bridge, and port forwarding stop while Claude Code sessions on the server keep running. If the user also wants local browser Claude extensions restored, run `frontier quarantine off`. Report the result in one line. Turning services back on is `frontier on`; removing everything locally is `frontier uninstall` followed by `/plugin uninstall frontier@frontier`.
