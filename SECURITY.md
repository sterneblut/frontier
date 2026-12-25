# Security

## Reporting

Report vulnerabilities privately through GitHub: **Security → Report a vulnerability**. Do not open a public issue.

## What counts

- Claude Code runs on the server when `cc-hygiene` should block it (egress IP mismatch, active IPv6, non-pinned/plaintext DNS, proxy or locale-override environment variables, modified `settings.json` or `/etc/claude-code/managed-settings.json`, or cloned client `.claude.json` device IDs).
- The unprivileged `claude` user can alter `cc-hygiene`, firewall rules, SSH config, `/etc/claude-code/managed-settings.json`, `/etc/architect-secrets/config.local.json`, or `settings.json`, read the Telegram bot token, or reach cloud metadata (`169.254.0.0/16`).
- The local Telegram proxy (`127.0.0.1:47301`) leaks the bot token, accepts unallowlisted Bot API methods, bypasses 128-bit root-owned `pair.json` owner verification, or lets messages reach a non-owner `chat_id`.
- The Computer Use bridge (`cc-cua-bridge.py`) or `policy.ts` (`mcp__cua*`) allows remote Claude to interact with `Claude.app` / `claude.ai`, password managers / Keychain, foreground focus actions, or local terminals without explicit opt-in, or keeps forwarding when `FRONTIER_CUA_ENABLED=0`.
- The port forwarder (`cc-port-watcher.py`) mirrors internal Claude Code OAuth/IDE sockets or non-user daemon listeners onto the client or exposes them over LAN QR previews.
- The client bridge reads files silently, probes file existence outside allowed user folders, accepts an out-of-project upload without explicit user confirmation (or after a TOCTOU swap), opens executable/script/HTML files, forwards a protected local port or RFC1918/private address, passes unsafe arguments to VS Code/Cursor, or opens an Anthropic URL outside the isolated SOCKS5 browser.
- The isolated browser falls back to a direct connection when the SOCKS5 tunnel is down or the egress IP mismatches.

## Supported versions

The latest commit on `main`.
