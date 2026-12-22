# Security

## Reporting

Report vulnerabilities privately through GitHub: **Security → Report a vulnerability**. Do not open a public issue.

## What counts

- Claude Code runs on the server when `cc-hygiene` should block it (egress IP mismatch, active IPv6, proxy environment variables, modified `settings.json` or cloned client `.claude.json` device IDs).
- The unprivileged `claude` user can alter `cc-hygiene`, firewall rules, SSH config or `settings.json`, read the Telegram bot token, or reach cloud metadata (`169.254.0.0/16`).
- The local Telegram proxy (`127.0.0.1:47301`) leaks the bot token or allows destructive bot API calls (`setWebhook`, `deleteWebhook`, `logOut`, `close`).
- The client bridge reads files silently, probes file existence outside allowed user folders, accepts an out-of-project upload without explicit user confirmation (or after a TOCTOU swap), opens executable/script/HTML files, forwards a protected local port, passes unsafe arguments to VS Code/Cursor, or opens an Anthropic URL outside the isolated SOCKS5 browser.
- The isolated browser falls back to a direct connection when the SOCKS5 tunnel is down or the egress IP mismatches.

## Supported versions

The latest commit on `main`.
