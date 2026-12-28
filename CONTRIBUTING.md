# Contributing

Frontier sets up a Linux server (`x86_64` or `aarch64`) and a macOS or Linux workstation client. Setup instructions are in [README.md](README.md#quick-start).

## Checks

Run the same checks that CI runs before opening a pull request:

```sh
make ci-local
```

That runs `actionlint`, `shellcheck -S warning`, Python syntax and unit/security tests (bridge security, `cc-hygiene` fail-closed tests, `cc-tool-guard.py` guardrails, `cc-cua-bridge.py`, `cc-ssh-dial.py`, `cc-x11-clip-sync.py`), and `tests/check_repo_hygiene.py` (requires `actionlint`, `shellcheck`, and `python3`). Linux CI also validates `sudo nft -c -f iac/configs/nftables.conf`, `systemd-analyze verify`, `iac/configs/mosh_nodf.c`, and `linux/setup-linux-client.sh --dry-run`.

Live checks against a running server are in `tests/verify_live_vps.sh` (`frontier doctor`).

## Pull requests

- One change per pull request. State what changes for the user and how you checked it.
- Keep personal server IPs, usernames, domains, tokens and local configs (`~/.frontier/target.env`, `CLAUDE.local.md`) out of commits.
- Do not add `Co-Authored-By: Claude` trailers to commits.

## Layout

- `.claude-plugin/` and `skills/`: Claude Code plugin manifest and `/frontier:connect`, `/frontier:off` skills.
- `bin/frontier` and `bin/install.sh`: unified user CLI and one-command installer.
- `iac/`: server provisioning (`bootstrap-vps.sh`), preflight guard (`cc-hygiene.sh`), CI-gated atomic deploy/rollback, encrypted backup, migration and config templates in `iac/configs/`.
- `mac/`: macOS client setup (`setup-mac.sh`), shell entry (`bin/frontier-shell` and `shell/init.{zsh,bash}` — keeping `/usr/bin/cc` untouched), dedicated SSH-tunneled sign-in browser (`cc-auth-browser`), reverse bridges (`cc-mac-bridge.py`, `cc-cua-bridge.py`), port forwarder (`cc-port-watcher.py`), and Swift sources for `Frontier.app` and `cc-pasteboard`.
- `linux/`: Linux workstation client setup (`setup-linux-client.sh`).
- `vps/bin/`: server-side `open`/`xdg-open`/`to-mac`, `code`/`cursor`, `pbcopy`/`pbpaste`, `cc-cua-mcp`, `cc-notify`, `cc-prompt-guard.py`, `cc-tool-guard.py`, visual inspection and E2E audit wrappers.
- `tests/`: unit, security, hygiene and live verification suites.

Security issues go to [SECURITY.md](SECURITY.md), not public issues.
