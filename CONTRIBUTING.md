# Contributing

Frontier sets up a Linux server (`x86_64` or `aarch64`) and a macOS or Linux workstation client. Setup instructions are in [README.md](README.md#quick-start).

## Checks

Run the same checks that CI runs before opening a pull request:

```sh
make ci-local
```

That runs `actionlint`, `shellcheck -S warning`, Python syntax and unit tests (bridge security, `cc-hygiene` fail-closed tests, stop-hook ordering, opt-in session hooks), `bun test tests/test_linux_architect.test.ts`, `tests/check_repo_hygiene.py`, and the Hurl contract suite for `tg-proxy` (requires `actionlint`, `shellcheck`, `bun`, `hurl` and `python3`). Run `make test-architect` locally to install `architect-linux` dependencies and run `tsc --noEmit` plus the full `vps-stack/architect-linux/test/*.test.ts` suite; Linux CI runs those automatically together with `sudo nft -c -f iac/configs/nftables.conf` and `linux/setup-linux-client.sh --dry-run`.

Live checks against a running server are in `tests/verify_live_vps.sh` (`frontier doctor`).

## Pull requests

- One change per pull request. State what changes for the user and how you checked it.
- Keep personal server IPs, usernames, domains, tokens and local configs (`~/.frontier/target.env`, `config.local.json`, `CLAUDE.local.md`) out of commits.
- Do not add `Co-Authored-By: Claude` trailers to commits.

## Layout

- `.claude-plugin/` and `skills/`: Claude Code plugin manifest and `/frontier:connect`, `/frontier:off` skills.
- `bin/frontier` and `bin/install.sh`: unified user CLI and one-command installer.
- `iac/`: server provisioning (`bootstrap-vps.sh`), egress guard (`cc-hygiene.sh`), CI-gated atomic deploy/rollback, encrypted backup, migration and config templates in `iac/configs/` (validated with `sudo nft -c` and `systemd-analyze verify` in CI).
- `mac/`: macOS client setup (`setup-mac.sh`), shell entry (`bin/frontier-shell` and `shell/init.{zsh,bash}` — keeping `/usr/bin/cc` untouched), isolated SOCKS5 browser (`cc-auth-browser`), reverse bridges (`cc-mac-bridge.py`, `cc-cua-bridge.py`), port forwarder (`cc-port-watcher.py`), quarantine script, terminal templates and Swift sources for `Frontier.app` and `cc-pasteboard`.
- `linux/`: Linux workstation client setup (`setup-linux-client.sh`).
- `vps/bin/`: server-side `open`/`xdg-open`, `code`/`cursor`, `pbcopy`/`pbpaste`, `cc-cua-mcp`, `cc-notify`, `cc-prompt-guard.py`, visual inspection, E2E audit and offline Whisper wrappers.
- `vps-stack/`: Linux port of Architect (`architect-linux/`) and session hooks (`owner-mechanisms/`).
- `tests/`: unit, contract and live verification suites.

Security issues go to [SECURITY.md](SECURITY.md), not public issues.
