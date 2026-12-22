# Frontier — repository rules

- Keep all server-specific values (IPs, country, timezone, protected ports, backup paths, Architect site configs) out of Git; they live in `~/.frontier/target.env`, `~/.frontier/projects.json`, `/home/claude/.architect/config.local.json`, and `/home/claude/.gitconfig.local`.
- Keep commits free of secrets, tokens, private keys, compiled binaries, and `Co-Authored-By: Claude` trailers.
- Run `make ci-local` before pushing changes to `bin/`, `iac/`, `mac/`, `vps/`, or `vps-stack/`.
- Write documentation in plain, factual language without marketing buzzwords or hardware-specific assumptions.
