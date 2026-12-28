# Frontier — repository rules

- Keep all server-specific values (IPs, country, timezone, protected ports, backup paths) out of Git; they live in `~/.frontier/target.env` and `/home/claude/.gitconfig.local`.
- Keep commits free of secrets, tokens, private keys, compiled binaries, and `Co-Authored-By: Claude` trailers.
- Run `make ci-local` before pushing changes to `bin/`, `iac/`, `mac/`, `linux/`, or `vps/`.
- Write documentation in plain, factual language without marketing buzzwords or hardware-specific assumptions.
