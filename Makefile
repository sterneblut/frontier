SHELL := /usr/bin/env bash
export PATH := $(HOME)/.local/bin:/opt/homebrew/bin:/usr/local/bin:$(PATH)

VPS_IP ?=
CF_LOC ?=
VPS_TZ ?=

.PHONY: help lint test test-architect contracts ci-local build-mac bootstrap deploy rollback verify-live backup status

help:
	@echo "Frontier Makefile"
	@echo "  make lint        - actionlint + shellcheck -S warning"
	@echo "  make test        - bun test + Python unit/security/race/hooks suites"
	@echo "  make test-architect - install architect-linux deps, run tsc and all 33 tests"
	@echo "  make contracts   - Hurl HTTP contract suite (tg-proxy)"
	@echo "  make ci-local    - full local CI check (lint + test + contracts)"
	@echo "  make build-mac   - compile Swift cc-pasteboard & /Applications/Frontier.app"
	@echo "  make bootstrap   - provision VPS (VPS_IP=203.0.113.10 [CF_LOC=DE] [VPS_TZ=Europe/Berlin])"
	@echo "  make deploy      - CI-gated atomic release deploy to configured VPS"
	@echo "  make rollback    - atomic rollback to previous VPS release"
	@echo "  make verify-live - live VPS+client verification suite"
	@echo "  make backup      - encrypted age backup of VPS transcripts & Architect state"
	@echo "  make status      - runtime status from ~/.frontier/runtime-status.json"

lint:
	actionlint .github/workflows/*.yml
	shellcheck -S warning \
		bin/frontier bin/install.sh \
		iac/*.sh iac/configs/*.sh \
		linux/setup-linux-client.sh \
		mac/setup-mac.sh mac/app/build-apps.sh mac/shell/init.bash \
		mac/bin/frontier-shell mac/bin/cc-auth-browser mac/bin/cc-dictate mac/bin/cc-smart-paste mac/bin/cc-mac-quarantine.sh \
		mac/bin/cc-push-clip-image mac/bin/cc-push-drop-file \
		vps/bin/pbpaste vps/bin/cc-visual-inspect vps/bin/cc-e2e-audit vps/bin/cc-whisper \
		tests/verify_live_vps.sh

test:
	python3 -m py_compile mac/bin/cc-ssh-dial.py mac/bin/cc-mac-bridge.py mac/bin/cc-cua-bridge.py mac/bin/cc-port-watcher.py mac/bin/cc-pty-wrap.py mac/bin/cc-mlx-whisperd.py iac/configs/cc-safe-write.py vps/bin/cc-cua-mcp vps/bin/xdg-open vps/bin/code vps/bin/pbcopy vps/bin/cc-notify vps/bin/cc-prompt-guard.py tests/contracts/run_hurl_contracts.py tests/check_repo_hygiene.py
	for f in tests/*.test.ts; do bun test "$$f" || exit 1; done
	if [ -d vps-stack/architect-linux/node_modules ]; then (cd vps-stack/architect-linux && bun run check && for f in test/*.test.ts; do bun test "$$f" || exit 1; done); fi
	python3 tests/test_stop_race.py
	python3 tests/test_hygiene_and_bridge.py
	python3 vps-stack/owner-mechanisms/tests/test_hooks.py
	python3 tests/check_repo_hygiene.py

test-architect:
	(cd vps-stack/architect-linux && bun install --frozen-lockfile && bun run check && for f in test/*.test.ts; do bun test "$$f" || exit 1; done)

contracts:
	python3 tests/contracts/run_hurl_contracts.py

ci-local: lint test contracts

build-mac:
	./mac/app/build-apps.sh

bootstrap:
	./iac/bootstrap-vps.sh "$(VPS_IP)" "$(CF_LOC)" "$(VPS_TZ)"

deploy:
	./iac/deploy-release.sh "$(VPS_IP)"

rollback:
	./iac/rollback-vps.sh "$(VPS_IP)"

verify-live:
	./tests/verify_live_vps.sh

backup:
	./iac/backup-logs.sh frontier-vps

status:
	./bin/frontier status
