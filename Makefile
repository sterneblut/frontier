SHELL := /usr/bin/env bash
export PATH := $(HOME)/.local/bin:/opt/homebrew/bin:/usr/local/bin:$(PATH)

VPS_IP ?=
CF_LOC ?=
VPS_TZ ?=

.PHONY: help lint test ci-local build-mac bootstrap deploy rollback verify-live backup status

help:
	@echo "Frontier Makefile"
	@echo "  make lint        - actionlint + shellcheck -S warning"
	@echo "  make test        - Python syntax, self-tests, security & hygiene suites"
	@echo "  make ci-local    - full local CI check (lint + test)"
	@echo "  make build-mac   - compile Swift cc-pasteboard & /Applications/Frontier.app"
	@echo "  make bootstrap   - provision VPS (VPS_IP=203.0.113.10 [CF_LOC=DE] [VPS_TZ=Europe/Berlin])"
	@echo "  make deploy      - CI-gated atomic release deploy to configured VPS"
	@echo "  make rollback    - atomic rollback to previous VPS release"
	@echo "  make verify-live - live VPS+client verification suite"
	@echo "  make backup      - encrypted age backup of VPS transcripts"
	@echo "  make status      - runtime status from ~/.frontier/runtime-status.json"

lint:
	actionlint .github/workflows/*.yml
	shellcheck -S warning \
		.githooks/pre-commit \
		bin/frontier bin/install.sh \
		iac/*.sh iac/configs/*.sh \
		linux/setup-linux-client.sh \
		mac/setup-mac.sh mac/app/build-apps.sh mac/shell/init.bash \
		mac/bin/claude-shim mac/bin/frontier-shell mac/bin/cc-auth-browser mac/bin/cc-smart-paste \
		mac/bin/cc-push-clip-image mac/bin/cc-push-drop-file \
		vps/bin/pbpaste vps/bin/cc-visual-inspect vps/bin/cc-e2e-audit \
		tests/verify_live_vps.sh

test:
	@if [ "$$(uname -s)" = "Linux" ]; then \
		gcc -shared -fPIC -Wall -Wextra -Werror -o /tmp/libmosh_nodf.so iac/configs/mosh_nodf.c -ldl && rm -f /tmp/libmosh_nodf.so; \
	fi
	python3 -m py_compile mac/bin/cc-ssh-dial.py mac/bin/cc-mac-bridge.py mac/bin/cc-cua-bridge.py mac/bin/cc-port-watcher.py mac/bin/cc-pty-wrap.py mac/bin/cc-vps-link iac/configs/cc-safe-write.py vps/bin/cc-cua-mcp vps/bin/cc-x11-clip-sync.py vps/bin/xdg-open vps/bin/code vps/bin/pbcopy vps/bin/cc-notify vps/bin/cc-prompt-guard.py vps/bin/cc-tool-guard.py tests/check_repo_hygiene.py
	python3 mac/bin/cc-ssh-dial.py --self-test
	python3 mac/bin/cc-pty-wrap.py --self-test
	python3 mac/bin/cc-cua-bridge.py --self-test
	python3 mac/bin/cc-vps-link --self-test
	python3 vps/bin/cc-x11-clip-sync.py --self-test
	python3 tests/test_hygiene_and_bridge.py
	python3 tests/check_repo_hygiene.py

ci-local: lint test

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
