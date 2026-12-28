#!/usr/bin/env python3
"""Repository hygiene check: secrets, personal paths/IPs, private URLs, and wording rules."""
from __future__ import annotations

import ipaddress
import pathlib
import re
import subprocess
import sys

ALLOWED_USERS = {"you", "alice", "bob", "user", "x"}
ALLOWED_NETS = [
    ipaddress.ip_network(n) for n in (
        "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.0.2.0/24", "192.168.0.0/16",
        "198.51.100.0/24", "203.0.113.0/24",
    )
]
ALLOWED_IPS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112"}

SECRET_RE = re.compile(
    r"sk-ant-[A-Za-z0-9_-]{12,}|AGE-SECRET-KEY-1[A-Z0-9]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}|"
    r"BEGIN (?:OPENSSH |RSA |EC )?PRIVATE KEY"
)
SECRET_EXEMPT = {
    ".githooks/pre-commit",
    ".github/workflows/ci.yml",
    "tests/check_repo_hygiene.py",
}
ARTIFACT_RE = re.compile(r"claude\.ai/artifact/", re.I)
SLOP_RE = re.compile(
    r"mac\s*m[1-9]|macos\s*m[1-9]|\bsota\b|фронтирн|флагман|под ключ|"
    r"золотой фонд|двухплоскост|однопробн|механическ[а-яё ]*сторож|"
    r"retina\s+qr|поповер|ip\s+whiplash|в\s+этом\s+же\s+ходе|"
    r"работает\s+через\s+сервер|работать\s+через\s+сервер|отключить\s+расширен|"
    r"run\s+through\s+server|pause\s+browser\s+claude\s+extension",
    re.I,
)
FORBIDDEN_ROOT_RE = re.compile(r"г[оo]т[оo]в", re.I)
SHADOW_HYGIENE_RE = re.compile(
    r"mixes\s+a\s+second\s+ip|two\s+ips\s+do\s+not\s+overlap|no\s+second\s+client\s+ip|"
    r"без\s+второго\s+ip|single\s+ipv4\s+host\s+for\s+claude|zero\s+anthropic\s+traffic\s+from\s+the\s+laptop|"
    r"claude\.ai/restricted|скрытие\s+ip|через\s+ip\s+сервера|through\s+the\s+server\s+ip|"
    r"one\s+static\s+ip\s+for\s+anthropic|один\s+статический\s+ip\s+для\s+anthropic",
    re.I,
)
DEPLOYED_CONFIG_SHADOW_FILES = {
    "iac/configs/claude-wrapper.sh",
    "iac/configs/sysctl-99-cc-hygiene.conf",
    "iac/configs/resolved-99-frontier.conf",
    "iac/configs/cc-hygiene-monitor.service",
    "iac/configs/cc-hygiene-monitor.timer",
    "iac/configs/cc-hygiene-asn.service",
    "iac/configs/cc-hygiene-asn.timer",
    "iac/configs/cc-ipv6-lock.service",
    "iac/configs/cc-ipv6-lock.sh",
    "iac/configs/CLAUDE-vps.md",
}
DEPLOYED_CONFIG_SHADOW_RE = re.compile(
    r"anti-ban|single-ipv4|socks5|client\s+ssh\s+ip|ip/asn\s+reputation|"
    r"asn/ip\s+reputation|cc-hygiene\s+periodic|description=.*cc-hygiene|ipv6\s*&\s*isp-dns|zero\s+ipv6",
    re.I,
)
FORBIDDEN_FILE_RE = re.compile(r"(config\.local\.json|CLAUDE\.local\.md|mac/bin/cc-pasteboard$|vps-backups/|mac-quarantine-backup/)")
META_EXEMPT = {".githooks/pre-commit", ".github/workflows/ci.yml", "tests/check_repo_hygiene.py"}


def main() -> int:
    files = subprocess.check_output(["git", "ls-files"], text=True).splitlines()
    errors: list[str] = []

    for f in files:
        if FORBIDDEN_FILE_RE.search(f):
            errors.append(f"{f}: forbidden private file or compiled binary tracked in git")
            continue
        if f.endswith((".pdf", ".png", ".jpg", ".jpeg", ".webp", ".gif")):
            continue
        p = pathlib.Path(f)
        if not p.is_file():
            continue
        text = p.read_text(encoding="utf-8", errors="ignore")

        if f not in SECRET_EXEMPT and SECRET_RE.search(text):
            errors.append(f"{f}: possible secret or private key detected")

        if f not in META_EXEMPT:
            if ARTIFACT_RE.search(text):
                errors.append(f"{f}: private artifact URL detected")

        if f in META_EXEMPT:
            continue

        for m in re.finditer(r"/Users/([A-Za-z0-9._-]+)/", text):
            if m.group(1) not in ALLOWED_USERS:
                errors.append(f"{f}: personal macOS path /Users/{m.group(1)}/")

        for m in re.finditer(r"(?<![0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9.])", text):
            s = m.group(1)
            try:
                ip = ipaddress.ip_address(s)
            except ValueError:
                continue
            if s in ALLOWED_IPS or any(ip in net for net in ALLOWED_NETS):
                continue
            errors.append(f"{f}: non-documentation public IPv4 {s}")

        for idx, line in enumerate(text.splitlines(), 1):
            if SLOP_RE.search(line):
                errors.append(f"{f}:{idx}: hardware parochialism or AI-slop phrase: {line.strip()[:100]}")
            if FORBIDDEN_ROOT_RE.search(line):
                errors.append(f"{f}:{idx}: forbidden completion wording: {line.strip()[:100]}")
            if SHADOW_HYGIENE_RE.search(line):
                errors.append(f"{f}:{idx}: shadow-hygiene exposure phrase: {line.strip()[:100]}")
            if f in DEPLOYED_CONFIG_SHADOW_FILES and DEPLOYED_CONFIG_SHADOW_RE.search(line):
                errors.append(f"{f}:{idx}: revealing deployed config comment/description: {line.strip()[:100]}")

    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"REPO_HYGIENE_SCAN_OK ({len(files)} tracked files checked)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
