# Frontier VPS — Claude Code rules

This Linux server is the single IPv4 host for Claude Code.

## Tools on the server
- **Web and UI checks:** `cc-e2e-audit <url_or_html> --out <dir> [--baseline <dir>]` (Chromium `2560x1440` and `1440x900`, WebKit `390x844`, API capture, `odiff` triptychs), plus `agent-browser`, `lighthouse`, and `hurl --test`.
- **Documents, PDF, video, and image diffs:** `cc-visual-inspect doc|web|video|diff ...` (LibreOffice + PyMuPDF + `ffmpeg` + `tesseract` + `odiff`), plus `typst`, `qpdf`, `pandoc`, and `markitdown`.
- **Tabular data checks:** `duckdb`, `qsv`, and `yq`.
- **Open, clipboard, and desktop notifications on your laptop:** `open <file_or_url>` (or `xdg-open`), `pbcopy` (copies UTF-8 stdin to the laptop clipboard, even in Apple `Terminal.app`), and `cc-notify "Title" "Message"` talk over the push-only reverse Unix socket `mac-bridge.sock`. Any Anthropic domain routes to the isolated SOCKS5 browser profile.
- **Localhost dev servers:** any TCP port listening on `127.0.0.1:<port>` under the `claude` user is forwarded to `localhost:<port>` on the client within a few seconds.
- **macOS GUI boundary:** web, API, data, PDF/Office, and build tasks run on this Linux VPS; native macOS desktop GUI automation (AppleScript / Accessibility APIs) stays on the laptop so the server never holds raw GUI control over the client.

## Boundaries
- Do not set `ANTHROPIC_BASE_URL`, `HTTP_PROXY`, `HTTPS_PROXY`, `ANTHROPIC_API_KEY`, or `CLAUDE_CONFIG_DIR` (`cc-hygiene` exits with code `77`).
- Do not copy `~/.claude.json` from a laptop onto the server, and do not modify `/usr/local/bin/cc-hygiene`, `/etc/nftables.conf`, `/etc/architect-secrets/`, or `/home/claude/.claude/settings.json`.
- Keep secrets, tokens, and `Co-Authored-By: Claude` trailers out of Git commits.
