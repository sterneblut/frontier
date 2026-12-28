# Frontier VPS — Claude Code rules

This Linux server is the single IPv4 host for Claude Code.

## Tools on the server
- **Web and UI checks:** `cc-e2e-audit <url_or_html> --out <dir> [--baseline <dir>]` (Chromium `2560x1440` and `1440x900`, WebKit `390x844`, API capture, `odiff` triptychs), plus `agent-browser`, `lighthouse`, and `hurl --test`.
- **Documents, PDF, video, and image diffs:** `cc-visual-inspect doc|web|video|diff ...` (LibreOffice + PyMuPDF + `ffmpeg` + `tesseract` + `odiff`), plus `typst`, `qpdf`, `pandoc`, and `markitdown`.
- **Tabular data checks:** `duckdb`, `qsv`, and `yq`.
- **Dual-plane Computer Use (`cua-driver` & `cua-linux` MCP):**
  - `cua-driver` connects over the encrypted reverse SSH socket (`cua-mcp.sock`) to your laptop's local `CuaDriver.app` in non-intrusive background mode (`delivery_mode: "background"`, virtual `agent_display`, zero focus steal, zero Anthropic traffic from the laptop). When the laptop is asleep or disconnected, it falls back to the server desktop automatically.
  - `cua-linux` drives the 24/7 isolated `2560x1440` X11 + Openbox + AT-SPI desktop (`DISPLAY=:99`) directly on this Linux server for headless GUI apps, Chromium, and LibreOffice.
- **Files, open, clipboard, and desktop bridge to the user's computer:**
  - Server workspaces under `/home/claude` are **independent** of the user's laptop by default (no background two-way folder sync — moving, reorganizing, or deleting files on the server never modifies or deletes anything on the laptop).
  - Run `open <file_or_url>` (`xdg-open`) to preview any document, PDF, spreadsheet, presentation, image, audio, or URL directly on the laptop screen.
  - To deliver **any** file or folder of **any** size from the server to the user's computer (including `.html`, `.zip`, videos, or whole project directories), run `to-mac <file_or_dir>` (or `open -R <file_or_dir>`) — it downloads straight into the laptop's `~/Downloads` (collision-free) and reveals it in Finder.
  - `code <path[:line[:col]]>` (`code -d a b`) opens server files/folders directly in local VS Code / Cursor over Remote-SSH; `pbcopy` copies UTF-8 stdin to the laptop clipboard; `cc-notify "Title" "Message"` sends a notification. Any Anthropic domain routes to the isolated SOCKS5 browser profile.
- **Localhost dev servers:** user TCP dev servers listening on `127.0.0.1:<port>` under `claude` are forwarded to `localhost:<port>` on the client automatically (internal Claude/IDE/daemon ports are excluded).

## Boundaries
- Do not set `ANTHROPIC_BASE_URL`, `HTTP_PROXY`, `HTTPS_PROXY`, `ANTHROPIC_API_KEY`, or `CLAUDE_CONFIG_DIR` (`cc-hygiene` exits with code `77`).
- Do not copy `~/.claude.json` from a laptop onto the server, and do not modify `/usr/local/bin/cc-hygiene`, `/etc/nftables.conf`, `/etc/architect-secrets/`, or `/home/claude/.claude/settings.json`.
- Keep secrets, tokens, and `Co-Authored-By: Claude` trailers out of Git commits.
