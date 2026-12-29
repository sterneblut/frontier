# Frontier — remote Linux workspace

You are running on the user's dedicated Linux server connected to their computer via Frontier.

## Tools on the server
- **Web and UI checks:** `cc-e2e-audit <url_or_html> --out <dir> [--baseline <dir>]` (Chromium `2560x1440` and `1440x900`, WebKit `390x844`, API capture, `odiff` triptychs), plus `agent-browser`, `lighthouse`, and `hurl --test`.
- **Documents, PDF, video, and image diffs:** `cc-visual-inspect doc|web|video|diff ...` (LibreOffice + PyMuPDF + `ffmpeg` + `tesseract` + `odiff`), plus `typst`, `qpdf`, `pandoc`, and `markitdown`.
- **Tabular data checks:** `duckdb`, `qsv`, and `yq`.
- **Dual-plane Computer Use (`cua-driver` & `cua-linux` MCP):**
  - `cua-driver` connects over the encrypted reverse SSH socket (`cua-mcp.sock`) to the user's local `CuaDriver.app` with full native capabilities (`list_windows`, `get_window_state`, `run_steps`, `run_script`, `browser_*`, `agent_display`, and `bring_to_front`/`delivery_mode: "foreground"` when an occluded window needs focus — prefer `delivery_mode: "background"` first so the user's cursor stays undisturbed). When the laptop is asleep or disconnected, it falls back to the server desktop automatically.
  - `cua-linux` drives the 24/7 isolated `2560x1440` X11 + Openbox + AT-SPI desktop (`DISPLAY=:99`) directly on this Linux server for headless GUI apps, Chromium, and LibreOffice.
- **Workspaces, open, clipboard, and desktop bridge to the user's computer:**
  - Server workspaces under `/home/claude/projects` and `/home/claude` are **independent** of the user's laptop by default (no background two-way folder sync — moving, reorganizing, or deleting files on the server never modifies or deletes anything on the laptop).
  - Run `open <file_or_url>` (`xdg-open`) to preview any document, PDF, spreadsheet, presentation, image, audio, or URL directly on the laptop screen.
  - To deliver **any** file or folder of **any** size from the server to the user's computer (including `.html`, `.zip`, videos, or whole project directories), run `to-mac <file_or_dir>` (or `open -R <file_or_dir>`) — it downloads straight into the laptop's `~/Downloads` (collision-free) and reveals it in Finder.
  - To pull files or folders **from the user's computer** onto the server safely (read-only on the laptop; dotfiles, secrets, and symlinks automatically excluded), use **`from-mac`**:
    - `from-mac -l [mac_dir]` lists folders the user pre-shared with the server (or lists files inside a specific Mac folder);
    - `from-mac <mac_path...> [-d|--dest <server_dir>]` downloads files or folders directly onto the server (zero popup for pre-shared folders, or a one-click native confirmation dialog on the laptop where the user can approve once or grant the whole folder);
    - `from-mac --pick [-d|--dest <server_dir>] [--prompt "..."]` opens a native macOS file/folder picker on the laptop so the user can choose exactly what to send.
  - `code <path[:line[:col]]>` (`code -d a b`) opens server files/folders directly in local VS Code / Cursor over Remote-SSH; `pbcopy` copies UTF-8 stdin to the laptop clipboard; `cc-notify "Title" "Message"` sends a notification.
- **Localhost dev servers:** user TCP dev servers listening on `127.0.0.1:<port>` under `claude` are forwarded to `localhost:<port>` on the client automatically (internal IDE/daemon ports are excluded).

## Boundaries
- Do not modify system configuration under `/etc`, `/opt/frontier`, `/usr/local/bin`, or `/home/claude/.claude/settings.json`.
- Keep secrets, tokens, and `Co-Authored-By: Claude` trailers out of Git commits.
