-- managed-by: frontier
-- WezTerm configuration template (installed to ~/.config/wezterm/wezterm.lua)
local wezterm = require("wezterm")
local act = wezterm.action
local config = wezterm.config_builder()
local home = os.getenv("HOME") or ""
local is_macos = (wezterm.target_triple or ""):find("apple%-darwin") ~= nil
local mod_key = is_macos and "SUPER" or "CTRL|SHIFT"

config.default_prog = { home .. "/.frontier/bin/frontier-shell" }

config.ssh_domains = {
  {
    name = "frontier-vps",
    remote_address = "__VPS_IP__",
    username = "claude",
    multiplexing = "None",
    local_echo_threshold_ms = 80,
    default_prog = {
      "/bin/bash",
      "-lc",
      "printf '\\033]0;[VPS · __CF_LOC__] claude\\007'; cd /home/claude; if tmux has-session -t '=claude' 2>/dev/null; then exec tmux attach-session -t '=claude'; else exec tmux new-session -s 'claude' bash -lc 'source /opt/frontier/architect-linux/bin/claude-wrap.bash 2>/dev/null || true; claude; exec bash -l'; fi",
    },
    ssh_option = {
      identityfile = "__SSH_KEY__",
      userknownhostsfile = "__KNOWN_HOSTS__",
      forwardagent = "no",
    },
  },
}

config.font = wezterm.font_with_fallback({
  "JetBrains Mono",
  "Menlo",
})
config.font_size = 13.5
config.line_height = 1.12
config.color_scheme = "Catppuccin Mocha"
config.window_decorations = "TITLE | RESIZE"
config.use_fancy_tab_bar = true
config.tab_bar_at_bottom = false
config.scrollback_lines = 100000
config.enable_csi_u_key_encoding = true
config.enable_kitty_keyboard = false
config.hyperlink_rules = wezterm.default_hyperlink_rules()

-- Match `[VPS ·` anywhere in title so Mosh or status glyphs never break detection
local function is_vps_pane(pane)
  local title = pane:get_title() or ""
  return title:find("%[VPS ·") ~= nil
end

wezterm.on("update-status", function(window, pane)
  if is_vps_pane(pane) then
    window:set_right_status(wezterm.format({
      { Background = { Color = "#00c853" } },
      { Foreground = { Color = "#000000" } },
      { Attribute = { Intensity = "Bold" } },
      { Text = "  VPS · __CF_LOC__  " },
    }))
  else
    window:set_right_status(wezterm.format({
      { Background = { Color = "#334155" } },
      { Foreground = { Color = "#e2e8f0" } },
      { Text = "  LOCAL  " },
    }))
  end
end)

config.launch_menu = {
  { label = "VPS (SSH + tmux)", args = { home .. "/.frontier/bin/frontier-shell" } },
  { label = "VPS (Mosh UDP)", args = { home .. "/.frontier/bin/frontier-shell", "--mosh" } },
  { label = "VPS (WezTerm SSH Domain)", domain = { DomainName = "frontier-vps" } },
  { label = "Local Shell", args = { os.getenv("SHELL") or "/bin/zsh", "-l" } },
}

local function smart_paste(window, pane)
  if is_macos and is_vps_pane(pane) then
    local ok, out, _ = wezterm.run_child_process({
      home .. "/.frontier/bin/cc-pasteboard",
      "--mode",
      "smart-paste",
    })
    if ok and out then
      local trimmed = out:gsub("%s+$", "")
      if trimmed == "IMAGE_PUSHED" then
        -- Trigger Claude Code Linux TUI image paste (Ctrl+V reads DISPLAY=:99 xclip)
        pane:send_text("\x16")
        return
      elseif trimmed:sub(1, 6) == "FILES:" then
        pane:send_paste(trimmed:sub(7) .. " ")
        return
      end
    end
  end
  window:perform_action(act.PasteFrom("Clipboard"), pane)
end

config.keys = {
  { key = "v", mods = mod_key, action = wezterm.action_callback(smart_paste) },
  { key = "c", mods = mod_key, action = act.CopyTo("Clipboard") },
  { key = "t", mods = mod_key, action = act.SpawnCommandInNewTab({ args = { home .. "/.frontier/bin/frontier-shell" } }) },
  { key = "m", mods = mod_key .. "|ALT", action = act.SpawnCommandInNewTab({ args = { home .. "/.frontier/bin/frontier-shell", "--mosh" } }) },
  { key = "n", mods = mod_key, action = act.SpawnCommandInNewTab({ args = { os.getenv("SHELL") or (is_macos and "/bin/zsh" or "/bin/bash"), "-l" } }) },
  { key = "Enter", mods = "SHIFT", action = act.SendString("\x1b\r") },
}

return config
