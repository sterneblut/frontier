# Bash/Zsh wrapper on Linux VPS allowing Architect to restart Claude Code in-place in the same tmux pane.
claude() {
  local dir="${CLAUDE_RESTART_DIR:-$HOME/.claude/architect/restart}"
  case "${1:-}" in
    attach)
      mkdir -p -- "$dir"
      local mark="$dir/$$.attach" again="$dir/$$.reattach" rc i id
      rm -f -- "$again"
      printf 'v1 %s\n' "${2:-}" > "$mark"
      command claude "$@"
      rc=$?
      while [[ -f "$again" ]]; do
        for i in $(seq 1 120); do
          [[ "$(sed -n 2p -- "$again")" == "go" ]] && break
          sleep 1
        done
        id="$(sed -n 1p -- "$again")"
        rm -f -- "$again"
        command claude attach "$id"
        rc=$?
      done
      rm -f -- "$mark"
      return "$rc"
      ;;
    agents|logs|stop|kill|rm|respawn|update|upgrade|install|doctor|mcp|plugin|plugins|auth|setup-token|purge|ultrareview|import|auto-mode|gateway|remote-control|-p|--print|-v|--version|-h|--help|--bg|--background)
      command claude "$@"
      return $?
      ;;
  esac
  mkdir -p -- "$dir"
  local flag="$dir/$$" mark="$dir/$$.tab"
  printf 'v2 %s\n' "$PWD" > "$mark"
  command claude "$@"
  local rc=$?
  while [[ -f "$flag" ]]; do
    local sid prompt
    sid="$(head -n 1 "$flag")"
    prompt="$(tail -n +2 "$flag")"
    rm -f -- "$flag"
    if [[ -n "$prompt" ]]; then
      command claude --resume "$sid" "$prompt"
    else
      command claude --resume "$sid"
    fi
    rc=$?
  done
  rm -f -- "$mark"
  return "$rc"
}
