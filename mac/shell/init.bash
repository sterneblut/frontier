# managed-by: frontier
# Bash integration for Frontier (sourced from ~/.bashrc).
# Keeps /usr/bin/cc untouched for compilers/builds while routing both interactive and child-shell `claude` natively.

case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) export PATH="$HOME/.local/bin:$PATH" ;;
esac
if [[ -d "$HOME/.frontier/bin" ]]; then
  case "$PATH" in
    "$HOME/.frontier/bin"|"$HOME/.frontier/bin:"*) ;;
    *)
      _frontier_clean_path=":$PATH:"
      _frontier_clean_path="${_frontier_clean_path//:$HOME\/.frontier\/bin:/:}"
      _frontier_clean_path="${_frontier_clean_path#:}"
      _frontier_clean_path="${_frontier_clean_path%:}"
      export PATH="$HOME/.frontier/bin${_frontier_clean_path:+:$_frontier_clean_path}"
      unset _frontier_clean_path
      ;;
  esac
fi

if [[ -r "$HOME/.frontier/completions/frontier.bash" ]]; then
  # shellcheck disable=SC1091
  . "$HOME/.frontier/completions/frontier.bash"
fi

case "$-" in
  *i*)
    cc() {
      if [[ ! -x "$HOME/.frontier/bin/frontier-shell" ]]; then
        echo "Frontier is not connected yet. Run: frontier connect <vps_ip>" >&2
        return 1
      fi
      "$HOME/.frontier/bin/frontier-shell" "$@"
    }

    if declare -F claude >/dev/null 2>&1 && ! declare -F __frontier_orig_claude >/dev/null 2>&1; then
      eval "$(declare -f claude | sed '1s/^claude/__frontier_orig_claude/')"
    fi

    claude() {
      if [[ "${FRONTIER_LOCAL:-0}" == "1" ]]; then
        if declare -F __frontier_orig_claude >/dev/null 2>&1; then
          __frontier_orig_claude "$@"
        else
          command claude "$@"
        fi
        return $?
      fi
      local has_ip="" wrap=""
      if [[ -r "$HOME/.frontier/target.env" ]]; then
        has_ip=$(awk '/^CC_EXPECTED_IPV4=/{sub(/^[^=]*=/, ""); gsub(/["'\''[:space:]]/, ""); v=$0} END{print v}' "$HOME/.frontier/target.env" 2>/dev/null)
        if [[ -n "$has_ip" ]]; then
          wrap=$(awk '/^FRONTIER_WRAP_CLAUDE=/{sub(/^[^=]*=/, ""); gsub(/["'\''[:space:]]/, ""); w=tolower($0)} END{print w}' "$HOME/.frontier/target.env" 2>/dev/null)
          [[ -z "$wrap" ]] && wrap="1"
        fi
      fi
      if [[ -n "$has_ip" ]]; then
        if [[ "$wrap" == "0" || "$wrap" == "off" || "$wrap" == "false" || "$wrap" == "no" ]]; then
          echo "Frontier is paused. Run 'frontier on' to resume, or 'FRONTIER_LOCAL=1 claude' to run locally." >&2
          return 77
        fi
        if [[ ! -x "$HOME/.frontier/bin/frontier-shell" ]]; then
          echo "Frontier is not connected yet. Run: frontier connect <vps_ip> (or FRONTIER_LOCAL=1 claude)" >&2
          return 1
        fi
        "$HOME/.frontier/bin/frontier-shell" --claude "$@"
        return $?
      fi
      if declare -F __frontier_orig_claude >/dev/null 2>&1; then
        __frontier_orig_claude "$@"
      else
        command claude "$@"
      fi
    }
    ;;
esac
