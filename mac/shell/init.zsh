# managed-by: frontier
# Interactive Zsh integration for Frontier (sourced from ~/.zshrc).
# Keeps /usr/bin/cc untouched for compilers/builds while making `claude` and `cc` native in interactive shells.

case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) export PATH="$HOME/.local/bin:$PATH" ;;
esac

if [[ -d "$HOME/.frontier/completions" ]]; then
  fpath=("$HOME/.frontier/completions" $fpath)
  if (( $+functions[compdef] )); then
    autoload -Uz _frontier && compdef _frontier frontier
  fi
fi

if [[ -o interactive ]]; then
  cc() {
    "$HOME/.frontier/bin/frontier-shell" "$@"
  }

  # Compose cleanly with any pre-existing claude() shell wrapper (e.g. local architect claude-wrap.zsh)
  if (( $+functions[claude] )) && (( ! $+functions[_frontier_orig_claude] )); then
    functions -c claude _frontier_orig_claude
  fi

  claude() {
    if [[ "${FRONTIER_LOCAL:-0}" == "1" ]]; then
      if (( $+functions[_frontier_orig_claude] )); then
        _frontier_orig_claude "$@"
      else
        command claude "$@"
      fi
      return $?
    fi
    local wrap="0"
    if [[ -r "$HOME/.frontier/target.env" ]]; then
      wrap=$(awk -F= '/^FRONTIER_WRAP_CLAUDE=/{v=$2; gsub(/["'\''[:space:]]/, "", v); print v; exit}' "$HOME/.frontier/target.env" 2>/dev/null)
    fi
    if [[ "$wrap" == "1" || "$wrap" == "on" || "$wrap" == "true" ]]; then
      "$HOME/.frontier/bin/frontier-shell" --claude "$@"
      return $?
    fi
    if (( $+functions[_frontier_orig_claude] )); then
      _frontier_orig_claude "$@"
    else
      command claude "$@"
    fi
  }
fi
