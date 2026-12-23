# managed-by: frontier
# Interactive Bash integration for Frontier (sourced from ~/.bashrc).
# Keeps /usr/bin/cc untouched for compilers/builds while making `claude` and `cc` native in interactive shells.

case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) export PATH="$HOME/.local/bin:$PATH" ;;
esac

if [[ -r "$HOME/.frontier/completions/frontier.bash" ]]; then
  # shellcheck disable=SC1091
  . "$HOME/.frontier/completions/frontier.bash"
fi

case "$-" in
  *i*)
    cc() {
      "$HOME/.frontier/bin/frontier-shell" "$@"
    }

    claude() {
      if [[ "${FRONTIER_LOCAL:-0}" == "1" ]]; then
        command claude "$@"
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
      command claude "$@"
    }
    ;;
esac
