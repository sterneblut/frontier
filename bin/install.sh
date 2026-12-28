#!/bin/sh
# Frontier: one-command install on macOS or Linux.
#   curl -fsSL https://raw.githubusercontent.com/sterneblut/frontier/main/bin/install.sh | sh -s -- 203.0.113.10
#   sh bin/install.sh 203.0.113.10
# Puts Frontier in ~/.frontier/app, preserves existing state in ~/.frontier/, wires shell
# integration without touching /usr/bin/cc, and connects your server.
# The whole body lives in main(), so a truncated download runs nothing.
set -eu

main() {
  REPO_URL="${FRONTIER_REPO_URL:-https://github.com/sterneblut/frontier.git}"
  SOURCE_DIR="${FRONTIER_INSTALL_SOURCE_DIR:-}"
  DIR="$HOME/.frontier"
  APP="$DIR/app"
  NO_SHELL_RC=0
  CLIENT_ONLY=0
  DRY_RUN=0
  CONNECT_ARGS=""

  # Parse installer flags before passing remaining args through to `frontier connect`
  while [ $# -gt 0 ]; do
    case "$1" in
      --no-shell-rc)
        NO_SHELL_RC=1
        shift
        ;;
      --client-only)
        CLIENT_ONLY=1
        shift
        ;;
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      --help|-h)
        printf 'Usage: install.sh [--no-shell-rc] [--client-only] [--dry-run] [vps_ip] [frontier connect options...]\n'
        return 0
        ;;
      *)
        break
        ;;
    esac
  done

  OS="$(uname -s)"
  case "$OS" in
    Darwin|Linux) ;;
    *) die "Unsupported operating system: $OS (macOS or Linux required)" ;;
  esac

  if [ "$DRY_RUN" -eq 1 ]; then
    if [ "$CLIENT_ONLY" -eq 1 ] && [ "$OS" = "Linux" ]; then
      if [ -f "$(dirname "$0")/../linux/setup-linux-client.sh" ]; then
        LOCAL_REPO="$(cd "$(dirname "$0")/.." && pwd)"
        if [ "$NO_SHELL_RC" -eq 1 ]; then
          "$LOCAL_REPO/linux/setup-linux-client.sh" --dry-run --no-shell-rc "$@"
        else
          "$LOCAL_REPO/linux/setup-linux-client.sh" --dry-run "$@"
        fi
        return 0
      fi
    fi
    printf 'DRY_RUN_OK (would stage %s, wire %s, no files modified)\n' "$APP" "$HOME/.local/bin/frontier"
    return 0
  fi

  mkdir -p "$DIR" "$HOME/.local/bin"
  chmod 700 "$DIR"

  # 1. Stage runtime copy in ~/.frontier/app (atomic swap preserving state in ~/.frontier/)
  SOURCE_GIT_REPO=""
  if [ -n "$SOURCE_DIR" ]; then
    [ -d "$SOURCE_DIR" ] || die "Install source directory not found: $SOURCE_DIR"
    [ -d "$SOURCE_DIR/.git" ] && SOURCE_GIT_REPO="$SOURCE_DIR"
    stage_from_dir "$SOURCE_DIR" "$APP"
  elif [ -f "$(dirname "$0")/frontier" ] && [ -f "$(dirname "$0")/../iac/bootstrap-vps.sh" ]; then
    LOCAL_REPO="$(cd "$(dirname "$0")/.." && pwd)"
    [ -d "$LOCAL_REPO/.git" ] && SOURCE_GIT_REPO="$LOCAL_REPO"
    stage_from_dir "$LOCAL_REPO" "$APP"
  else
    command -v git >/dev/null 2>&1 || die "git is required to download Frontier"
    if [ -d "$APP/.git" ]; then
      git -C "$APP" pull --ff-only -q || die "Could not update $APP (local changes present)"
    else
      tmp_clone="$(mktemp -d "$DIR/.app-clone.XXXXXX")"
      trap 'rm -rf "$tmp_clone"' EXIT
      git clone --depth 1 -q "$REPO_URL" "$tmp_clone" || die "Failed to clone $REPO_URL"
      rm -rf "$DIR/app.old"
      [ -d "$APP" ] && mv "$APP" "$DIR/app.old"
      mv "$tmp_clone" "$APP"
      rm -rf "$DIR/app.old"
      trap - EXIT
    fi
  fi

  chmod +x "$APP/bin/frontier" "$APP/bin/install.sh" "$APP"/mac/bin/* "$APP"/iac/*.sh "$APP"/mac/setup-mac.sh "$APP"/linux/setup-linux-client.sh 2>/dev/null || true
  ln -sf "$APP/bin/frontier" "$HOME/.local/bin/frontier"

  # Install shell init files and wire ~/.zshrc / ~/.bashrc cleanly (never overrides /usr/bin/cc)
  mkdir -p "$DIR/shell" "$DIR/completions"
  cp "$APP/mac/shell/init.zsh" "$DIR/shell/init.zsh"
  cp "$APP/mac/shell/init.bash" "$DIR/shell/init.bash"
  chmod 644 "$DIR/shell/init.zsh" "$DIR/shell/init.bash"
  "$APP/bin/frontier" completion zsh > "$DIR/completions/_frontier" 2>/dev/null || true
  "$APP/bin/frontier" completion bash > "$DIR/completions/frontier.bash" 2>/dev/null || true

  if [ "$NO_SHELL_RC" -eq 0 ]; then
    wire_shell_rc "$HOME/.zshrc" "$DIR/shell/init.zsh"
    wire_shell_rc "$HOME/.bashrc" "$DIR/shell/init.bash"
    case "${SHELL:-}" in
      */fish)
        printf 'Note (fish shell): run `fish_add_path %s` to put `frontier` on your PATH.\n' "$HOME/.local/bin"
        ;;
    esac
  fi

  # Remove any legacy Frontier ~/.local/bin/cc symlink so /usr/bin/cc stays the C compiler
  if [ -L "$HOME/.local/bin/cc" ]; then
    target="$(readlink "$HOME/.local/bin/cc" 2>/dev/null || true)"
    case "$target" in
      *frontier*|*mac/bin/cc) rm -f "$HOME/.local/bin/cc" ;;
    esac
  fi

  if [ "$CLIENT_ONLY" -eq 1 ]; then
    if [ "$OS" = "Darwin" ]; then
      if [ "$NO_SHELL_RC" -eq 1 ]; then
        FRONTIER_SOURCE_GIT_REPO="$SOURCE_GIT_REPO" "$APP/mac/setup-mac.sh" --no-shell-rc "$@"
      else
        FRONTIER_SOURCE_GIT_REPO="$SOURCE_GIT_REPO" "$APP/mac/setup-mac.sh" "$@"
      fi
    else
      if [ "$NO_SHELL_RC" -eq 1 ]; then
        FRONTIER_SOURCE_GIT_REPO="$SOURCE_GIT_REPO" "$APP/linux/setup-linux-client.sh" --no-shell-rc "$@"
      else
        FRONTIER_SOURCE_GIT_REPO="$SOURCE_GIT_REPO" "$APP/linux/setup-linux-client.sh" "$@"
      fi
    fi
    return 0
  fi

  # Chain straight into `frontier connect` when an IP was supplied or a TTY is attached
  if [ $# -gt 0 ]; then
    CONNECT_ARGS="yes"
  elif [ -r /dev/tty ] && (: </dev/tty) 2>/dev/null; then
    CONNECT_ARGS="tty"
  fi

  if [ "$CONNECT_ARGS" = "yes" ]; then
    if [ -r /dev/tty ] && (: </dev/tty) 2>/dev/null && [ ! -t 0 ]; then
      FRONTIER_SOURCE_GIT_REPO="$SOURCE_GIT_REPO" FRONTIER_NO_SHELL_RC="$NO_SHELL_RC" "$APP/bin/frontier" connect "$@" </dev/tty
    else
      FRONTIER_SOURCE_GIT_REPO="$SOURCE_GIT_REPO" FRONTIER_NO_SHELL_RC="$NO_SHELL_RC" "$APP/bin/frontier" connect "$@"
    fi
  elif [ "$CONNECT_ARGS" = "tty" ]; then
    FRONTIER_SOURCE_GIT_REPO="$SOURCE_GIT_REPO" FRONTIER_NO_SHELL_RC="$NO_SHELL_RC" "$APP/bin/frontier" connect </dev/tty
  else
    printf 'Frontier installed to %s. Run: frontier connect <vps_ip>\n' "$APP"
  fi
}

stage_from_dir() {
  src="$1"
  dst="$2"
  parent="$(dirname "$dst")"
  tmp_dir="$(mktemp -d "$parent/.app-stage.XXXXXX")"
  trap 'rm -rf "$tmp_dir"' EXIT
  if command -v rsync >/dev/null 2>&1; then
    rsync -a --delete \
      --exclude '.git' --exclude 'node_modules' --exclude '__pycache__' --exclude '*.pyc' \
      --exclude '.DS_Store' --exclude 'mac/bin/cc-pasteboard' \
      "$src/" "$tmp_dir/"
  else
    (cd "$src" && tar -cf - --exclude='.git' --exclude='node_modules' --exclude='__pycache__' .) | (cd "$tmp_dir" && tar -xf -)
  fi
  rm -rf "$parent/app.old"
  [ -d "$dst" ] && mv "$dst" "$parent/app.old"
  mv "$tmp_dir" "$dst"
  rm -rf "$parent/app.old"
  trap - EXIT
}

wire_shell_rc() {
  rc_file="$1"
  init_file="$2"
  marker_start="# >>> frontier >>>"
  marker_end="# <<< frontier <<<"
  if [ -f "$rc_file" ] && grep -Fq "$marker_start" "$rc_file" 2>/dev/null; then
    return 0
  fi
  # On a clean machine without ~/.zshrc or ~/.bashrc yet, create only for the active/matching shell
  if [ ! -f "$rc_file" ]; then
    case "$(basename "$rc_file"):${SHELL:-}" in
      .zshrc:*zsh*|.bashrc:*bash*) : ;;
      .zshrc:*) [ "$(uname -s)" = "Darwin" ] || return 0 ;;
      .bashrc:*) [ "$(uname -s)" = "Linux" ] || return 0 ;;
    esac
  fi
  {
    printf '\n%s\n' "$marker_start"
    printf '[ -r "%s" ] && . "%s"\n' "$init_file" "$init_file"
    printf '%s\n' "$marker_end"
  } >> "$rc_file"
}

die() {
  printf 'frontier install: %s\n' "$1" >&2
  exit 1
}

main "$@"
