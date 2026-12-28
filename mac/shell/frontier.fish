# managed-by: frontier
# Fish integration for Frontier (installed to ~/.frontier/shell/init.fish).
# Keeps /usr/bin/cc untouched for compilers/builds while routing interactive `claude` via Frontier.

if not contains -- "$HOME/.local/bin" $PATH
    set -gx PATH "$HOME/.local/bin" $PATH
end

if test -d "$HOME/.frontier/bin"
    set -l _frontier_new_path "$HOME/.frontier/bin"
    for _p in $PATH
        if test "$_p" != "$HOME/.frontier/bin"
            set _frontier_new_path $_frontier_new_path "$_p"
        end
    end
    set -gx PATH $_frontier_new_path
end

if status is-interactive
    function cc --description 'Open Frontier remote shell'
        if not test -x "$HOME/.frontier/bin/frontier-shell"
            echo "Frontier is not connected yet. Run: frontier connect <vps_ip>" >&2
            return 1
        end
        "$HOME/.frontier/bin/frontier-shell" $argv
    end

    function claude --description 'Run Claude Code via Frontier'
        if test "$FRONTIER_LOCAL" = "1"
            set -l _clean_path
            for _p in $PATH
                if test "$_p" != "$HOME/.frontier/bin"
                    set _clean_path $_clean_path "$_p"
                end
            end
            env PATH=(string join ":" $_clean_path) claude $argv
            return $status
        end

        set -l _has_ip ""
        set -l _raw_wrap ""
        set -l _target_env "$HOME/.frontier/target.env"
        if test -r "$_target_env"
            while read -l _line
                if string match -qr '^CC_EXPECTED_IPV4=' -- "$_line"
                    set _has_ip (string replace -r '^CC_EXPECTED_IPV4=' '' -- "$_line" | string replace -ra '["\'[:space:]]' '')
                else if string match -qr '^FRONTIER_WRAP_CLAUDE=' -- "$_line"
                    set _raw_wrap (string replace -r '^FRONTIER_WRAP_CLAUDE=' '' -- "$_line" | string replace -ra '["\'[:space:]]' '' | string lower)
                end
            end < "$_target_env"
        end

        if test -n "$_has_ip"
            switch "$_raw_wrap"
                case 0 off false no
                    echo "Frontier is paused. Run 'frontier on' to resume, or 'FRONTIER_LOCAL=1 claude' to run locally." >&2
                    return 77
                case '*'
                    if not test -x "$HOME/.frontier/bin/frontier-shell"
                        echo "Frontier is not connected yet. Run: frontier connect <vps_ip> (or FRONTIER_LOCAL=1 claude)" >&2
                        return 1
                    end
                    "$HOME/.frontier/bin/frontier-shell" --claude $argv
                    return $status
            end
        end

        set -l _clean_path
        for _p in $PATH
            if test "$_p" != "$HOME/.frontier/bin"
                set _clean_path $_clean_path "$_p"
            end
        end
        env PATH=(string join ":" $_clean_path) claude $argv
    end
end
