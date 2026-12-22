#!/bin/zsh
# Убирает хуки владельца из ~/.claude/settings.json; остальные настройки и чужие хуки не трогает.
# Журнал его слов (~/.claude/owner-words) не удаляется: это его данные.
set -e
S="$HOME/.claude/settings.json"
cp -p "$S" "$S.bak-owner-uninstall-$(date +%Y%m%d-%H%M%S)"
python3 -I "${0:A:h}/tools/merge_settings.py" remove "$S"
echo "Хуки убраны. Механизмы остались в ~/.claude/owner-mechanisms, слова — в ~/.claude/owner-words."
