#!/bin/zsh
# Ставит механизмы владельца для всех сессий Claude Code на этом Mac. Запускать только по слову владельца.
# Что делает: копия настроек → механизмы в ~/.claude/owner-mechanisms → пять хуков в ~/.claude/settings.json
# → история его слов из корпуса в ~/.claude/owner-words. Убрать: zsh uninstall.sh
set -e
SRC="${0:A:h}"; DST="$HOME/.claude/owner-mechanisms"; S="$HOME/.claude/settings.json"
stamp=$(date +%Y%m%d-%H%M%S)
cp -p "$S" "$S.bak-owner-$stamp"
mkdir -p "$DST"
rsync -a --delete "$SRC/hooks/" "$DST/hooks/"
cp -p "$SRC/core-brief.md" "$SRC/signals.json" "$DST/"
python3 -I "$SRC/tools/merge_settings.py" add "$S" "$DST"
python3 -I "$SRC/tools/seed_from_corpus.py" "$SRC/../corpus/owner-messages.jsonl"
python3 -I -c "import json,sys; json.load(open(sys.argv[1]))" "$S"
echo "Установлено. Копия прежних настроек: $S.bak-owner-$stamp"
