#!/usr/bin/env python3
"""Добавить или убрать хуки владельца в settings.json, не трогая остальные настройки и чужие хуки.
Свои записи узнаёт по пути `owner-mechanisms/hooks/` в команде. Повторный запуск ничего не дублирует.
Запуск: python3 -I merge_settings.py add|remove <settings.json> [папка механизмов]
"""
import json
import sys

EVENTS = {
    'SessionStart': 'session_memory.py',
    'SubagentStart': 'session_memory.py',
    'UserPromptSubmit': 'owner_prompt.py',
    'Stop': 'stop_gate.py',
    'SubagentStop': 'stop_gate.py',
}
MARK = 'owner-mechanisms/hooks/'


def ours(group):
    return any(MARK in (h.get('command') or '') for h in group.get('hooks', []))


def main():
    action, path = sys.argv[1], sys.argv[2]
    with open(path, encoding='utf-8') as f:
        cfg = json.load(f)
    hooks = cfg.setdefault('hooks', {})
    for event in EVENTS:
        hooks[event] = [g for g in hooks.get(event, []) if not ours(g)]
    if action == 'add':
        dst = sys.argv[3].rstrip('/')
        for event, script in EVENTS.items():
            hooks[event].append({'hooks': [{'type': 'command', 'command': f"python3 -I '{dst}/hooks/{script}'", 'timeout': 30}]})
    for event in list(EVENTS):
        if not hooks[event]:
            del hooks[event]
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
        f.write('\n')
    print(action, 'ок:', ', '.join(f'{e} {len(hooks.get(e, []))}' for e in EVENTS))


if __name__ == '__main__':
    main()
