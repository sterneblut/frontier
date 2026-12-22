#!/usr/bin/env python3
"""SessionStart (старт, продолжение, сжатие, /clear) и SubagentStart: вернуть в контекст ядро подхода,
то, что владелец уже повторял (действует всегда), и его последние слова по проекту — дословно, а не пересказом.

П6: помнить механизмом, а не обещанием. Слова теряются при сжатии, в новой сессии и в пересказе
субагенту; этот хук возвращает их каждый раз, не спрашивая модель.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common as C  # noqa: E402

LIMITS = {'SessionStart': (20, 350, 12), 'SubagentStart': (8, 300, 12)}  # последних слов, знаков на слово, повторённых


def quote(w, size, with_time=True):
    t = ' '.join((w.get('text') or '').split())
    t = t if len(t) <= size else t[:size].rstrip() + ' …'
    d = w.get('ts', '')
    when = f'{d[8:10]}.{d[5:7]} {d[11:16]}' if with_time else f'{d[8:10]}.{d[5:7]}'
    return f'- {when.strip()} · «{t}»'


def build(inp):
    event = inp.get('hook_event_name') or 'SessionStart'
    n, size, k = LIMITS.get(event, LIMITS['SessionStart'])
    proj = C.project_root(inp.get('cwd'))
    words = C.related_words(proj, n)
    orders, seen = [], set()
    for w in reversed(C.related('orders', proj, 200)):
        key = ' '.join(w.get('text', '').replace('❯', ' ').split())[:120]
        if key and key not in seen:
            seen.add(key)
            orders.append(w)
        if len(orders) >= k:
            break
    try:
        with open(os.path.join(C.MECH, 'core-brief.md'), encoding='utf-8') as f:
            brief = f.read().strip()
    except OSError:
        brief = ''
    head = {
        'compact': 'Контекст только что сжат. Сводка — пересказ. Ниже оригинал: при расхождении верь ему.',
        'resume': 'Сессия продолжена. Прежде чем продолжать, перечитай слова владельца ниже.',
        'clear': 'Контекст очищен. Ниже то, что нельзя потерять.',
    }.get(inp.get('source') or '', 'Начало работы. Ниже то, что владелец уже говорил, — не заставляй его повторять.')
    if event == 'SubagentStart':
        head = ('Ты субагент. Ниже слова владельца дословно — это контекст, а не новое поручение: '
                'делай свою задачу, но не противоречь им и не подменяй их пересказом. '
                'Чего не проверил сам — так и пиши: «не проверено».')
    parts = [head, brief]
    if orders:
        parts.append('Что владелец уже был вынужден повторять в этом проекте — его словами. Не наступай на это снова:')
        parts.append('\n'.join(quote(w, 300, with_time=False) for w in sorted(orders, key=lambda w: w.get('ts', ''))))
    if words:
        parts.append(f'Последние слова владельца по этому проекту ({os.path.basename(proj)}) и связанным папкам, дословно, новые внизу:')
        parts.append('\n'.join(quote(w, size) for w in words))
    return '\n\n'.join(p for p in parts if p)


def main():
    try:
        inp = C.read_input()
        ctx = build(inp)
        C.emit({'hookSpecificOutput': {'hookEventName': inp.get('hook_event_name') or 'SessionStart',
                                       'additionalContext': ctx}})
        C.append(os.path.join(C.BASE, 'sessions.jsonl'), {
            'ts': C.now(), 'event': inp.get('hook_event_name'), 'source': inp.get('source'),
            'session': (inp.get('session_id') or '')[:8], 'project': C.project_root(inp.get('cwd')), 'chars': len(ctx)})
    except Exception:
        pass


if __name__ == '__main__':
    main()
