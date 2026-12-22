#!/usr/bin/env python3
"""Положить в журнал слов владельца его прежние реплики из корпуса (уже вычищенного от секретов) и то, что он
повторял, — как постоянные требования. Механизмы с первого дня знают, что он говорил и что уже повторял.
Повторно не заливает. Запуск: python3 -I seed_from_corpus.py <corpus/owner-messages.jsonl>
"""
import collections
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'hooks'))
import common as C  # noqa: E402
import owner_prompt as P  # noqa: E402

target = os.path.join(C.BASE, 'projects')
if os.path.isdir(target) and os.listdir(target):
    sys.exit(f'В {target} уже есть слова — не заливаю повторно.')
msgs = sorted((m for m in (json.loads(l) for l in open(sys.argv[1], encoding='utf-8')) if not m.get('note') and m.get('text', '').strip()),
              key=lambda m: m['ts'])
history = collections.defaultdict(list)
n = orders = hints = 0
for m in msgs:
    proj = C.project_root(m.get('cwd') or '')
    rec = {'ts': m['ts'], 'project': proj, 'session': m.get('session', ''), 'channel': m.get('channel', ''), 'text': C.mask(m['text']), 'id': m.get('id')}
    C.append(C.words_file(proj), rec)
    sim = P.earlier(rec['text'], history[proj][-400:])
    if P.is_order(rec['text']):
        orders += bool(C.log_word(proj, rec['session'], 'повторено', rec['text'], rec['ts'], kind='orders'))
    hints += bool(P.is_repeat(rec['text'], sim) or P.signals(rec['text']))
    history[proj].append(rec)
    n += 1
print(f'Залито {n} реплик и {orders} повторённых требований в {C.BASE}; подсказка к реплике была бы у {hints} ({100 * hints // n} %)')
