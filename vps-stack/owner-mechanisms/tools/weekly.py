#!/usr/bin/env python3
"""Недельный замер: сколько раз владелец повторял главное и сколько раз стоп-хук не отпустил непросмотренное.
Подсчёт тот же, что для октябрьской точки отсчёта (corpus/tools/themes.py): 12 «я же писал», 13 «опять», 39 «глазами» в неделю.
Запуск: python3 -I weekly.py [недель, по умолчанию 6]
"""
import collections
import datetime as dt
import glob
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'hooks'))
import common as C  # noqa: E402

PATTERNS = {
    'я же писал': r'я же (писал|говорил|просил)|я писал|я говорил|я просил|забыл|забываешь|не помнишь|сколько раз|в который раз',
    'опять': r'\bопять\b|\bснова\b',
    'глазами': r'глазами|сам[а-я ]{0,6}(видел|смотрел|проверил)|отсмотр',
}


def week(ts):
    y, w, _ = dt.date.fromisoformat(ts[:10]).isocalendar()
    return f'{y}-W{w:02d}'


weeks = int(sys.argv[1]) if len(sys.argv) > 1 else 6
count = collections.defaultdict(collections.Counter)
for path in glob.glob(os.path.join(C.BASE, 'projects', '*.jsonl')):
    for line in open(path, encoding='utf-8'):
        try:
            w = json.loads(line)
        except Exception:
            continue
        for name, rx in PATTERNS.items():
            if re.search(rx, w.get('text', ''), re.I):
                count[week(w['ts'])][name] += 1
gates = os.path.join(C.BASE, 'gates.jsonl')
if os.path.exists(gates):
    for line in open(gates, encoding='utf-8'):
        g = json.loads(line)
        if 'look' in g.get('rules', []):
            count[week(g['ts'])]['хук: не посмотрел'] += 1
print('неделя      ' + '  '.join(f'{k:>10}' for k in [*PATTERNS, 'хук: не посмотрел']))
for wk in sorted(count)[-weeks:]:
    print(f'{wk}  ' + '  '.join(f'{count[wk][k]:>10}' for k in [*PATTERNS, 'хук: не посмотрел']))
