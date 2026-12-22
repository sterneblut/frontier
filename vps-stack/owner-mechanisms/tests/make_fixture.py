#!/usr/bin/env python3
"""Вырезать из настоящего журнала один ход (от реплики человека до следующей) в маленькую фикстуру.
Журнал только читается. Длинные строки обрезаются, картинки заменяются заглушкой с тем же типом, секреты вычищаются.
Запуск: python3 -I make_fixture.py <журнал.jsonl> <время начала хода ISO> <время следующей реплики ISO> <выход.jsonl>
"""
import json, re, sys

SECRET = re.compile(r'(?i)(sk-ant-[\w-]+|ghp_\w+|xox[bp]-[\w-]+|(token|password|passwd|secret|api[_-]?key)\s*[:=]\s*\S+)')


def shrink(x):
    if isinstance(x, str):
        x = SECRET.sub('[секрет удалён]', x)
        return x if len(x) <= 400 else x[:400] + '…'
    if isinstance(x, list):
        return [shrink(v) for v in x]
    if isinstance(x, dict):
        if x.get('type') == 'image':
            return {'type': 'image', 'source': {'type': 'base64', 'media_type': 'image/png', 'data': '…'}}
        return {k: (SECRET.sub('[секрет удалён]', v) if k in ('command', 'file_path') and isinstance(v, str) else shrink(v))
                for k, v in x.items()}  # команды и пути целиком: по ним хук видит правки и снимки
    return x


src, t0, t1, out = sys.argv[1:5]
keep = []
for line in open(src, encoding='utf-8'):
    try:
        d = json.loads(line)
    except Exception:
        continue
    ts = d.get('timestamp') or ''
    if d.get('type') not in ('user', 'assistant') or not ts or ts < t0 or ts >= t1:
        continue
    keep.append({k: shrink(d[k]) for k in ('type', 'timestamp', 'isSidechain', 'isCompactSummary', 'isMeta', 'message') if k in d})
open(out, 'w', encoding='utf-8').write(''.join(json.dumps(r, ensure_ascii=False) + '\n' for r in keep))
print(len(keep), 'записей →', out)
