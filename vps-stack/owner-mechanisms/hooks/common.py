"""Общее для хуков владельца: журнал его слов, ключ проекта, разбор хода по журналу сессии.

Хуки никогда не должны ломать сессию: любая ошибка внутри — тихий выход с кодом 0.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import sys

BASE = os.environ.get('OWNER_WORDS_DIR') or os.path.expanduser('~/.claude/owner-words')
MECH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TAIL_BYTES = 4 * 1024 * 1024
MARKERS = ('CLAUDE.md', '.git', 'GOAL.md')
SHALLOW = {os.path.expanduser(p) for p in ('~', '~/Desktop', '~/Downloads', '~/Documents')} | {'/'}

WRITE_TOOLS = {'Write', 'Edit', 'MultiEdit', 'NotebookEdit'}
VISUAL = re.compile(r'\.(html?|css|scss|tsx|jsx|vue|svelte|astro|svg|png|jpe?g|webp|gif|pptx|key|docx|pdf|mp4|mov|webm)$', re.I)
JOURNAL = re.compile(r'(^|/)(FEEDBACK|DECISIONS|REPORT|MEMORY|CHANGELOG)[\w.-]*\.md$|\.(log|jsonl)$', re.I)
TEMP = re.compile(r'^(/private)?/tmp/|^(/private)?/var/folders/|/scratchpad/|/\.claude/jobs/[^/]+/tmp/')
HEREDOC = re.compile(r"<<-?\s*['\"]?(\w+)['\"]?[^\n]*\n.*?\n\s*\1\s*(?=\n|$)", re.S)
DEVNULL = re.compile(r'\d?>{1,2}\s*/dev/null|\d?>&\d')
# запись командой: перенаправление в файл (перед «>» пробел или начало, после — не «=», «&», «>»), sed -i, cp, mv, tee, запись из python
REDIR = re.compile(r'(?:^|[\s;&|(])\d?>{1,2}\s*(?![&=>])([\'"]?)([^\s;&|<>\'"]+)\1')
SHELL_WRITE = re.compile(r'\bsed\s+-i\b|\bcp\s|\bmv\s|\btee\s|write_text\(|write_bytes\(|open\([^)]*[\'"][wa]b?[\'"]')
BUILD = re.compile(r'\b(npm|pnpm|yarn)\s+(run\s+)?build\b|\bastro\s+build\b|\bvite\s+build\b')
QUOTED_PATH = re.compile(r'[\'"]([^\'"\s]+\.[A-Za-z0-9]{1,5})[\'"]')
LAST_ARG = re.compile(r'\b(?:cp|mv|tee)\s+(?:-\w+\s+)*(?:\S+\s+)*?(\S+)\s*(?:$|[;&|\n])')
SED_FILES = re.compile(r'\bsed\s+-i\S*\s+(?:\'\'\s+)?(?:-e\s+)?(?:\'[^\']*\'|"[^"]*"|\S+)((?:\s+[^\s;&|]+)+)')
RENDER = re.compile(r'screenshot|playwright|puppeteer|chrom(e|ium)|render|qlmanage|wkhtmlto|capture|sips\b|ffmpeg|cc-visual-inspect|cc-e2e-audit|odiff\b|typst\b', re.I)
CHECK = re.compile(r'\b(test|pytest|vitest|jest|curl|check|lint|tsc|diff|cmp|shasum|cat|head|tail|less|grep|rg|wc|ffprobe|lighthouse)\b|\bsed\s+-n\b', re.I)

# секреты, которые владелец бывает присылает: в журнал слов и в контекст они не попадают
SECRETS = [
    re.compile(r'sk-ant-[A-Za-z0-9_\-]{10,}|\bsk-[A-Za-z0-9_\-]{20,}|\bgh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}'),
    re.compile(r'\bxox[abprs]-[A-Za-z0-9\-]{10,}|\b\d{8,10}:[A-Za-z0-9_\-]{30,}|\bAKIA[0-9A-Z]{16}\b'),
    re.compile(r'eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}'),
    re.compile(r'(?<![A-Za-z0-9])(?=[A-Za-z0-9+_\-]*\d)(?=[A-Za-z0-9+_\-]*[A-Za-z])[A-Za-z0-9+_\-]{24,}={0,2}'),
    re.compile(r'(?<![A-Za-z0-9_\-./%=?&])(?=(?:[^0-9\s]*\d){3})(?=[^\s]*[a-z])(?=[^\s]*[A-Z])[A-Za-z0-9_\-]{16,23}(?![A-Za-z0-9_\-./%=&])'),
]
KV = re.compile(r'(?i)\b(парол[ьяеи]\w*|password|passwd|pwd|token|токен\w*|api[_\- ]?key|secret|секрет\w*|логин\w*|login|ключ\w*)(\s*[:=]?\s+|\s*[:=]\s*)(?!\[)([A-Za-z0-9!@#$%^&*_\-+=./]{3,})')
URI_CRED = re.compile(r'(?i)\b([a-z][a-z0-9+.\-]*://)[^\s/@]+@')


def mask(s):
    for rx in SECRETS:
        s = rx.sub('[секрет скрыт]', s)
    s = KV.sub(lambda m: m.group(1) + m.group(2) + '[секрет скрыт]', s)
    return URI_CRED.sub(lambda m: m.group(1) + '[секрет скрыт]@', s)


def read_input():
    try:
        return json.load(sys.stdin)
    except Exception:
        return {}


def emit(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False))


def now():
    return dt.datetime.now().strftime('%Y-%m-%d %H:%M')


def has_marker(p):
    return any(os.path.exists(os.path.join(p, m)) for m in MARKERS)


def project_root(cwd):
    """Корень проекта: ближайшая папка вверх с CLAUDE.md, .git или GOAL.md; иначе сама папка."""
    p = os.path.realpath(cwd or os.getcwd())
    cur = p
    while cur not in SHALLOW:
        if has_marker(cur):
            return cur
        cur = os.path.dirname(cur)
    return p


def append(path, rec):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'a', encoding='utf-8') as f:
        f.write(json.dumps(rec, ensure_ascii=False) + '\n')


def tail_lines(path, limit=TAIL_BYTES):
    try:
        with open(path, 'rb') as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - limit))
            data = f.read().decode('utf-8', 'replace')
    except OSError:
        return []
    lines = data.split('\n')
    return lines[1:] if size > limit else lines


def store(kind, project):
    """Свой файл у каждого проекта: имя папки и короткий хеш полного пути. kind — projects (слова) или orders (повторённое)."""
    name = re.sub(r'[^\w.-]+', '_', os.path.basename(project))[:40] or 'root'
    return os.path.join(BASE, kind, f'{name}-{hashlib.sha1(project.encode()).hexdigest()[:10]}.jsonl')


def words_file(project):
    return store('projects', project)


def read_jsonl(path, limit=512 * 1024):
    out = []
    for l in tail_lines(path, limit):
        try:
            out.append(json.loads(l))
        except Exception:
            pass
    return out


def related(kind, root, n):
    """Последние n записей по проекту и связанным папкам: вложенным и родительским с меткой проекта
    (домашняя папка, Desktop, Downloads не в счёт). home/site видит сказанное в home, и наоборот."""
    d = os.path.join(BASE, kind)
    rows = []
    for f in (os.listdir(d) if os.path.isdir(d) else []):
        path = os.path.join(d, f)
        try:
            with open(path, encoding='utf-8') as fh:
                p = json.loads(fh.readline()).get('project') or ''
        except Exception:
            continue
        near = p == root or (root not in SHALLOW and p not in SHALLOW and (
            p.startswith(root + os.sep) or (root.startswith(p + os.sep) and has_marker(p))))
        if near:
            rows += read_jsonl(path)
    rows.sort(key=lambda w: w.get('ts', ''))
    return rows[-n:]


def related_words(root, n):
    return related('projects', root, n)


TG = 'Сообщение владельца из Telegram:'


def tg_words(text):
    """Слова владельца из пересылки архитектора: всё после метки до «Архитектор от себя» или конца, без внешних ёлочек."""
    out = []
    for part in (text or '').split(TG)[1:]:
        rest = part.strip()
        end = rest.find('\n\nАрхитектор')
        rest = (rest if end < 0 else rest[:end]).strip()
        rest = rest.split('</cross-session-message>')[0].strip()
        if rest.startswith('«') and rest.endswith('»'):
            rest = rest[1:-1]
        if rest.strip():
            out.append(rest.strip())
    return out


def log_word(project, session, channel, text, ts=None, kind='projects'):
    """Записать слова владельца в журнал проекта: секреты скрыты, повтор того же текста не пишется."""
    text = mask(text.strip())
    if not text:
        return None
    path = store(kind, project)
    if any(w.get('text') == text for w in read_jsonl(path, 256 * 1024)[-300:]):
        return None
    rec = {'ts': ts or now(), 'project': project, 'session': session, 'channel': channel, 'text': text}
    append(path, rec)
    return rec


def strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from strings(v)


def human_text(d, sidechain_ok=False):
    """Текст человеческой реплики в записи журнала, иначе None."""
    if d.get('type') != 'user' or d.get('isCompactSummary') or d.get('isMeta'):
        return None
    if d.get('isSidechain') and not sidechain_ok:
        return None
    c = (d.get('message') or {}).get('content')
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        if any(isinstance(x, dict) and x.get('type') == 'tool_result' for x in c):
            return None
        t = ' '.join(x.get('text', '') for x in c if isinstance(x, dict) and x.get('type') == 'text')
        return t or None
    return None


def turn_records(path, sidechain_ok=False):
    """Записи хода после последней человеческой реплики и метка этой реплики."""
    recs = []
    for l in tail_lines(path):
        try:
            recs.append(json.loads(l))
        except Exception:
            pass
    for i in range(len(recs) - 1, -1, -1):
        if human_text(recs[i], sidechain_ok) is not None:
            return recs[i + 1:], recs[i].get('uuid') or recs[i].get('timestamp') or str(i)
    return recs, ''


def last_turn(path, sidechain_ok=False):
    return events(turn_records(path, sidechain_ok)[0], sidechain_ok)


def shell_targets(cmd):
    """Пути, которые команда оболочки записывает, если их видно; '' — пишет, но куда, не понять."""
    raw = DEVNULL.sub(' ', cmd)
    outer = HEREDOC.sub(' ', raw)
    paths = [m.group(2) for m in REDIR.finditer(outer)]
    paths += [m.group(1) for m in LAST_ARG.finditer(outer)]
    for m in SED_FILES.finditer(outer):
        paths += [p for p in m.group(1).split() if '.' in p]
    writes = bool(paths) or bool(SHELL_WRITE.search(raw))
    if writes and re.search(r'write_text|write_bytes|open\(', raw):
        paths += [p for p in QUOTED_PATH.findall(raw) if VISUAL.search(p) or JOURNAL.search(p)]
    if BUILD.search(outer):
        paths.append('сборка сайта.html')
    paths = [p.strip('\'"') for p in paths if p and not p.startswith('-')]
    if not writes and not BUILD.search(outer):
        return []
    keep = []
    for p in paths:
        if JOURNAL.search(p):
            continue  # дописать журнал — не правка результата
        if TEMP.search(p) and not VISUAL.search(p):
            continue  # служебные данные во временной папке
        keep.append(p)
    if not paths and writes:
        return ['']
    return keep


def events(recs, sidechain_ok=False):
    """('mod', путь) — правка ('' — путь неизвестен), ('render',) — снят снимок, ('img',) — модель увидела картинку,
    ('read', путь) — перечитала файл, ('check',) — запуск проверки или чтение командой."""
    ev, ids = [], {}
    for d in recs:
        if d.get('isSidechain') and not sidechain_ok:
            continue
        c = (d.get('message') or {}).get('content')
        if not isinstance(c, list):
            continue
        if d.get('type') == 'assistant':
            for x in c:
                if not isinstance(x, dict) or x.get('type') != 'tool_use':
                    continue
                name = x.get('name', '')
                i = x.get('input') or {}
                fp = i.get('file_path') or i.get('notebook_path') or ''
                start = len(ev)
                if name in WRITE_TOOLS:
                    if not JOURNAL.search(fp):
                        ev.append(('mod', fp))
                elif name == 'Bash':
                    cmd = i.get('command', '')
                    for p in shell_targets(cmd):
                        ev.append(('mod', p))
                    outer = HEREDOC.sub(' ', DEVNULL.sub(' ', cmd))
                    if RENDER.search(outer):
                        ev.append(('render', ''))
                    if CHECK.search(outer.split('>')[-1]):
                        ev.append(('check', ''))
                elif name == 'Read':
                    ev.append(('read', fp))
                elif 'screenshot' in name.lower() or name.endswith('__computer'):
                    ev.append(('render', ''))
                elif name == 'WebFetch' or 'get_page_text' in name or 'read_page' in name or 'snapshot' in name:
                    ev.append(('check', ''))
                if len(ev) > start:
                    ids[x.get('id')] = list(range(start, len(ev)))
        elif d.get('type') == 'user':
            for x in c:
                if isinstance(x, dict) and x.get('type') == 'tool_result':
                    if x.get('is_error') and x.get('tool_use_id') in ids:
                        for k in ids[x['tool_use_id']]:
                            if ev[k][0] == 'mod':
                                ev[k] = ('failed', ev[k][1])  # отказ или ошибка — файл не изменён
                    cc = x.get('content')
                    if isinstance(cc, list) and any(isinstance(y, dict) and y.get('type') == 'image' for y in cc):
                        ev.append(('img', ''))
    return ev
