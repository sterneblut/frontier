#!/usr/bin/env python3
"""Stop и SubagentStop: не отпускать ход, пока изменённое не просмотрено, и без «готово».

П2: после последней правки результат должен быть увиден. Видимое — свежий снимок, снятый после правки, и открытый
моделью; текст — перечитан; код — запущен. П1: «готово» запрещено, готово только «принято» владельца.
П4: «проверено» без единой проверки нельзя.
Не держит по кругу: если после прошлой просьбы в ходе ничего не сделано, отпускает. Под /goal держит каждую новую
остановку, где появились новые правки (stop_hook_active для этого не годится: его ставит и оценщик цели).
Заодно в конце хода дописывает в журнал слова владельца, пришедшие не репликой, а через хуки архитектора.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common as C  # noqa: E402

GOTOVO = re.compile(r'(?<![«"„\w])готов[оаы]?(?![»"“\w])', re.I)
NOT_YET = re.compile(r'(не|ещё не|еще не|будет|будут|было|была|станет)\s+$', re.I)
NOT_DONE = re.compile(r'^\s+(к\b|продолж|помочь|взяться|ответить|начать|обсудить|показать|прислать)', re.I)
CLAIM = re.compile(r'(?<![«\w])(проверил[аи]?|проверено|работает|работают|убедил\w*|подтвержд\w*|всё сходится|все сходится)(?![»\w])', re.I)


def says_done(msg):
    for m in GOTOVO.finditer(msg):
        if NOT_YET.search(msg[max(0, m.start() - 12):m.start()]) or NOT_DONE.search(msg[m.end():m.end() + 16]):
            continue
        return True
    return False


def short(paths, n=3):
    names = [os.path.basename(p) for p in paths]
    return ', '.join(names[:n]) + (f' и ещё {len(names) - n}' if len(names) > n else '')


def judge(ev, msg, sub=False):
    """Причины не отпускать ход: [(правило, текст для Claude)]. Пусто — отпустить."""
    reasons = []
    if not sub and says_done(msg):
        reasons.append(('gotovo', 'В ответе «готово» («готов», «готовы»). Владелец это запретил: готово только его «принято». '
                                  'Напиши иначе: что сделано, как проверено, что нужно от него.'))
    last = {}
    for i, e in enumerate(ev):
        if e[0] == 'mod':
            last[e[1]] = i  # '' — правка командой, путь неизвестен

    def fresh_look(i):
        after = ev[i + 1:]
        r = next((k for k, x in enumerate(after) if x[0] == 'render'), None)
        return r is not None and any(x[0] == 'img' for x in after[r:])

    def seen(i, ok):
        return any(ok(x) for x in ev[i + 1:])

    visual = [p for p, i in last.items() if p and C.VISUAL.search(p) and not fresh_look(i)]
    if visual:
        reasons.append(('look', f'Ты изменил {short(visual)} и после этого не посмотрел на свежий снимок. '
                                'Сними заново так, как увидит владелец (страницы — iPhone и Mac), открой снимок и посмотри сам. '
                                'Старая картинка, скрипт и тест — не взгляд. Потом отвечай; чего не смотрел — пиши «не проверено».'))
    if not sub:
        other = [p for p, i in last.items() if p and not C.VISUAL.search(p)
                 and not seen(i, lambda x, p=p: x[0] in ('img', 'check') or (x[0] == 'read' and x[1] == p))]
        blind = '' in last and not seen(last[''], lambda x: x[0] in ('img', 'read', 'check'))
        if other:
            reasons.append(('look', f'Ты изменил {short(other)} и после этого не посмотрел на результат. '
                                    'Перечитай изменённое целиком или запусти и посмотри вывод. Потом отвечай.'))
        if blind and not visual and not other:
            reasons.append(('look', 'Ты менял файлы командой и после этого не посмотрел на результат. '
                                    'Открой то, что получилось, и посмотри сам. Потом отвечай.'))
    if CLAIM.search(msg) and not any(e[0] in ('img', 'read', 'check', 'render') for e in ev):
        reasons.append(('claim', 'В ответе «проверено» или «работает», но в этом ходе не было ни одной проверки. '
                                 'Напиши, как и где проверено, проверь сейчас — или напиши «не проверено».'))
    return reasons


def harvest(recs, inp):
    """Слова владельца, пришедшие в ход не репликой (ответ на кнопку, обратная связь хука архитектора), — в журнал."""
    proj = C.project_root(inp.get('cwd'))
    for d in recs:
        if d.get('type') == 'assistant':
            continue
        for s in C.strings(d):
            if C.TG in s:
                for text in C.tg_words(s):
                    C.log_word(proj, (inp.get('session_id') or '')[:8], 'telegram', text)


def last_assistant_text(recs):
    out = ''
    for d in recs:
        if d.get('type') != 'assistant':
            continue
        msg = d.get('message') or {}
        content = msg.get('content')
        if isinstance(content, str) and content.strip():
            out = content
        elif isinstance(content, list):
            parts = [x.get('text', '') for x in content if isinstance(x, dict) and x.get('type') == 'text' and x.get('text')]
            if parts:
                out = '\n'.join(parts)
    return out


def decide(inp):
    sub = inp.get('hook_event_name') == 'SubagentStop'
    path = inp.get('agent_transcript_path') if sub else inp.get('transcript_path')
    recs, turn = C.turn_records(path, sidechain_ok=sub) if path else ([], '')
    if not sub:
        try:
            harvest(recs, inp)
        except Exception:
            pass
    ev = C.events(recs, sidechain_ok=sub)
    msg = inp.get('last_assistant_message') or ''
    if not msg and not sub and recs:
        msg = last_assistant_text(recs)
    reasons = judge(ev, msg, sub)
    if not reasons:
        return []
    seen = json.dumps([ev, msg], ensure_ascii=False)
    key = f"{turn}:{hashlib.sha1(seen.encode()).hexdigest()[:16]}:{','.join(sorted(r for r, _ in reasons))}"
    sid = re.sub(r'\W', '_', (inp.get('agent_id') if sub else inp.get('session_id')) or 'none')[:60]
    state = os.path.join(C.BASE, 'state', f'{sid}.json')
    try:
        with open(state, encoding='utf-8') as f:
            if json.load(f).get('key') == key:
                return []  # уже просили, а с тех пор в ходе ничего не сделано — не держим по кругу
    except Exception:
        pass
    os.makedirs(os.path.dirname(state), exist_ok=True)
    with open(state, 'w', encoding='utf-8') as f:
        json.dump({'key': key, 'ts': C.now()}, f)
    return reasons


def main():
    try:
        inp = C.read_input()
        reasons = decide(inp)
        if reasons:
            C.append(os.path.join(C.BASE, 'gates.jsonl'), {
                'ts': C.now(), 'event': inp.get('hook_event_name'), 'session': (inp.get('session_id') or '')[:8],
                'cwd': inp.get('cwd'), 'rules': [r for r, _ in reasons]})
            C.emit({'decision': 'block', 'reason': '\n'.join(t for _, t in reasons)})
    except Exception:
        pass


if __name__ == '__main__':
    main()
