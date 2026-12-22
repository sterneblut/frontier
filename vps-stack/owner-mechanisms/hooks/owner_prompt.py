#!/usr/bin/env python3
"""UserPromptSubmit: записать слова владельца дословно (секреты скрыты) и сразу подсказать, что они значат.

П6: каждая его реплика ложится в журнал сама, без участия модели. Слова, пришедшие не репликой
(ответ на кнопку, обратная связь хука архитектора), дописывает стоп-хук в конце хода.
Сигналы из APPROACH («ты уверен?», «так быстро?» …) переводятся в действие.
Повтор («я же писал», «опять» или почти те же слова, что раньше) поднимает его прежние слова, требует исправить класс
и сделать проверку, а сами эти слова становятся постоянными: их подают в каждую новую сессию и после сжатия.
"""
from __future__ import annotations

import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common as C  # noqa: E402

SKIP = ('<task-notification', '<system-reminder', 'Base directory for this skill', '[Request interrupted',
        'Caveat:', '<command-', '<local-command', 'This session is being continued', 'Тебя запустил архитектор',
        'Another Claude session')
REPEAT = re.compile(r'я же (писал|говорил|просил)|я (уже )?(писал|говорил|просил)|сколько (раз|можно)|в который раз|'
                    r'\bопять\b|\bснова\b|повторяю|забыл|забываешь|не помнишь', re.I)
WORD = re.compile(r'[а-яёa-z]{5,}', re.I)
STOP = {'котор', 'потом', 'сейча', 'прост', 'чтобы', 'вообщ', 'тольк', 'сдела', 'давай', 'нужно', 'может', 'будет',
        'когда', 'делай', 'писал', 'говор', 'проси', 'забыл', 'сколь', 'помни', 'повто', 'опять', 'снова'}


def owner_texts(prompt):
    """[(канал, текст)] — слова владельца в реплике; пусто, если это служебное или чужое."""
    p = (prompt or '').strip()
    if C.TG in p:
        return [('telegram', t) for t in C.tg_words(p)]
    if not p or p.startswith(SKIP):
        return []
    if p.startswith('/'):
        cmd, _, rest = p.partition(' ')
        return [('терминал ' + cmd, rest.strip())] if rest.strip() else []
    return [('терминал', p)]


def stems(t):
    return {w.lower()[:5] for w in WORD.findall(t)} - STOP


def signals(text):
    try:
        with open(os.path.join(C.MECH, 'signals.json'), encoding='utf-8') as f:
            table = json.load(f)
    except Exception:
        return []
    return [s for s in table if re.search(s['re'], text, re.I | re.M)]


def earlier(text, words, k=3):
    s = stems(text)
    scored = []
    for w in words:
        so = stems(w.get('text', ''))
        inter = len(s & so)
        if inter >= 2 and w.get('text') != text:
            scored.append((inter / max(1, len(s | so)), w))
    scored.sort(key=lambda x: -x[0])
    return scored[:k]


def is_repeat(text, sim):
    return bool(REPEAT.search(text)) or bool(sim and sim[0][0] >= 0.45)


NOT_ORDER = re.compile(r'статус|что сделал|как успехи|<pasted_content|^\s*["\[]|логин|парол|\?\s*$', re.I)


def is_order(text):
    """Постоянное требование: он сам говорит, что повторяет, и это не вопрос о статусе, не вставка и не про доступы."""
    return bool(REPEAT.search(text)) and 20 <= len(text) <= 600 and not NOT_ORDER.search(text)


def build(inp):
    proj = C.project_root(inp.get('cwd'))
    out = []
    for channel, text in owner_texts(inp.get('prompt')):
        history = C.related_words(proj, 400)
        rec = C.log_word(proj, (inp.get('session_id') or '')[:8], channel, text)
        text = rec['text'] if rec else C.mask(text)
        sim = earlier(text, history)
        if is_repeat(text, sim):
            C.append(os.path.join(C.BASE, 'repeats.jsonl'), {'ts': C.now(), 'project': proj, 'text': text[:500]})
            lines = ['Владелец повторяет то, что уже говорил. Значит, записанное нарушено (П6).']
            if sim:
                lines.append('Его прежние слова на эту тему, дословно:')
                for _, w in sim:
                    t = ' '.join(w.get('text', '').split())
                    lines.append(f'- {w.get("ts", "")[8:10]}.{w.get("ts", "")[5:7]} «{t[:400]}{" …" if len(t) > 400 else ""}»')
            if is_order(text):
                C.log_word(proj, (inp.get('session_id') or '')[:8], 'повторено', text, kind='orders')
            lines.append('Что сделать сейчас: найди, где нарушено; исправь весь класс, а не случай; сделай из этого '
                         'проверку (тест, хук, шаг цели), чтобы ему не пришлось повторять; запиши его слова в FEEDBACK. '
                         'Не оправдывайся.')
            out.append('\n'.join(lines))
        for s in signals(text):
            out.append(f'Сигнал владельца ({s["p"]}): {s["means"]}. {s["do"]}')
    return '\n\n'.join(out) if out else None


def main():
    try:
        inp = C.read_input()
        ctx = build(inp)
        if ctx:
            C.emit({'hookSpecificOutput': {'hookEventName': 'UserPromptSubmit', 'additionalContext': ctx}})
    except Exception:
        pass


if __name__ == '__main__':
    main()
