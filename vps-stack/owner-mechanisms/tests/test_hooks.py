"""Тесты хуков владельца: синтетические ходы и два настоящих хода из журналов.
Запуск из папки mechanisms: python3 -I -m unittest discover -s tests -v
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

os.environ['OWNER_WORDS_DIR'] = tempfile.mkdtemp(prefix='owner-words-test-')  # до импорта хуков: настоящий журнал не трогаем
MECH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOOKS = os.path.join(MECH, 'hooks')
FIX = os.path.join(MECH, 'tests', 'fixtures')
sys.path.insert(0, HOOKS)
import common as C  # noqa: E402
import owner_prompt as P  # noqa: E402
import stop_gate as G  # noqa: E402


def run(script, inp, env):
    r = subprocess.run([sys.executable, '-I', os.path.join(HOOKS, script)], input=json.dumps(inp, ensure_ascii=False),
                       capture_output=True, text=True, env=env, timeout=20)
    return r.returncode, (json.loads(r.stdout) if r.stdout.strip() else None)


def human(text):
    return {'type': 'user', 'message': {'role': 'user', 'content': text}}


def call(name, inp, i):
    return {'type': 'assistant', 'message': {'content': [{'type': 'tool_use', 'id': i, 'name': name, 'input': inp}]}}


def result(i, image=False):
    content = [{'type': 'image', 'source': {'type': 'base64', 'data': '…'}}] if image else [{'type': 'text', 'text': 'ok'}]
    return {'type': 'user', 'message': {'content': [{'type': 'tool_result', 'tool_use_id': i, 'content': content}]}}


def say(text):
    return {'type': 'assistant', 'message': {'content': [{'type': 'text', 'text': text}]}}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.proj = os.path.join(self.tmp.name, 'проект')
        os.makedirs(self.proj)
        open(os.path.join(self.proj, 'CLAUDE.md'), 'w').close()
        self.env = dict(os.environ, OWNER_WORDS_DIR=os.path.join(self.tmp.name, 'words'))
        C.BASE = self.env['OWNER_WORDS_DIR']

    def tearDown(self):
        self.tmp.cleanup()

    def transcript(self, recs):
        p = os.path.join(self.tmp.name, 't.jsonl')
        with open(p, 'w', encoding='utf-8') as f:
            for r in recs:
                f.write(json.dumps(r, ensure_ascii=False) + '\n')
        return p

    def gate(self, recs, msg='Сделала.', **kw):
        inp = dict(hook_event_name='Stop', transcript_path=self.transcript(recs), last_assistant_message=msg, **kw)
        return [r for r, _ in G.decide(inp)]


class OwnerText(unittest.TestCase):
    def test_terminal(self):
        self.assertEqual(P.owner_texts('смотри глазами'), [('терминал', 'смотри глазами')])

    def test_telegram_relay(self):
        p = ('Another Claude session sent a message:\n<cross-session-message from="x">\nСообщение владельца из Telegram: '
             '«Ну Хз допустим «принято» не так»\n\nАрхитектор от себя — это не слова владельца: план')
        self.assertEqual(P.owner_texts(p), [('telegram', 'Ну Хз допустим «принято» не так')])

    def test_service_skipped(self):
        for p in ('<task-notification>x</task-notification>', 'Тебя запустил архитектор по задаче', '[Request interrupted by user]',
                  'Another Claude session sent a message: отчёт субагента'):
            self.assertEqual(P.owner_texts(p), [])

    def test_command(self):
        self.assertEqual(P.owner_texts('/goal сделай до «принято»'), [('терминал /goal', 'сделай до «принято»')])
        self.assertEqual(P.owner_texts('/compact'), [])

    def test_secrets_are_masked(self):
        self.assertNotIn('ghp_', C.mask('токен ghp_abcdefghijklmnopqrstuvwxyz0123 и пароль: Qwerty12345'))
        self.assertNotIn('Qwerty12345', C.mask('пароль: Qwerty12345'))


class PromptHook(Base):
    def test_harvest_words_from_hook_feedback(self):
        fb = {'type': 'user', 'message': {'content': [{'type': 'text', 'text': 'Stop hook feedback: Сообщение владельца из Telegram: «кнопки синие»'}]}, 'isMeta': True}
        p = self.transcript([human('x'), fb])
        G.decide(dict(hook_event_name='Stop', transcript_path=p, last_assistant_message='Ок.', cwd=self.proj))
        self.assertIn('кнопки синие', ''.join(w['text'] for w in C.related_words(C.project_root(self.proj), 10)))

    def test_repeat_becomes_standing_order(self):
        inp = dict(hook_event_name='UserPromptSubmit', cwd=self.proj, session_id='s1')
        run('owner_prompt.py', dict(inp, prompt='Все кнопки только прямоугольные без скругления углов'), self.env)
        for i in range(25):
            run('owner_prompt.py', dict(inp, prompt=f'обычная реплика номер {i} про заголовок'), self.env)
        run('owner_prompt.py', dict(inp, prompt='я же писал: кнопки прямоугольные без скругления углов'), self.env)
        code, out = run('session_memory.py', dict(hook_event_name='SessionStart', source='startup', cwd=self.proj), self.env)
        ctx = out['hookSpecificOutput']['additionalContext']
        self.assertIn('вынужден повторять', ctx)
        self.assertIn('я же писал: кнопки прямоугольные без скругления углов', ctx)

    def test_logs_and_catches_repeat(self):
        inp = dict(hook_event_name='UserPromptSubmit', cwd=self.proj, session_id='s1')
        code, out = run('owner_prompt.py', dict(inp, prompt='Проверяй каждую кнопку меню глазами на iPhone, не скриптом'), self.env)
        self.assertEqual(code, 0)
        code, out = run('owner_prompt.py', dict(inp, prompt='я же писал: каждую кнопку меню на iPhone смотри сам'), self.env)
        ctx = out['hookSpecificOutput']['additionalContext']
        self.assertIn('повторяет', ctx)
        self.assertIn('Проверяй каждую кнопку меню глазами', ctx)
        files = os.listdir(os.path.join(self.env['OWNER_WORDS_DIR'], 'projects'))
        self.assertEqual(len(files), 1)
        with open(os.path.join(self.env['OWNER_WORDS_DIR'], 'projects', files[0]), encoding='utf-8') as f:
            words = f.read().splitlines()
        self.assertEqual(len(words), 2)

    def test_signal(self):
        code, out = run('owner_prompt.py', dict(hook_event_name='UserPromptSubmit', cwd=self.proj, prompt='ты уверен?'), self.env)
        self.assertIn('П4', out['hookSpecificOutput']['additionalContext'])

    def test_plain_message_adds_nothing(self):
        code, out = run('owner_prompt.py', dict(hook_event_name='UserPromptSubmit', cwd=self.proj, prompt='сделай обложку синей'), self.env)
        self.assertEqual((code, out), (0, None))


class MemoryHook(Base):
    def setUp(self):
        super().setUp()
        for t in ('кнопки без скругления', 'слово «уникальный» не использовать'):
            run('owner_prompt.py', dict(hook_event_name='UserPromptSubmit', cwd=self.proj, prompt=t), self.env)

    def test_after_compaction(self):
        code, out = run('session_memory.py', dict(hook_event_name='SessionStart', source='compact', cwd=os.path.join(self.proj)), self.env)
        ctx = out['hookSpecificOutput']['additionalContext']
        self.assertIn('Контекст только что сжат', ctx)
        self.assertIn('«кнопки без скругления»', ctx)
        self.assertIn('Глазами — главное правило', ctx)

    def test_subfolder_is_same_project(self):
        sub = os.path.join(self.proj, 'site', 'src')
        os.makedirs(sub)
        code, out = run('session_memory.py', dict(hook_event_name='SessionStart', source='startup', cwd=sub), self.env)
        self.assertIn('«уникальный»', out['hookSpecificOutput']['additionalContext'])

    def test_nested_repo_sees_parent_words(self):
        site = os.path.join(self.proj, 'site')
        os.makedirs(os.path.join(site, '.git'))
        code, out = run('session_memory.py', dict(hook_event_name='SessionStart', source='startup', cwd=site), self.env)
        self.assertIn('«кнопки без скругления»', out['hookSpecificOutput']['additionalContext'])

    def test_home_folder_does_not_pull_everything(self):
        code, out = run('session_memory.py', dict(hook_event_name='SessionStart', source='startup', cwd=os.path.expanduser('~')), self.env)
        self.assertNotIn('кнопки без скругления', out['hookSpecificOutput']['additionalContext'])

    def test_subagent(self):
        code, out = run('session_memory.py', dict(hook_event_name='SubagentStart', agent_type='general-purpose', cwd=self.proj), self.env)
        self.assertEqual(out['hookSpecificOutput']['hookEventName'], 'SubagentStart')
        self.assertIn('Ты субагент', out['hookSpecificOutput']['additionalContext'])


class StopGate(Base):
    def test_visual_change_not_seen(self):
        self.assertEqual(self.gate([human('сделай'), call('Edit', {'file_path': '/p/card.html'}, 'a'), result('a')]), ['look'])

    def test_visual_change_seen(self):
        recs = [human('сделай'), call('Edit', {'file_path': '/p/card.html'}, 'a'), result('a'),
                call('Bash', {'command': 'zsh render.sh'}, 'r'), result('r'),
                call('Read', {'file_path': '/p/card.png'}, 'b'), result('b', image=True)]
        self.assertEqual(self.gate(recs), [])

    def test_old_picture_is_not_a_look(self):
        recs = [human('сделай'), call('Edit', {'file_path': '/p/card.html'}, 'a'), result('a'),
                call('Read', {'file_path': '/p/old.png'}, 'b'), result('b', image=True)]
        self.assertEqual(self.gate(recs), ['look'])

    def test_shell_edit_of_visual_needs_picture(self):
        for cmd in ("sed -i '' 's/a/b/' /p/style.css && grep -n b /p/style.css",
                    "python3 - <<'PY'\nopen('/p/index.html','w').write('x')\nPY\ncat /p/index.html"):
            self.assertEqual(self.gate([human('x'), call('Bash', {'command': cmd}, 'a'), result('a')]), ['look'], cmd)

    def test_journal_append_is_not_a_change(self):
        cmd = "cat >> /p/FEEDBACK.md <<'EOF'\nслова\nEOF"
        self.assertEqual(self.gate([human('x'), call('Bash', {'command': cmd}, 'a'), result('a')]), [])

    def test_format_spec_is_not_a_write(self):
        cmd = "python3 -c \"print('{:>9}'.format(1)); print(2 >= 1)\""
        self.assertEqual(self.gate([human('x'), call('Bash', {'command': cmd}, 'a'), result('a')]), [])

    def test_script_screenshot_is_not_a_look(self):
        recs = [human('сделай'), call('Edit', {'file_path': '/p/card.html'}, 'a'), result('a'),
                call('Bash', {'command': 'chrome --screenshot=card.png card.html >/dev/null 2>&1'}, 'b'), result('b')]
        self.assertEqual(self.gate(recs), ['look'])

    def test_text_reread(self):
        recs = [human('x'), call('Write', {'file_path': '/p/a.md'}, 'a'), result('a'), call('Read', {'file_path': '/p/a.md'}, 'b'), result('b')]
        self.assertEqual(self.gate(recs), [])
        self.assertEqual(self.gate(recs[:3]), ['look'])

    def test_only_last_turn_counts(self):
        recs = [human('1'), call('Edit', {'file_path': '/p/card.html'}, 'a'), result('a'), say('…'), human('2'), say('Ответ на вопрос.')]
        self.assertEqual(self.gate(recs, msg='Ответ на вопрос.'), [])

    def test_gotovo(self):
        self.assertEqual(self.gate([human('x')], msg='Готово, всё сделала.'), ['gotovo'])
        self.assertEqual(self.gate([human('x')], msg='Слово «готово» не пишу.'), [])
        self.assertEqual(self.gate([human('x')], msg='Новый фундамент готов: APPROACH.md'), ['gotovo'])
        for msg in ('Ещё не готово, жду рендер.', 'Будет готово к 17:05.', 'Готова продолжить, когда скажете.'):
            self.assertEqual(self.gate([human('y' + msg)], msg=msg), [], msg)

    def test_claim_without_changes(self):
        self.assertEqual(self.gate([human('x'), say('…')], msg='Проверила, всё работает.'), ['claim'])

    def test_denied_edit_is_not_a_change(self):
        denied = {'type': 'user', 'message': {'content': [{'type': 'tool_result', 'tool_use_id': 'a', 'is_error': True,
                                                         'content': 'Permission denied'}]}}
        self.assertEqual(self.gate([human('x'), call('Edit', {'file_path': '/p/card.html'}, 'a'), denied]), [])

    def test_heredoc_write_is_not_a_look(self):
        cmd = "cat > /p/plan.md <<'EOF'\nтест check grep\nEOF"
        self.assertEqual(self.gate([human('x'), call('Bash', {'command': cmd}, 'a'), result('a')]), ['look'])
        self.assertEqual(self.gate([human('x'), call('Bash', {'command': cmd + '\nwc -l /p/plan.md'}, 'a'), result('a')]), [])

    def test_text_reread_by_shell(self):
        recs = [human('x'), call('Edit', {'file_path': '/p/a.py'}, 'a'), result('a'), call('Bash', {'command': 'sed -n 1,80p /p/a.py'}, 'b'), result('b')]
        self.assertEqual(self.gate(recs), [])

    def test_claim_without_any_check(self):
        recs = [human('x'), call('Bash', {'command': 'cp a b'}, 'a'), result('a')]
        self.assertIn('claim', self.gate(recs, msg='Проверила, всё работает.'))

    def test_subagent_must_look_too(self):
        side = lambda r: dict(r, isSidechain=True)
        recs = [side(human('задание субагенту')), side(call('Write', {'file_path': '/p/hero.html'}, 'a')), side(result('a'))]
        inp = dict(hook_event_name='SubagentStop', agent_transcript_path=self.transcript(recs), last_assistant_message='Готово, страница собрана.')
        self.assertEqual([r for r, _ in G.decide(inp)], ['look'])  # «готово» субагента владельцу не уходит — не блокируем за слово
        recs += [side(call('Bash', {'command': 'zsh render.sh'}, 'r')), side(result('r')),
                 side(call('Read', {'file_path': '/p/hero.png'}, 'b')), side(result('b', image=True))]
        inp['agent_transcript_path'] = self.transcript(recs)
        self.assertEqual(G.decide(inp), [])

    def test_not_in_circles_but_again_after_new_edits(self):
        recs = [human('x'), call('Edit', {'file_path': '/p/c.css'}, 'a'), result('a')]
        self.assertEqual(self.gate(recs, session_id='s'), ['look'])
        self.assertEqual(self.gate(recs, session_id='s', stop_hook_active=True), [])  # с прошлой просьбы ничего не сделано
        recs += [call('Edit', {'file_path': '/p/d.css'}, 'b'), result('b')]
        self.assertEqual(self.gate(recs, session_id='s', stop_hook_active=True), ['look'])  # новые правки — снова держит, даже под /goal

    def test_garbage_input_never_breaks(self):
        r = subprocess.run([sys.executable, '-I', os.path.join(HOOKS, 'stop_gate.py')], input='не json', capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout), (0, ''))

    def test_transcript_fallback_when_last_assistant_message_omitted(self):
        recs = [
            human('сделай правку'),
            {'type': 'assistant', 'message': {'role': 'assistant', 'content': [{'type': 'text', 'text': 'Всё готово.'}]}},
        ]
        inp = dict(hook_event_name='Stop', transcript_path=self.transcript(recs), session_id='fallback-1')
        self.assertIn('gotovo', [r for r, _ in G.decide(inp)])


class RealTurns(unittest.TestCase):
    """Multi-step turn fixtures: editing HTML without inspecting a fresh screenshot is blocked;
    editing HTML, rendering a screenshot, and opening the image passes."""

    def last_text(self, path):
        t = ''
        with open(path, encoding='utf-8') as f:
            recs = [json.loads(l) for l in f]
        for d in recs:
            if d.get('type') == 'assistant':
                for x in d['message'].get('content', []):
                    if isinstance(x, dict) and x.get('type') == 'text':
                        t = x['text']
        return t

    def check(self, name):
        p = os.path.join(FIX, name)
        return [r for r, _ in G.decide(dict(hook_event_name='Stop', transcript_path=p, last_assistant_message=self.last_text(p)))]

    def test_unlooked_page_blocked(self):
        self.assertEqual(self.check('unlooked-page-turn.jsonl'), ['look'])

    def test_looked_page_passes(self):
        self.assertEqual(self.check('looked-page-turn.jsonl'), [])


if __name__ == '__main__':
    unittest.main()
