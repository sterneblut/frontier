#set document(
  title: "Frontier — памятка на 1 страницу",
  author: "Frontier",
)
#set page(
  paper: "a4",
  margin: (top: 7.8mm, bottom: 7.5mm, left: 11.5mm, right: 11.5mm),
)
#set text(
  font: ("Helvetica Neue", "Arial", "Liberation Sans", "DejaVu Sans"),
  size: 8.55pt,
  fill: rgb("#111827"),
  lang: "ru",
)
#set par(leading: 0.44em, justify: false)
#show raw: set text(font: ("Menlo", "Monaco", "DejaVu Sans Mono"), size: 7.55pt, fill: rgb("#0f172a"))

#let mono(body) = box(text(font: ("Menlo", "Monaco", "DejaVu Sans Mono"), size: 7.55pt, fill: rgb("#0f172a"), body))
#let sec(title) = {
  v(3.8pt)
  text(size: 9.8pt, weight: "bold", fill: rgb("#0f172a"), title)
  v(1.0pt)
  line(length: 100%, stroke: 0.6pt + rgb("#cbd5e1"))
  v(1.5pt)
}

#grid(
  columns: (1fr, auto),
  column-gutter: 12pt,
  align: (left + bottom, right + bottom),
  [
    #text(size: 14.5pt, weight: "bold", fill: rgb("#0f172a"))[Frontier — памятка на каждый день]
    #v(1pt)
    #text(size: 8.2pt, fill: rgb("#475569"))[Claude Code на вашем Linux-сервере — как на своём компьютере]
  ],
  [
    #text(size: 8.4pt, weight: "medium", fill: rgb("#475569"))[1 страница]
  ],
)
#v(2.5pt)
#line(length: 100%, stroke: 1.2pt + rgb("#0f172a"))

#sec("1. Вход в Claude Code, папки сервера и редакторы")
#table(
  columns: (27%, 73%),
  inset: (x: 5pt, y: 2.7pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [*Начать работу*], [Наберите #mono("claude") (или #mono("cc")). Брокер (`cc-session-relay` + `tmux` + `:22`/`:443`) с нативным кликом/выделением тихо переживает сон и смены Wi-Fi/VPN. `Cmd+W` или краш терминала не убивают 24/7 сессии — они уходят в фон (`attached=0`, без дублей `-2`; `<60 с` пустые окна автозакрываются; явное закрытие — `/exit`, `Option`-клик или #mono("frontier close")).],
  [*Открыть папку*], [#mono("frontier open"), #mono("frontier open my-app") или #mono("frontier open --import ./dir") (фоновая докачиваемая загрузка — переживает краш терминала, докачивается в ту же папку без дублей `-2`; прогресс и `Option`-стоп в `Frontier.app` / #mono("frontier upload")). Папки в `/home/claude/projects` независимы от компьютера.],
  [*Строка меню (macOS)*], [`Frontier.app` показывает регион, задержку, аккаунт, живые сессии в 1 клик вверху меню (`Option` — завершить сессию), *Новый терминал*, *Открыть папку ▸* (проекты, обозреватель папок, загрузка с Mac), *claude.ai*, `localhost:<порт>` с QR, *Сменить аккаунт…* и *Выключить Frontier* (Spotlight `⌘Space → Frontier`).],
  [*VS Code и Cursor*], [Команды #mono("code .") и #mono("cursor src/app.ts:42") на сервере открывают ваш локальный редактор по Remote-SSH на нужной строке. `anthropic.claude-code` закреплён за сервером.],
)

#sec("2. Буфер, скриншоты, файлы, порты и Computer Use")
#table(
  columns: (27%, 73%),
  inset: (x: 5pt, y: 2.7pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [*Текст*], [Обычные #mono("Cmd+C") / #mono("Cmd+V") работают в обе стороны (серверный `pbcopy` и `tmux` работают даже в `Terminal.app`). Перенос строки — #mono("Shift+Enter") в Ghostty/WezTerm (#mono("Ctrl+J") в `Terminal.app`).],
  [*Скриншоты*], [Сделайте скриншот и нажмите обычный #mono("Cmd+V") или #mono("Ctrl+V") в `Terminal.app`, Ghostty, iTerm2, WezTerm, Kitty, Alacritty или Warp. Загрузка идёт строго по нажатию.],
  [*На сервер и `from-mac`*], [Перетащите 1–20 файлов/папок (включая iCloud, CloudStorage, Telegram `chatexport`) в терминал или на иконку, либо #mono("frontier push"). С сервера: #mono("from-mac <путь>"), #mono("from-mac -l") или #mono("from-mac --pick") (без окон в папках #mono("frontier share"); только чтение, секреты отсечены).],
  [*С сервера и порты*], [На сервере #mono("open report.pdf") открывает локально (`.html`/`.svg` — в локальном режиме чтения на `127.0.0.1`); #mono("to-mac <путь>") (`open -R`) сохраняет любой объём в `~/Downloads` (`rsync --partial`) и показывает в Finder. С Mac: #mono("frontier pull [-R]"). Порты: `localhost:<порт>`, QR: #mono("frontier preview 3000").],
  [*Computer Use*], [Авто-переподключаемый локальный `cua-driver` (`run_script`, `run_steps`, живой `window_id`, фон по умолчанию + передний план при перекрытии; блокирует Связку ключей, менеджеры паролей, Системные настройки, терминалы и защищённые сессии; #mono("frontier cua on|off")), плюс серверный стол `2560x1440`.],
)

#sec("3. Авторизация и защита сервера")
#set list(spacing: 3.6pt, indent: 4pt)
- *Защита сервера:* Claude Code работает под непривилегированным пользователем `claude` без `sudo`. Обязательные хуки (`cc-prompt-guard.py`, `cc-tool-guard.py`) и `settings.json` защищены под `root`, фаервол `nftables` включает DNS-over-TLS и закрывает метаданные облака (`169.254.0.0/16`).
- *Браузер входа:* #mono("frontier login"), #mono("frontier switch"), #mono("frontier browser") или *claude.ai* в `Frontier.app` открывают отдельное окно Chromium через SSH-туннель к серверу, не трогая профиль и куки основного браузера.
- *Аккаунт и пауза:* #mono("frontier switch") / #mono("frontier logout") чисто меняет или разлогинивает аккаунт (возвращая в вашу фоновую сессию на сервере); #mono("frontier off") / #mono("frontier on") ставит на паузу и включает локальные службы.

#sec("4. Обслуживание, бэкапы и переезд")
#table(
  columns: (42%, 58%),
  inset: (x: 5pt, y: 2.5pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [#mono("frontier status") · #mono("frontier cua")], [Статус сервера, портов, Computer Use и окон (`--json`) или включение/выключение локального Computer Use.],
  [#mono("frontier doctor") · #mono("frontier reconnect")], [Сквозная живая проверка стека или обновление фоновых туннелей после сна (GitHub-ключ: #mono("frontier ssh-key")).],
  [#mono("frontier update") · #mono("frontier rollback")], [Обновить сервер проверенным CI коммитом (сохраняя настройки и плагины Claude) или откатиться на прошлую версию.],
  [#mono("frontier upgrade-claude")], [Безопасно обновить официальный бинарник Claude Code на сервере от `root`.],
  [#mono("frontier backup")], [Создать и проверить расшифровку зашифрованного `age`-архива переписок сервера.],
  [#mono("frontier migrate 198.51.100.20")], [Проверка нового хоста, бэкап, чистый выход на старом сервере, настройка нового и перенос истории.],
)
