#set document(
  title: "Frontier — памятка на 1 страницу",
  author: "Frontier",
)
#set page(
  paper: "a4",
  margin: (top: 8.2mm, bottom: 8.0mm, left: 11.5mm, right: 11.5mm),
)
#set text(
  font: ("Helvetica Neue", "Arial", "Liberation Sans", "DejaVu Sans"),
  size: 8.85pt,
  fill: rgb("#111827"),
  lang: "ru",
)
#set par(leading: 0.45em, justify: false)
#show raw: set text(font: ("Menlo", "Monaco", "DejaVu Sans Mono"), size: 7.6pt, fill: rgb("#0f172a"))

#let mono(body) = box(text(font: ("Menlo", "Monaco", "DejaVu Sans Mono"), size: 7.6pt, fill: rgb("#0f172a"), body))
#let sec(title) = {
  v(4.2pt)
  text(size: 10.1pt, weight: "bold", fill: rgb("#0f172a"), title)
  v(1.0pt)
  line(length: 100%, stroke: 0.6pt + rgb("#cbd5e1"))
  v(1.8pt)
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
    #text(size: 8.5pt, weight: "medium", fill: rgb("#475569"))[1 страница]
  ],
)
#v(2.5pt)
#line(length: 100%, stroke: 1.2pt + rgb("#0f172a"))

#sec("1. Вход в Claude Code, папки сервера и редакторы")
#table(
  columns: (27%, 73%),
  inset: (x: 5pt, y: 2.9pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [*Начать работу*], [Наберите #mono("claude") (или #mono("cc")). Папки на сервере в `/home/claude` независимы от компьютера (фоновая двусторонняя синхронизация выключена, поэтому уборка на сервере не трогает локальные файлы; при желании: #mono("frontier sync add")). Транспорт Mosh с автооткатом на SSH переживает смену Wi-Fi и сон; `/usr/bin/cc` и `~/.local/bin/claude` не затронуты.],
  [*Строка меню (macOS)*], [`Frontier.app` показывает страну и задержку сервера и даёт прямой доступ к *Новый терминал*, *claude.ai*, активным `localhost:<порт>` с QR и *Выключить* — файлы и папки можно бросать прямо на иконку; по `Option`-клику IP, сессии, Computer Use и переподключение.],
  [*VS Code и Cursor*], [Команды #mono("code .") и #mono("cursor src/app.ts:42") на сервере открывают ваш локальный редактор по Remote-SSH на нужной строке. `anthropic.claude-code` закреплён за сервером.],
  [*Пауза и запуск*], [#mono("frontier off") останавливает локальные службы (сессии на сервере продолжают работать); #mono("frontier on") включает обратно.],
)

#sec("2. Computer Use, буфер, скриншоты, файлы и порты")
#table(
  columns: (27%, 73%),
  inset: (x: 5pt, y: 2.9pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [*Computer Use*], [Работает в фоне с локальным `cua-driver` (без перехвата курсора и фокуса; блокирует `Claude.app`, Связку ключей, менеджеры паролей и терминалы; тумблер #mono("frontier cua on|off")), а при закрытой крышке доступен виртуальный рабочий стол на сервере.],
  [*Текст и диктовка*], [Обычные #mono("Cmd+C") / #mono("Cmd+V") работают в обе стороны (серверный `pbcopy` и `tmux` работают даже в `Terminal.app`). Перенос строки — #mono("Shift+Enter") в Ghostty/WezTerm (#mono("Ctrl+J") в `Terminal.app`). Диктовка macOS (#mono("Fn Fn")) в терминале или #mono("frontier dictate") офлайн.],
  [*Скриншоты*], [Сделайте скриншот и нажмите обычный #mono("Cmd+V") или #mono("Ctrl+V") в `Terminal.app`, Ghostty, iTerm2, WezTerm, Kitty, Alacritty или Warp (либо #mono("frontier paste")). Загрузка идёт строго по нажатию.],
  [*На сервер*], [Перетащите 1–20 файлов или папок из Finder прямо в терминал или на иконку в строке меню (односторонняя отправка в `~/.frontier/inbox/`; скрытые/секретные пути отклоняются), скопируйте в Finder + #mono("Ctrl+V"), либо #mono("frontier push <путь...>").],
  [*С сервера и порты*], [На сервере #mono("open report.pdf") открывает документ/картинку/ссылку локально; #mono("to-mac <файл_или_папка>") (или #mono("open -R")) сохраняет любой файл или папку без ограничения размера в `~/Downloads` и показывает в Finder. С компьютера: #mono("frontier pull [-R] <путь> [куда]"). Dev-порты: `localhost:<порт>`, телефон: #mono("frontier preview 3000").],
)

#sec("3. Один статический IPv4 для Anthropic")
#set list(spacing: 4.3pt, indent: 4pt)
- *Единый IP:* сервер режет весь исходящий IPv6, использует DNS-over-TLS и закрывает метаданные облака для не-`root`. Обязательные хуки и настройки защищены под `root`, а запуск блокируется при любом отклонении IP, DNS, часового пояса, окружения или настроек.
- *Без второго IP с клиента:* закройте локальный `Claude.app` и выйдите из мобильного Claude на телефоне (при желании #mono("frontier quarantine on") / #mono("off") обратимо убирает локальные манифесты расширений браузера и URL-обработчик).
- *Вход и оплата:* открывайте `claude.ai` только через #mono("frontier login"), #mono("frontier browser") или *claude.ai* в `Frontier.app` — отдельное окно Chromium через серверный SSH-туннель, которое не откроется при падении связи.

#sec("4. Обслуживание, Telegram-бот, бэкапы и переезд")
#table(
  columns: (41%, 59%),
  inset: (x: 5pt, y: 2.8pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [#mono("frontier status") · #mono("frontier cua")], [Статус туннеля, IP, синка, Computer Use и окон (`--json`) или включение/выключение локального Computer Use.],
  [#mono("frontier doctor") · #mono("frontier reconnect")], [Сквозная живая проверка стека или переподключение после сна и смены Wi-Fi (GitHub-ключ: #mono("frontier ssh-key")).],
  [#mono("frontier telegram setup")], [Подключить Telegram-бота (скрытый ввод токена под изолированным пользователем + ссылка привязки в один клик).],
  [#mono("frontier update") · #mono("frontier rollback")], [Обновить сервер проверенным CI коммитом или откатиться на предыдущую версию.],
  [#mono("frontier backup")], [Создать и проверить расшифровку зашифрованного `age`-архива переписок и состояния бота.],
  [#mono("frontier migrate 198.51.100.20")], [Проверка нового хоста, бэкап, чистый выход на старом сервере, настройка нового и перенос истории. Пауза 15~мин до #mono("frontier login").],
)
