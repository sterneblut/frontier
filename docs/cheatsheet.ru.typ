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

#sec("1. Вход в Claude Code, окна, папки и редакторы")
#table(
  columns: (27%, 73%),
  inset: (x: 5pt, y: 2.9pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [*Начать работу*], [Зайдите в папку и наберите #mono("claude") (или #mono("cc")). Проектные папки (`.git`, `package.json` и др.) и подпапки в `~/Desktop` синхронизируются сами; `/usr/bin/cc` не затронут. Для bash — #mono("cc --shell"), для слабой сети — #mono("cc --mosh"). После обрыва возвращается ровно та же сессия.],
  [*Строка меню (macOS)*], [`Frontier.app` без лишних кнопок: статус сервера, *Открытые окна* (клик — перейти, `Option`-клик — закрыть), *Папки Mac ↔ Сервер*, *Сайты на сервере* (реальные dev-порты с процессом и QR) и *Открыть claude.ai (через IP сервера)* — плюс drag-and-drop (`Option`-клик: *Computer Use на этом Mac*, *Переподключить туннель*).],
  [*VS Code и Cursor*], [Команды #mono("code .") и #mono("cursor src/app.ts:42") на сервере открывают ваш локальный редактор по Remote-SSH на нужной строке. `anthropic.claude-code` закреплён за сервером.],
  [*Пауза и запуск*], [#mono("frontier off") останавливает локальные службы (сессии на сервере продолжают работать); #mono("frontier on") включает обратно.],
)

#sec("2. Computer Use, буфер, скриншоты, файлы и порты")
#table(
  columns: (27%, 73%),
  inset: (x: 5pt, y: 2.9pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [*Computer Use*], [Два MCP-сервера: #mono("cua-driver") через обратный сокет `0600` работает с локальным `cua-driver` в фоне (без перехвата курсора; блокирует `Claude.app`, Связку ключей, терминалы и передний план; тумблер #mono("frontier cua on|off")); #mono("cua-linux") — серверный стол `2560×1440` Openbox `:99` 24/7.],
  [*Текст и диктовка*], [Обычные #mono("Cmd+C") / #mono("Cmd+V") работают в обе стороны (серверный `pbcopy` и `tmux` работают даже в `Terminal.app`). Перенос строки — #mono("Shift+Enter"). В терминале работает штатная диктовка macOS (#mono("Fn Fn")), из CLI — офлайн #mono("frontier dictate").],
  [*Скриншоты*], [Сделайте скриншот и нажмите обычный #mono("Cmd+V") или #mono("Ctrl+V") в `Terminal.app`, Ghostty, iTerm2 или WezTerm. Загрузка идёт строго по нажатию — без фонового сканирования буфера.],
  [*Локальные файлы*], [Перетащите 1–20 файлов из Finder прямо в терминал (пути подставятся на лету; скрытые/секретные пути отклоняются), скопируйте в Finder + #mono("Ctrl+V"), бросьте на иконку или выполните #mono("frontier push <файл>").],
  [*`open` и `localhost`*], [На сервере #mono("open report.pdf") и #mono("open .") срабатывают локально (со сбросом синка; исполняемые, `.html` и `.svg` отклоняются). Dev-порты появляются на `localhost:<порт>` (служебные сокеты Claude отсеяны); телефон: *Сайты на сервере → На телефоне (QR)…* или #mono("frontier preview 3000").],
)

#sec("3. Один статический IPv4 для Anthropic")
#set list(spacing: 4.3pt, indent: 4pt)
- *Единый IP:* сервер режет весь исходящий IPv6, закрепляет DNS за строгим DoT (`:853`) и закрывает метаданные облака (`169.254.0.0/16`) для не-`root`. Обязательные хуки закреплены в `/etc/claude-code/managed-settings.json` (`root:root`), а `cc-hygiene` сверяет IPv4, IPv6, DNS, часовой пояс, окружение и хеши настроек (`exit 77` при сбое).
- *Пауза браузерных расширений:* выполните #mono("frontier quarantine on") (возврат — #mono("frontier quarantine off")), закройте `Claude.app` и выйдите из мобильного Claude на телефоне.
- *Вход и оплата:* открывайте `claude.ai` только через #mono("frontier login"), #mono("frontier browser") или *Открыть claude.ai (через IP сервера)* — отдельный профиль Chromium через серверный SSH SOCKS5, который не запустится при падении туннеля.

#sec("4. Обслуживание, Telegram-бот, бэкапы и переезд")
#table(
  columns: (41%, 59%),
  inset: (x: 5pt, y: 2.8pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [#mono("frontier status") · #mono("frontier cua")], [Статус туннеля, IP, синка, Computer Use и окон (`--json`) или включение/выключение локального моста Computer Use.],
  [#mono("frontier doctor") · #mono("frontier reconnect")], [Сквозная живая проверка стека или переподключение после сна и смены Wi-Fi (GitHub-ключ: #mono("frontier ssh-key")).],
  [#mono("frontier telegram setup")], [Подключить Telegram-бота (токен вводится скрыто под `architect`, `0600`; 128-битная ссылка привязки).],
  [#mono("frontier update") · #mono("frontier rollback")], [Обновить сервер проверенным CI коммитом или откатиться на предыдущую версию.],
  [#mono("frontier backup")], [Создать и проверить расшифровку зашифрованного `age`-архива переписок и состояния бота.],
  [#mono("frontier migrate 198.51.100.20")], [Проверка нового хоста, бэкап, чистый выход на старом сервере, настройка нового и перенос истории. Пауза 15~мин до #mono("frontier login").],
)
