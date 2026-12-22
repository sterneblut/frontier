#set document(
  title: "Frontier — памятка на 1 страницу",
  author: "Frontier",
)
#set page(
  paper: "a4",
  margin: (top: 9.2mm, bottom: 8.8mm, left: 12mm, right: 12mm),
)
#set text(
  font: ("Helvetica Neue", "Arial", "Liberation Sans", "DejaVu Sans"),
  size: 9.1pt,
  fill: rgb("#111827"),
  lang: "ru",
)
#set par(leading: 0.48em, justify: false)
#show raw: set text(font: ("Menlo", "Monaco", "DejaVu Sans Mono"), size: 7.8pt, fill: rgb("#0f172a"))

#let mono(body) = box(text(font: ("Menlo", "Monaco", "DejaVu Sans Mono"), size: 7.8pt, fill: rgb("#0f172a"), body))
#let sec(title) = {
  v(5pt)
  text(size: 10.4pt, weight: "bold", fill: rgb("#0f172a"), title)
  v(1.2pt)
  line(length: 100%, stroke: 0.6pt + rgb("#cbd5e1"))
  v(2pt)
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

#sec("1. Вход в Claude Code, проекты и редакторы")
#table(
  columns: (27%, 73%),
  inset: (x: 5pt, y: 3.2pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [*Начать работу*], [Зайдите в папку и наберите #mono("cc") (или #mono("frontier shell")). Если папка ещё не синхронизирована, Frontier спросит один раз, подключит двустороннюю синхронизацию и сразу откроет Claude Code на сервере. Для bash — #mono("cc --shell"), для нестабильной сети — #mono("cc --mosh").],
  [*Строка меню (macOS)*], [`Frontier.app` показывает статус сервера и задержку. Через *Проекты → Добавить папку проекта…* можно выбрать папку мышкой, а файл отправить перетаскиванием на иконку.],
  [*VS Code и Cursor*], [Команды #mono("code .") и #mono("cursor src/app.ts:42") на сервере открывают ваш локальный редактор по Remote-SSH на нужной строке. `anthropic.claude-code` закреплён за сервером.],
  [*Пауза и запуск*], [#mono("frontier off") останавливает локальные службы (сессии на сервере продолжают работать); #mono("frontier on") включает обратно.],
)

#sec("2. Буфер, скриншоты, локальные файлы, голос и порты")
#table(
  columns: (27%, 73%),
  inset: (x: 5pt, y: 3.2pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [*Текст и голос*], [Обычные #mono("Cmd+C") / #mono("Cmd+V") работают в обе стороны (серверный `pbcopy` и выделение в `tmux` работают даже в `Terminal.app`). Перенос строки — #mono("Shift+Enter"). Диктовка через Whisper на сервере: #mono("Ctrl+Option+D") или #mono("frontier dictate").],
  [*Скриншоты*], [Сделайте скриншот и нажмите #mono("Ctrl+Option+V") (#mono("frontier paste")) в любом терминале, #mono("Cmd+V") в WezTerm или #mono("Ctrl+V"). Передаются только изображения — текст и пароли не трогаются.],
  [*Локальные файлы*], [Перетащите файл в терминал (для внешнего файла окно спросит подтверждение и сразу загрузит его на сервер), скопируйте в Finder + #mono("Ctrl+Option+V"), бросьте на иконку или выполните #mono("frontier push <файл>").],
  [*`open` и `localhost`*], [На сервере #mono("open report.pdf") и #mono("cc-notify") срабатывают локально (исполняемые, `.html` и `.svg` отклоняются). Dev-порты Claude сами появляются на `localhost:<порт>`.],
  [*Просмотр с телефона*], [Откройте *Порты → Показать :3000 на телефоне (QR)…* в `Frontier.app` или наберите #mono("frontier preview 3000"). Трафик идёт только по Wi-Fi, без обращений к Anthropic.],
)

#sec("3. Один статический IPv4 для Anthropic")
#set list(spacing: 5pt, indent: 4pt)
- *Единый IP:* сервер режет весь исходящий IPv6 и закрывает метаданные облака (`169.254.0.0/16`) для не-`root`. Перед каждым запуском `cc-hygiene` сверяет IPv4, IPv6, DNS, часовой пояс, окружение и хеш `settings.json` (`exit 77` при сбое).
- *Пауза браузерных расширений:* выполните #mono("frontier quarantine on") (или переключатель *Безопасность и настройки → Карантин Mac*; возврат — #mono("frontier quarantine off")), закройте `Claude.app` и выйдите из мобильного Claude на телефоне.
- *Вход и оплата:* открывайте `claude.ai` только через #mono("frontier login") или #mono("frontier browser") — отдельный профиль Chromium через серверный SSH SOCKS5, который не запустится при падении туннеля.

#sec("4. Обслуживание, Telegram-бот, бэкапы и переезд")
#table(
  columns: (41%, 59%),
  inset: (x: 5pt, y: 3.1pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [#mono("frontier status") · #mono("frontier reconnect")], [Статус туннеля, проверки IP, синхронизации и портов (есть `--json`) или переподключение после сна и смены Wi-Fi.],
  [#mono("frontier doctor") · #mono("frontier ssh-key")], [Сквозная живая проверка стека; копирование выделенного GitHub SSH-ключа сервера.],
  [#mono("ssh -t frontier-vps-admin 'sudo archi token'")], [Включить Telegram-бота (токен хранится под `architect`, `0600`), затем привязать чат: #mono("sudo archi pair").],
  [#mono("frontier update") · #mono("frontier rollback")], [Обновить сервер проверенным CI коммитом или откатиться на предыдущую версию.],
  [#mono("frontier backup")], [Создать и проверить расшифровку зашифрованного `age`-архива переписок и состояния бота.],
  [#mono("frontier migrate 198.51.100.20")], [Проверка нового хоста, бэкап, чистый выход на старом сервере, настройка нового и перенос истории. Пауза 15~мин до #mono("frontier login").],
)
