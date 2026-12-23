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

#sec("1. Вход в Claude Code, проекты и редакторы")
#table(
  columns: (27%, 73%),
  inset: (x: 5pt, y: 3.2pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [*Начать работу*], [Зайдите в папку и наберите #mono("claude") (или #mono("cc")). Проектные папки (`.git`, `package.json` и др.) и подпапки в `~/Desktop` или рабочих каталогах синхронизируются сами; `/usr/bin/cc` не затронут. Для bash — #mono("cc --shell"), для нестабильной сети — #mono("cc --mosh").],
  [*Строка меню (macOS)*], [`Frontier.app` показывает статус сервера и карантина, открывает Claude Code в активном терминале, подключает папки (*Проекты → Подключить папку…*), выводит HUD-подсказки и принимает файлы/папки на иконку.],
  [*VS Code и Cursor*], [Команды #mono("code .") и #mono("cursor src/app.ts:42") на сервере открывают ваш локальный редактор по Remote-SSH на нужной строке. `anthropic.claude-code` закреплён за сервером.],
  [*Пауза и запуск*], [#mono("frontier off") останавливает локальные службы (сессии на сервере продолжают работать); #mono("frontier on") включает обратно.],
)

#sec("2. Буфер, скриншоты, локальные файлы, голос и порты")
#table(
  columns: (27%, 73%),
  inset: (x: 5pt, y: 3.2pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [*Текст и голос*], [Обычные #mono("Cmd+C") / #mono("Cmd+V") работают в обе стороны (серверный `pbcopy` и `tmux` работают даже в `Terminal.app`). Перенос строки — #mono("Shift+Enter"). Диктовка через локальный `mlx-whisper` (или серверный Whisper): *Голосовой ввод* (#mono("Ctrl+Option+D")) или #mono("frontier dictate").],
  [*Скриншоты*], [Сделайте скриншот и нажмите обычный #mono("Cmd+V") или #mono("Ctrl+V") в `Terminal.app`, Ghostty, iTerm2 или WezTerm. Загрузка идёт строго по нажатию — без фонового сканирования буфера.],
  [*Локальные файлы*], [Перетащите 1–20 файлов из Finder прямо в терминал (пути подставятся на лету; скрытые/секретные пути отклоняются), скопируйте в Finder + #mono("Ctrl+V"), бросьте на иконку или выполните #mono("frontier push <файл>").],
  [*`open` и `localhost`*], [На сервере #mono("open report.pdf"), #mono("open .") и #mono("cc-notify") срабатывают локально (со сбросом синка; исполняемые, `.html` и `.svg` отклоняются). Dev-порты Claude сами появляются на `localhost:<порт>`.],
  [*Просмотр с телефона*], [Откройте *Порты → На телефоне :3000 (QR)…* в `Frontier.app` или наберите #mono("frontier preview 3000"). Трафик идёт только по Wi-Fi, без обращений к Anthropic.],
)

#sec("3. Один статический IPv4 для Anthropic")
#set list(spacing: 5pt, indent: 4pt)
- *Единый IP:* сервер режет весь исходящий IPv6, закрепляет DNS за строгим DoT (`:853`) и закрывает метаданные облака (`169.254.0.0/16`) для не-`root`. Обязательные хуки закреплены в `/etc/claude-code/managed-settings.json` (`root:root`), а `cc-hygiene` сверяет IPv4, IPv6, DNS, часовой пояс, окружение и хеши настроек (`exit 77` при сбое).
- *Пауза браузерных расширений:* выполните #mono("frontier quarantine on") (или пункт *Локальные плагины на паузе* в `Frontier.app`; возврат — #mono("frontier quarantine off")), закройте `Claude.app` и выйдите из мобильного Claude на телефоне.
- *Вход и оплата:* открывайте `claude.ai` только через #mono("frontier login") или #mono("frontier browser") — отдельный профиль Chromium через серверный SSH SOCKS5, который не запустится при падении туннеля.

#sec("4. Обслуживание, Telegram-бот, бэкапы и переезд")
#table(
  columns: (41%, 59%),
  inset: (x: 5pt, y: 3.1pt),
  stroke: (x: none, y: 0.4pt + rgb("#e2e8f0")),
  align: left + horizon,
  [#mono("frontier status") · #mono("frontier reconnect")], [Статус туннеля, проверки IP, синхронизации и портов (есть `--json`) или переподключение после сна и смены Wi-Fi.],
  [#mono("frontier doctor") · #mono("frontier ssh-key")], [Сквозная живая проверка стека; копирование выделенного GitHub SSH-ключа сервера.],
  [#mono("frontier telegram setup")], [Подключить Telegram-бота (токен вводится скрыто под `architect`, `0600`) и вывести ссылку привязки.],
  [#mono("frontier update") · #mono("frontier rollback")], [Обновить сервер проверенным CI коммитом или откатиться на предыдущую версию.],
  [#mono("frontier backup")], [Создать и проверить расшифровку зашифрованного `age`-архива переписок и состояния бота.],
  [#mono("frontier migrate 198.51.100.20")], [Проверка нового хоста, бэкап, чистый выход на старом сервере, настройка нового и перенос истории. Пауза 15~мин до #mono("frontier login").],
)
