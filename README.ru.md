<div align="center">

# Frontier

**Claude Code на вашем Linux-сервере — как на своём компьютере.**

Сессии живут на сервере с одним статическим IPv4, а на компьютере по-прежнему работают буфер обмена, скриншоты, локальные файлы, `open`, `code .`, порты `localhost` и Computer Use.

[![CI](https://github.com/sterneblut/frontier/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sterneblut/frontier/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-555?labelColor=333)](LICENSE)
[![Linux x86_64 & ARM64](https://img.shields.io/badge/server-Linux_x86__64_%7C_ARM64-555?labelColor=333)](#быстрый-старт)
[![macOS и Linux](https://img.shields.io/badge/client-macOS_%7C_Linux-555?labelColor=333)](#быстрый-старт)

[Быстрый старт](#быстрый-старт) · [Как устроено](#как-устроено) · [Команды](#команды) · [Безопасность](#безопасность) · [English](README.md)

</div>

Вы переносите Claude Code на Linux-сервер, чтобы все обращения к Anthropic шли с одного статического IPv4, а долгие задачи не обрывались при закрытии крышки. Обычный SSH сразу ломает привычную работу: терминал зависает после смены Wi-Fi, скриншоты не вставляются, `open report.pdf` не срабатывает, `localhost:3000` остаётся на сервере, а вход в `claude.ai` из обычного браузера или запуск локального `Claude.app` подмешивают второй IP.

Frontier связывает сервер и компьютер на базе официального нативного бинарника Claude Code и штатных SSH, Mosh, `tmux`, `rsync` и `nftables`.

## Что вы получаете

- **Один чистый IP для Anthropic.** Весь трафик к Anthropic выходит только с IPv4 сервера. Перед запуском `claude` сторож `cc-hygiene` сверяет внешний IP, блокировку IPv6, DNS, часовой пояс, окружение и файл настроек — при отклонении запуск блокируется.
- **Отдельный браузер для входа.** `frontier login` и `frontier browser` открывают изолированный профиль Chromium через SSH-туннель на сервер. Если туннель упал, браузер не запустится. Основной браузер и VPN не трогаются.
- **Привычная команда `claude`.** Наберите `claude` (или `cc`). Frontier не трогает `/usr/bin/cc` и локальный `~/.local/bin/claude`, держит интерактивные сессии через авто-Mosh с откатом на TCP SSH, оставляет рабочие папки на сервере независимыми от локальных (фоновая двусторонняя синхронизация выключена, включается отдельно через `frontier sync add`), прокидывает все флаги и пайпы (`git diff | claude -p "review"`) и возвращается в ту же живую сессию после сна или смены Wi-Fi.
- **Computer Use на Linux и Mac.** Локальный `cua-driver` подключается в фоновом режиме (без перехвата курсора и фокуса; блокирует `Claude.app`, менеджеры паролей и локальные терминалы), а при закрытой крышке ноутбука работает постоянный виртуальный рабочий стол на сервере.
- **Буфер, скриншоты, файлы и диктовка.** `Cmd+V` / `Ctrl+V` отправляет скриншоты строго по нажатию в `Terminal.app`, Ghostty, iTerm2, WezTerm, Kitty, Alacritty и Warp. Перетаскивание 1–20 файлов или папок из Finder в терминал или на иконку в строке меню загружает их на сервер в одну сторону и подменяет пути на лету. Серверный `pbcopy` и выделение в `tmux` работают даже в `Terminal.app`. В терминале работает штатная диктовка macOS (`Fn Fn`), в CLI — офлайн `frontier dictate`.
- **`open`, `to-mac`, `code .` и `localhost` как локальные.** `open report.pdf` открывает документы и ссылки на компьютере; `to-mac <файл_или_папка>` (или `open -R`) сохраняет любой файл или папку любого размера прямо в `~/Downloads` и показывает в Finder; `code src/app.ts:42` и `cursor .` открывают локальный редактор по Remote-SSH. Запущенные dev-порты появляются на `localhost:<порт>` сами, с QR-кодом для телефона по Wi-Fi.
- **Тихая иконка в строке меню macOS.** `Frontier.app` показывает страну и задержку сервера и даёт прямой доступ к **Новый терминал**, **claude.ai**, активным `localhost:<порт>` с QR и **Выключить** (файлы и папки можно бросать прямо на иконку; по `Option`-клику: IP, сессии, Computer Use, переподключение).
- **Пульт в Telegram 24/7, по желанию.** Linux-порт [Архитектора](https://github.com/sterneblut/architect): токен бота изолирован у отдельного пользователя за локальным прокси.
- **Обновления, откат и переезд.** `frontier update` ставит проверенные CI коммиты атомарно, `frontier rollback` возвращает прошлую версию, `frontier migrate <новый-ip>` делает `age`-бэкап переписок, выходит на старом сервере и собирает новый.

## Быстрый старт

Нужны чистый сервер Ubuntu 24.04/26.04 LTS или Debian (x86_64 или ARM64) и компьютер с macOS 12+ или Linux.

### Одной командой

```sh
curl -fsSL https://raw.githubusercontent.com/sterneblut/frontier/main/bin/install.sh | sh -s -- 203.0.113.10
```

Установщик кладёт Frontier в `~/.frontier/app`, подключает оболочку (`~/.zshrc` или `~/.bashrc`) без подмены `/usr/bin/cc` и локального `~/.local/bin/claude`, определяет архитектуру, страну и часовой пояс сервера, при необходимости копирует SSH-ключ, настраивает сервер и клиент, открывает изолированный браузер для входа, при активном `gh` предлагает добавить SSH-ключ сервера в GitHub и по желанию подключает Telegram-бота.

Откройте новую вкладку терминала и работайте командой `claude` (или `cc`) в любой папке. Если когда-то понадобится локальный бинарник — `FRONTIER_LOCAL=1 claude`, либо выключите перехват через `frontier wrap off`.

### Или как плагин Claude Code

В Claude Code:

```
/plugin install frontier --marketplace sterneblut/frontier
/frontier:connect
```

`/frontier:off` останавливает локальные службы, при этом сессии на сервере продолжают работать.

### Из исходников

```sh
git clone https://github.com/sterneblut/frontier.git
cd frontier
./bin/frontier connect 203.0.113.10
```

Подключить Telegram-бота позже можно одной командой:

```sh
frontier telegram setup
```

## Как устроено

```mermaid
flowchart LR
    subgraph laptop ["Ваш компьютер (macOS / Linux)"]
        cli["cc · frontier CLI<br>Terminal / WezTerm / Ghostty"]
        app["Frontier.app (macOS)<br>строка меню, QR, Cmd+V"]
        bridge["Локальные мосты (0600)<br>mac-bridge + cua-bridge"]
        browser["Изолированный браузер<br>SSH SOCKS5 :10880"]
    end

    subgraph vps ["Ваш Linux-сервер (только IPv4)"]
        hyg["cc-hygiene (root)<br>проверка перед запуском"]
        cc["Официальный Claude Code<br>tmux + хуки + CUA MCP"]
        tools["Playwright · LibreOffice<br>Xvfb :99 Openbox · DuckDB"]
        arch["Архитектор (по желанию)<br>изолированный прокси бота"]
    end

    anthropic(["Anthropic<br>один статический IPv4"])

    cli <-->|"SSH / Mosh"| cc
    cc <-->|"open · code · pbcopy · CUA"| bridge
    browser -->|"туннель SOCKS5"| vps
    hyg --> cc
    cc --> anthropic
    cc <--> arch
```

- **Разделение прав.** Администрирование идёт под вашим админским аккаунтом (`ubuntu` по умолчанию). Claude Code работает под обычным пользователем `claude` без `sudo`. Если включён Telegram-бот, его токен хранится у отдельного пользователя `architect` (`0600`) за локальным прокси.
- **Защита настроек.** Обязательные хуки и переменные закреплены в `/etc/claude-code/managed-settings.json` (`root:root`), `/home/claude/.claude/settings.json` принадлежит `root:claude` и защищён от изменений, `cc-hygiene` сверяет обе контрольные суммы перед каждым запуском, а серверная обёртка блокирует `--restricted`, `--bare` и сторонний `--settings` до старта Claude Code.
- **Контролируемый мост.** Обратный сокет позволяет серверу открывать синхронизированные файлы, безопасные документы, ссылки, VS Code/Cursor и копировать текст в буфер компьютера. Исполняемые файлы, `.html` и `.svg` отклоняются; домены Anthropic всегда уходят в изолированный браузер; отправка несинхронизированного файла требует явного клика в диалоге, где по умолчанию выбрана «Отмена».
- **Личные данные вне Git.** IP сервера, страна, часовой пояс, список проектов и конфиг бота лежат в `~/.frontier/target.env`, `~/.frontier/projects.json` и `/etc/architect-secrets/config.local.json`.

## Команды

| Команда | Что делает |
|---|---|
| `frontier connect [ip]` | Пошаговая настройка сервера и этого компьютера |
| `claude` / `cc` / `frontier shell` | Запустить Claude Code на сервере в текущей папке (все флаги, пайпы, `--mosh`, `--shell`) |
| `frontier on` / `off` | Включить или остановить локальные службы (сессии на сервере живут) |
| `frontier login` | Войти в Claude Code через изолированный браузер сервера |
| `frontier browser [url]` | Открыть `claude.ai` или оплату через IP сервера |
| `frontier sync add [папка]` | Опциональная двусторонняя синхронизация папки (`list`, `flush`, `rm <имя>`) — выключена по умолчанию |
| `frontier status [--json]` | Показать задержку, проверку IP, Computer Use, порты и открытые окна |
| `frontier cua [status\|on\|off]` | Проверить, включить или выключить мост Computer Use к рабочему столу этого компьютера |
| `frontier quarantine [status\|on\|off]` | Проверить, поставить на паузу или вернуть локальные расширения Claude |
| `frontier wrap [status\|on\|off]` | Включить или выключить прозрачный запуск `claude` на сервере |
| `frontier telegram [setup\|status\|pair\|off]` | Подключить или проверить Telegram-бота Архитектор |
| `frontier preview <порт>` | Показать dev-порт сервера на телефоне по Wi-Fi (QR-код) |
| `frontier push [--dest <папка>] <путь...>` | Отправить файлы или папки на сервер в одну сторону |
| `frontier pull [-R] <путь> [куда]` | Забрать любой файл или папку с сервера (на сервере есть `to-mac`) |
| `frontier update` / `rollback` | Обновить сервер проверенным CI коммитом или откатиться на прошлую версию |
| `frontier backup` / `migrate <ip>` | Сохранить `age`-бэкап переписок или переехать на новый сервер |

Остальные команды (`frontier dictate`, `frontier paste`, `frontier reconnect`, `frontier hygiene`, `frontier ssh-key`, `frontier doctor`, `frontier completion`, `frontier uninstall`) описаны в [docs/guide.ru.md](docs/guide.ru.md).

## Безопасность

- Используется только официальный нативный бинарник Claude Code — без сторонних OAuth-прокси, подмены браузера и обхода CAPTCHA.
- Пользователь `claude` не может менять `cc-hygiene`, правила фаервола или `settings.json`, читать токен Telegram-бота и обращаться к метаданным облака (`169.254.0.0/16`).
- Идентификаторы локального `.claude.json` хешируются со случайной солью при установке, чтобы исключить случайное клонирование на сервер.
- Сервер не может незаметно прочитать файлы с компьютера: загрузка вне проектов ограничена пользовательскими папками, запрещает скрытые пути, симлинки и синхронизированные папки и всегда требует нажатия «Отправить» в локальном окне (по умолчанию — «Отмена»).

Об уязвимостях — [SECURITY.md](SECURITY.md).

## Документация

- [Подробная инструкция (Русский)](docs/guide.ru.md) · [User guide (English)](docs/guide.md)
- [Памятка на 1 страницу (PDF)](docs/cheatsheet.ru.pdf) · [1-page guide (PDF)](docs/cheatsheet.pdf)
- [Участие в разработке](CONTRIBUTING.md)

## Лицензия

[MIT](LICENSE)
