<div align="center">

# Frontier

**Claude Code на вашем Linux-сервере — как на своём компьютере.**

Одна команда сама настраивает сервер, туннели, иконку в строке меню и изолированный браузер входа. Сессии живут на одном статическом IPv4, а на компьютере работают буфер обмена, скриншоты, перетаскивание файлов, `open`, `code .`, порты `localhost` и Computer Use.

[![CI](https://github.com/sterneblut/frontier/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sterneblut/frontier/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-555?labelColor=333)](LICENSE)
[![Linux x86_64 & ARM64](https://img.shields.io/badge/server-Linux_x86__64_%7C_ARM64-555?labelColor=333)](#быстрый-старт)
[![macOS и Linux](https://img.shields.io/badge/client-macOS_%7C_Linux-555?labelColor=333)](#быстрый-старт)

[Быстрый старт](#быстрый-старт) · [Как устроено](#как-устроено) · [Команды](#команды) · [Безопасность](#безопасность) · [English](README.md)

</div>

<p align="center">
  <img src="docs/demo.gif" alt="Демо Frontier: установка одной командой, вход через IP сервера и нативный удалённый Claude Code на macOS" width="820">
</p>

Вы переносите Claude Code на Linux-сервер, чтобы все обращения к Anthropic шли с одного статического IPv4, а долгие задачи не обрывались при закрытии крышки. Обычный SSH сразу ломает привычную работу: терминал зависает после смены Wi-Fi, скриншоты не вставляются, `open report.pdf` не срабатывает, `localhost:3000` остаётся на сервере, а вход в `claude.ai` из обычного браузера подмешивает второй IP.

Frontier связывает сервер и компьютер на базе официального нативного бинарника Claude Code и штатных SSH, Mosh, `tmux`, `rsync` и `nftables`.

## Быстрый старт

Нужны чистый сервер Ubuntu 24.04/26.04 LTS или Debian (x86_64 или ARM64) и компьютер с macOS 12+ или Linux.

### Одной командой

```sh
curl -fsSL https://raw.githubusercontent.com/sterneblut/frontier/main/bin/install.sh | sh -s -- 203.0.113.10
```

Одна команда делает всё автоматически:
1. Ставит Frontier в `~/.frontier/app` и подключает оболочку (`~/.zshrc` / `~/.bashrc`), не трогая `/usr/bin/cc` и локальный `~/.local/bin/claude`.
2. На macOS при необходимости ставит `mosh` через Homebrew и копирует SSH-ключ на сервер.
3. Определяет архитектуру, страну и часовой пояс сервера, настраивает защиту Linux-сервера (только IPv4, блокировка IPv6, DNS-over-TLS, `nftables`, непривилегированный `claude`, защищённые под `root` хуки) и ставит локальные службы и `Frontier.app`.
4. Открывает изолированный браузер входа через IP сервера и после входа сразу запускает живую сессию Claude Code.

Откройте новую вкладку терминала и наберите `claude` (или `cc`). Если когда-то понадобится локальный бинарник — `FRONTIER_LOCAL=1 claude`, либо выключите перехват через `frontier wrap off`.

### Или как плагин Claude Code

```
/plugin install frontier --marketplace sterneblut/frontier
/frontier:connect
```

`/frontier:off` ставит локальные службы на паузу, при этом сессии на сервере продолжают работать.

### Из исходников

```sh
git clone https://github.com/sterneblut/frontier.git
cd frontier
./bin/frontier connect 203.0.113.10
```

## Что вы получаете

- **Один статический IP для Anthropic.** Весь исходящий трафик к Anthropic идёт строго с IPv4 сервера. Перед стартом `claude` и перед каждым вызовом инструмента `cc-hygiene` сверяет внешний IP, блокировку IPv6, DNS, часовой пояс, окружение и настройки — при отклонении запуск блокируется.
- **Изолированный браузер для входа.** `frontier login` и `frontier browser` открывают отдельный профиль Chromium через SSH-туннель на сервер (без QUIC и прямого WebRTC UDP). Если туннель упал, браузер не откроется. Основной браузер и VPN не трогаются.
- **Привычная команда `claude`.** Интерактивные окна работают через авто-Mosh с откатом на TCP SSH, переживают сон и смену Wi-Fi и возвращаются в ту же живую сессию без дублей. Все флаги и пайпы (`git diff | claude -p "review"`) работают прозрачно, а папки на сервере в `/home/claude` независимы от локальных, поэтому уборка на сервере никогда не задевает файлы ноутбука.
- **Буфер обмена, скриншоты и односторонняя передача файлов.** `Cmd+V` / `Ctrl+V` отправляет скриншоты строго по нажатию в `Terminal.app`, Ghostty, iTerm2, WezTerm, Kitty, Alacritty и Warp. Перетаскивание 1–20 файлов или папок из Finder в терминал или на иконку в строке меню загружает их на сервер в одну сторону и подставляет серверные пути на лету. Серверный `pbcopy` и выделение в `tmux` работают даже в `Terminal.app`.
- **`open`, `to-mac`, `code .` и `localhost` как локальные.** `open report.pdf` открывает безопасные документы и ссылки локально; `to-mac <файл_или_папка>` (или `open -R`) сохраняет любой файл или папку любого размера прямо в `~/Downloads` и показывает в Finder; `code src/app.ts:42` и `cursor .` открывают локальный редактор по Remote-SSH. Запущенные dev-порты появляются на `localhost:<порт>` сами, с QR-кодом для телефона по Wi-Fi.
- **Фоновый Computer Use.** Подключается к локальному `cua-driver` в фоновом режиме без перехвата курсора и фокуса (блокирует `Claude.app`, `claude.ai`, менеджеры паролей и локальные терминалы), а при закрытой крышке ноутбука работает виртуальный рабочий стол на сервере.
- **Тихая иконка в строке меню macOS.** `Frontier.app` показывает страну и задержку сервера и даёт прямой доступ к **Новый терминал**, **claude.ai**, активным `localhost:<порт>` с QR и **Выключить** (файлы и папки можно бросать на иконку; по `Option`-клику: IP, сессии, Computer Use и переподключение).
- **Обновления, откат и переезд.** `frontier update` ставит проверенные CI коммиты атомарно, `frontier rollback` возвращает прошлую версию, `frontier migrate <новый-ip>` делает `age`-бэкап переписок, выходит на старом сервере и собирает новый.

## Как устроено

```mermaid
flowchart LR
    subgraph laptop ["Ваш компьютер (macOS / Linux)"]
        cli["claude · frontier CLI<br>Terminal / Ghostty / iTerm2"]
        app["Frontier.app (macOS)<br>строка меню, QR, Cmd+V"]
        bridge["Локальные мосты (0600)<br>mac-bridge + cua-bridge"]
        browser["Изолированный браузер<br>SSH SOCKS5 :10880"]
    end

    subgraph vps ["Ваш Linux-сервер (только IPv4)"]
        hyg["cc-hygiene (root)<br>проверка перед запуском и PreToolUse"]
        cc["Официальный Claude Code<br>tmux + хуки + CUA MCP"]
        tools["Playwright · LibreOffice<br>Xvfb :99 Openbox · DuckDB"]
    end

    anthropic(["Anthropic<br>один статический IPv4"])

    cli <-->|"Mosh / SSH"| cc
    cc <-->|"open · to-mac · code · pbcopy · CUA"| bridge
    browser -->|"туннель SOCKS5"| vps
    hyg --> cc
    cc --> anthropic
```

- **Разделение прав.** Администрирование идёт под админским аккаунтом (`ubuntu` по умолчанию). Claude Code работает под непривилегированным пользователем `claude` без `sudo`.
- **Защита настроек.** Обязательные хуки закреплены в `/etc/claude-code/managed-settings.json` (`root:root`, `cc-prompt-guard.py` и `cc-tool-guard.py`), `/home/claude/.claude/settings.json` принадлежит `root:claude` и защищён от изменений, `cc-hygiene` сверяет обе контрольные суммы перед каждым запуском, а серверная обёртка блокирует `--restricted`, `--bare` и сторонний `--settings`.
- **Контролируемый мост.** Обратный сокет позволяет серверу открывать безопасные документы, доставлять файлы и папки в `~/Downloads` (без прав на запуск и с карантином macOS), открывать ссылки, запускать VS Code/Cursor и копировать текст в буфер. Исполняемые файлы, `.html` и `.svg` отклоняются; домены Anthropic всегда уходят в изолированный браузер; отправка локального файла по пути требует явного клика в диалоге с кнопкой «Отмена» по умолчанию.
- **Личные данные вне Git.** IP сервера, страна, часовой пояс и защищённые порты лежат в `~/.frontier/target.env` и `/home/claude/.gitconfig.local`.

## Команды

| Команда | Что делает |
|---|---|
| `frontier connect [ip]` | Автоматическая настройка сервера и этого компьютера (`--no-login` без входа) |
| `claude` / `cc` / `frontier shell` | Запустить Claude Code на сервере (`--mosh`, `--ssh`, `--shell`, все флаги и пайпы) |
| `frontier on` / `off` | Включить или остановить локальные службы (сессии на сервере живут) |
| `frontier login` | Войти в Claude Code через изолированный браузер сервера |
| `frontier browser [url]` | Открыть `claude.ai` или оплату через IP сервера |
| `frontier status [--json]` | Показать задержку, проверку IP, Computer Use, порты и открытые окна |
| `frontier push [--dest <папка>] <путь...>` | Отправить файлы или папки на сервер в одну сторону |
| `frontier pull [-R] <путь> [куда]` | Забрать любой файл или папку с сервера (на сервере есть `to-mac`) |
| `frontier preview <порт>` | Показать dev-порт сервера на телефоне по Wi-Fi (QR-код) |
| `frontier cua [status\|on\|off]` | Проверить, включить или выключить мост Computer Use к этому компьютеру |
| `frontier wrap [status\|on\|off]` | Включить или выключить прозрачный запуск `claude` на сервере |
| `frontier update` / `rollback` | Обновить сервер проверенным CI коммитом или откатиться на прошлую версию |
| `frontier upgrade-claude` | Безопасно обновить официальный бинарник Claude Code на сервере от `root` |
| `frontier backup` / `migrate <ip>` | Сохранить `age`-бэкап переписок или переехать на новый сервер |

Остальные команды (`frontier reconnect`, `frontier hygiene`, `frontier ssh-key`, `frontier doctor`, `frontier completion`, `frontier uninstall`) описаны в [docs/guide.ru.md](docs/guide.ru.md).

## Безопасность

- Используется только официальный нативный бинарник Claude Code — без сторонних OAuth-прокси, подмены браузера и обхода CAPTCHA.
- Пользователь `claude` не может менять `cc-hygiene`, правила фаервола или `settings.json`, обходить хуки `PreToolUse` / `UserPromptSubmit` или обращаться к метаданным облака (`169.254.0.0/16`).
- Идентификаторы локального `.claude.json` хешируются со случайной солью при установке, чтобы исключить случайное клонирование на сервер.
- Сервер не может незаметно прочитать файлы с компьютера: загрузка локальных путей ограничена пользовательскими папками, запрещает скрытые пути и симлинки и всегда требует нажатия «Отправить» в локальном окне (по умолчанию — «Отмена»).

Об уязвимостях — [SECURITY.md](SECURITY.md).

## Документация

- [Подробная инструкция (Русский)](docs/guide.ru.md) · [User guide (English)](docs/guide.md)
- [Памятка на 1 страницу (PDF)](docs/cheatsheet.ru.pdf) · [1-page guide (PDF)](docs/cheatsheet.pdf)
- [Участие в разработке](CONTRIBUTING.md)

## Лицензия

[MIT](LICENSE)
