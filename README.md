# vps-logs-viewer

Настольный инструмент для **read-only аудита безопасности VPS/VDS через SSH** для людей, которые запускают свои проекты с помощью LLM-агентов и не хотят быть DevOps-специалистами.

Цель — не заменить просмотрщик логов, а показать понятным языком, что происходит на сервере, что требует внимания и что с этим делать. На сервер ничего не устанавливается и не изменяется: используется существующий SSH-доступ (алиасы из `~/.ssh/config`) и белый список read-only команд.

> Документация и история решений ведутся локально в `.opencode/` (в git не коммитится).

## Установка

Готовые сборки публикуются в [GitHub Releases](https://github.com/VasilevNStas/vps-logs-viewer/releases). Пользователю **не нужны Qt, Visual Studio или компилятор** — Qt, плагины и `vpslv-core` уже входят в пакет.

- **macOS 13 Ventura+ (universal x86_64 + arm64):** скачайте `vpslv-ui_<version>_macos-universal.zip`, распакуйте и откройте `vpslv-ui.app`. Сейчас пакет unsigned/ad-hoc: при предупреждении Gatekeeper выберите «Open Anyway» (или «Открыть всё равно»).
- **Windows 10 1809+ x64:** скачайте `vpslv-ui_<version>_windows-x64.zip`, полностью распакуйте и запустите `vpslv-ui.exe`. Нужен компонент Windows «Клиент OpenSSH» («Параметры → Приложения → Дополнительные компоненты»). При предупреждении SmartScreen нажмите «Подробнее → Выполнить в любом случае».
- **Linux Ubuntu 22.04+ (x86_64, glibc 2.35+):** скачайте `vpslv-ui_<version>_linux-x86_64.AppImage`, выполните `chmod +x` и запустите. Если AppImage не стартует из-за отсутствия FUSE, запустите `./vpslv-ui_<version>_linux-x86_64.AppImage --appimage-extract-and-run` или возьмите запасной `vpslv-ui_<version>_linux-x86_64.tar.gz` (распаковать и запустить `./AppRun`).

Перед первым сканом проверьте доступ в терминале: `ssh <ssh-алиас> true`. В окне приложения укажите этот алиас из `~/.ssh/config` (или `user@host[:port]`) и нажмите «Проверить». Приложение не устанавливает ничего на сервер и не изменяет его; ключи и пароли хранятся только в вашем SSH-клиенте/ssh-agent. Для проверки целостности скачанных файлов используйте `SHA256SUMS` и `gh attestation verify` из раздела [«Релизы (CD)»](#релизы-cd). Поддерживаемые версии ОС: macOS 13+, Windows 10 1809+ x64, Ubuntu 22.04+ (x86_64).

## Статус

Ранний прототип ядра (MVP в разработке):

- **Go core** (`core/`): CLI `vpslv-core scan <ssh-alias>` — собирает read-only снимок, парсит журналы, применяет детерминированные правила и выводит находки.
- **Go core RPC** (`vpslv-core rpc`): JSON-RPC 2.0 поверх stdio (NDJSON) — `handshake`, `version`, `rules.list`, `server.list/add/remove`, `scan.start/cancel`, `snapshot.list/get`, `finding.list`, `diff.get`, уведомления `scan.progress/finished/failed`. Профили серверов и снимки сохраняются в локальной SQLite (только алиасы, без ключей/паролей). Сравнение снимков доступно также в CLI: `vpslv-core diff <base-id> <new-id> [--json]`. См. [shared/protocol/README.md](shared/protocol/README.md).
- **Qt UI** (`ui/`): C++/Qt6 Widgets окно с сохранёнными серверами, чекбоксом редакции IP/ключей, прогрессом, таблицей находок, историей снимков и вкладкой «Изменения» (сравнение с выбранным базовым снимком); запускает `vpslv-core rpc` через `QProcess`. Без браузера и локального HTTP.

## Сборка и запуск

### Go core

```bash
cd core
go test ./...
go vet ./...
go build -o ../bin/vpslv-core ./cmd/vpslv-core

# Проверка сервера по SSH-алиасу (только чтение)
../bin/vpslv-core scan <ssh-alias>
../bin/vpslv-core scan <ssh-alias> --json
../bin/vpslv-core scan <ssh-alias> --redact --out snapshot.json

# Сравнение двух сохранённых снимков из локальной БД
../bin/vpslv-core diff <base-snapshot-id> <new-snapshot-id>
../bin/vpslv-core diff <base-snapshot-id> <new-snapshot-id> --json

# JSON-RPC режим для UI (stdio, по строке JSON на сообщение)
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"handshake","params":{"protocol":"0.1","client":"cli","client_version":"0.1"}}' \
| ../bin/vpslv-core rpc
```

База данных по умолчанию: каталог пользовательских настроек ОС (`vps-logs-viewer/vpslv.db`), файл с правами `0600`. Путь можно переопределить переменной `VPSLV_DB` (например, `VPSLV_DB=:memory:` для одноразового запуска).

### Тесты и fixtures

```bash
cd core
go test ./...
go test -race -shuffle=on -count=1 ./...
go vet ./...

# Golden-снимок парсеров/правил по fixtures/probes/*.txt
go test ./internal/scan -run TestRunFixtureGolden -v

# Короткий fuzz (seed-корпуса также гоняются в обычном go test)
go test -run='^$' -fuzz='^FuzzParseAuthLog$' -fuzztime=15s ./internal/parsers
go test -run='^$' -fuzz='^FuzzParseSSHDConfig$' -fuzztime=15s ./internal/parsers
go test -run='^$' -fuzz='^FuzzServerNDJSON$' -fuzztime=15s ./internal/rpc
```

`fixtures/probes/*.txt` — синтетические обезличенные выводы read-only probes (только RFC 5737 IP и вымышленные имена), `fixtures/golden/snapshot.json` — эталонный снимок. Golden обновляется только вручную командой `VPSLV_UPDATE_GOLDEN=1 go test ./internal/scan -run TestRunFixtureGolden` с просмотром диффа; в CI автообновление запрещено. Подробнее — [fixtures/README.md](fixtures/README.md).

### Qt UI

Нужны CMake ≥ 3.21 и Qt6 Widgets/Test (проверено на Qt 6.8):

```bash
cmake -S ui -B build/ui -G Ninja -DCMAKE_PREFIX_PATH="<путь к Qt6>"
cmake --build build/ui

# UI-тесты (fake core, edge-кейсы JsonRpcClient/core discovery, offscreen)
ctest --test-dir build/ui --output-on-failure

# Контракт UI ↔ реального core (handshake, version, rules.list, server.add/list/remove)
cd core && go build -o ../bin/vpslv-core ./cmd/vpslv-core && cd ..
VPSLV_CORE="$PWD/bin/vpslv-core" QT_QPA_PLATFORM=offscreen \
  ctest --test-dir build/ui --output-on-failure -R tst_real_core
# Без VPSLV_CORE contract-тест локально пропускается (QSKIP); в CI он обязателен.

# Запуск окна; ядро ищется в VPSLV_CORE, рядом с бинарником, в ../../bin/ и PATH
./build/ui/vpslv-ui
# или явно:
VPSLV_CORE="$PWD/bin/vpslv-core" ./build/ui/vpslv-ui
# для отдельной/эфемерной БД:
VPSLV_DB=:memory: VPSLV_CORE="$PWD/bin/vpslv-core" ./build/ui/vpslv-ui
```

Если на macOS Xcode SDK новее Qt и линковка падает с `framework 'AGL' not found`, укажите совместимый SDK: `cmake -S ui -B build/ui -G Ninja -DCMAKE_PREFIX_PATH="<Qt6>" -DCMAKE_OSX_SYSROOT=/path/to/MacOSX15.sdk`.

Требования для локальной сборки: Go 1.27+, OpenSSH и открытый SSH-доступ по алиасу; для UI — CMake ≥ 3.21 и Qt6 Widgets/Test. Для установки готового пакета нужны только ОС из раздела «Установка» и клиент OpenSSH. Никаких изменений на сервере не выполняется.

### Релизы (CD)

Пользовательская установка и требования к ОС описаны в разделе [«Установка»](#установка). Ниже — технические детали релизного процесса.

Релизы публикуются workflow [`.github/workflows/release.yml`](.github/workflows/release.yml) по тегу `v<semver>` (например, `v0.1.0-alpha.1` — prerelease) или запускаются вручную в dry-run режиме без публикации:

```bash
gh workflow run release.yml -f version=0.1.0-alpha.1
```

Workflow проверяет, что коммит находится в `main`, прогоняет `go test`, собирает `vpslv-core` под Linux/macOS (`amd64`/`arm64`) и Windows (`amd64`) с `CGO_ENABLED=0`, `-trimpath` и версией через `-ldflags "-s -w -X main.version=<version>"`, собирает UI-пакеты с bundled Qt для macOS/Windows/Linux, smoke-проверяет запуск и содержимое, создаёт `SHA256SUMS` и provenance attestations (`actions/attest`). Publish-job с `contents: write` идемпотентно создаёт/обновляет GitHub Release (`--generate-notes`).

Артефакты core: `vpslv-core_<version>_linux_{amd64,arm64}.tar.gz`, `vpslv-core_<version>_darwin_{amd64,arm64}.tar.gz`, `vpslv-core_<version>_windows_amd64.zip`.

Артефакты UI (пользователю не нужны Qt и Visual Studio):

- **macOS 13+ (universal x86_64+arm64):** `vpslv-ui_<version>_macos-universal.zip` — распаковать и открыть `vpslv-ui.app` (внутри Qt frameworks и `vpslv-core`).
- **Windows 10 1809+ x64:** `vpslv-ui_<version>_windows-x64.zip` — portable-каталог с `vpslv-ui.exe`, `vpslv-core.exe`, Qt DLL/плагинами и MSVC runtime DLL. Нужен компонент Windows «Клиент OpenSSH» (необязательный компонент Windows 10+).
- **Linux Ubuntu 22.04+ (glibc 2.35+):** `vpslv-ui_<version>_linux-x86_64.AppImage` (`chmod +x` и запуск) и запасной `vpslv-ui_<version>_linux-x86_64.tar.gz` (распаковать и запустить `./AppRun`; тоже с bundled Qt). Если AppImage не запускается без FUSE, используйте tar.gz или `--appimage-extract-and-run`.

В каждом UI-пакете лежат `LICENSE`, `THIRD_PARTY_NOTICES.md` и `LICENSES/LGPL-3.0-only.txt` (Qt 6.8.3, LGPLv3, динамическая линковка). Пакеты macOS/Windows подписываются только при настроенных секретах подписи (`MACOS_CERTIFICATE`, `MACOS_CERTIFICATE_PWD`, `MACOS_KEYCHAIN_PWD`, `APPLE_ID`, `APPLE_APP_SPECIFIC_PASSWORD`, `APPLE_TEAM_ID`); без них пакеты unsigned — Gatekeeper покажет предупреждение («Open Anyway»), SmartScreen — «Подробнее → Выполнить в любом случае».

Проверка после скачивания:

```bash
gh release download <tag>
sha256sum -c SHA256SUMS           # macOS: shasum -a 256 -c SHA256SUMS
gh attestation verify <artifact> --repo VasilevNStas/vps-logs-viewer
```

Локальная проверка упаковки (нужны Go 1.27+, Qt 6.8.3 и инструменты платформы):

```bash
VERSION=0.1.0-test QT_ROOT=/path/to/Qt/6.8.3/macos bash scripts/package-macos.sh
VERSION=0.1.0-test QT_ROOT=/path/to/Qt/6.8.3/msvc2022_64 bash scripts/package-windows.sh
VERSION=0.1.0-test QT_ROOT=/path/to/Qt/6.8.3/gcc_64 bash scripts/package-linux.sh
```

Теги создаются только с зелёного `main`; локальная сборка без `VERSION`/ldflags показывает `0.1.0-dev` (в том числе версия UI по умолчанию). В релизных пакетах версия core и UI берётся из тега: для UI она записывается в `Info.plist` macOS и в handshake `client_version`.

## Что проверяется в первой версии

- действующая конфигурация SSH (`sshd_config` + `sshd_config.d/*.conf`, с учётом `Include` и приоритета первого значения);
- пользователи с UID 0, shell-пользователи, sudo-группа;
- открытые TCP-порты (публичные и локальные);
- фаервол (ufw / firewalld / nftables) — насколько позволяет чтение без root;
- права на `.ssh` и `authorized_keys`;
- cron (пользовательский и системные файлы);
- доступные обновления (apt), включая security;
- Docker-контейнеры;
- журнал SSH (`auth.log`, `secure` или `journalctl`): неудачные/успешные входы, root-входы, sudo;
- сервисы (fail2ban) и базовая информация о системе/ресурсах.

Если журнал недоступен без root, это не ошибка: снимок остаётся валидным, а в отчёт попадает пояснение low-уровня.

## Структура

```
core/                     Go core (CLI + JSON-RPC)
  cmd/vpslv-core/         точка входа
  internal/model/         Snapshot, Event, Finding
  internal/transport/     SSH-транспорт (системный ssh)
  internal/probes/        read-only сбор фактов
  internal/parsers/       парсеры логов/конфигов + тесты
  internal/rules/         правила (rules.json) и движок
  internal/scan/          оркестрация сканирования
  internal/rpc/           JSON-RPC 2.0 поверх stdio + тесты
  internal/storage/       SQLite: профили серверов и история снимков
  internal/diff/          детерминированное сравнение двух снимков
  internal/redact/        редакция IP/ключей
ui/                       Qt6 Widgets UI
  rpc/                    JsonRpcClient поверх QProcess (NDJSON)
  packaging/              Info.plist, .desktop и иконка для релизных пакетов
  tests/                  QTest + fake core + edge JsonRpcClient + contract с реальным core
scripts/                  скрипты упаковки релизов macOS/Windows/Linux
shared/protocol/          описание протокола UI↔core
fixtures/                 синтетические обезличенные примеры probes + golden снимка
THIRD_PARTY_NOTICES.md    уведомления о Qt/LGPLv3
LICENSES/                 текст LGPL-3.0-only
```

## Работа с Git

Ветка `main` защищена (правила действуют и для администраторов):

- прямой push в `main` запрещён — изменения только через Pull Request;
- force push и удаление ветки запрещены;
- требуется линейная история (используется squash merge) и разрешение обсуждений;
- обязательны проверки CI `ci-gate` (агрегирует core и UI на Linux/Windows, staticcheck и actionlint; macOS-job с core и UI запускается на main/nightly/manual и не блокирует PR из-за дефицита GitHub-hosted macOS раннеров) и `security-gate` (govulncheck и dependency-review на PR); ночной запуск дополнительно гоняет короткий fuzz по парсерам и RPC (не блокирует PR);
- после merge ветка PR удаляется автоматически.

Порядок работы:

```bash
git switch -c feature/<short-name> main
# изменения
cd core && go test ./... && go vet ./...

git add <files>
git commit -m "<краткое описание>"
git push -u origin feature/<short-name>
gh pr create --fill
# дождаться CI, затем:
gh pr merge --squash --delete-branch
```

Правила репозитория:

- не коммитить `.opencode/`, `bin/`, реальные логи, снимки, ключи, IP/хосты серверов;
- примеры логов — только обезличенные (`--redact`);
- уязвимости сообщать приватно через GitHub Security Advisories (см. [SECURITY.md](SECURITY.md));
- действия в GitHub Actions закреплены на полный SHA; `GITHUB_TOKEN` имеет права только на чтение.

## Безопасность

- Ядро выполняет только фиксированный набор read-only команд по SSH.
- Ключи и пароли не хранятся в приложении; используется `~/.ssh/config` и ssh-agent.
- Реальные логи и снимки с тестового стенда не коммитятся; для примеров используется `--redact`.
- UI не запускает локальный HTTP-сервер и не использует браузер.
