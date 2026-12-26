# WarpMux

<p align="center"><img src="logo.webp" alt="WarpMux" width="760"></p>

[English](../README.md) | [中文](README.zh-CN.md) | Русский | [العربية](README.ar.md) | [Türkçe](README.tr.md) | [فارسی](README.fa.md)

> **Примечание:** Этот файл создан с помощью автоматического перевода и может содержать неполные или неточные детали. По возможности исправьте неточности или обратитесь к [оригинальной английской версии README](../README.md).

`warpmux` - компактный нативный клиент Cloudflare WARP на языке C11 (статическая сборка для Windows около 3 МБ, версия `v1.1.0`). Он запускает локальные пользовательские прокси HTTP/CONNECT (`127.0.0.1:8085`) и SOCKS5 (`127.0.0.1:8086`) без драйвера TUN ядра, root-доступа или прав администратора.

Поддерживаемые протоколы:
- MASQUE поверх HTTP/2 (TCP/TLS, по умолчанию)
- MASQUE поверх HTTP/3 (QUIC v1 / UDP, CONNECT-IP)
- WireGuard (UDP, Noise IKpsk2)

Примечание: `warpmux` является локальным прокси, а не системным VPN/TUN-драйвером. Направьте браузер, системные настройки прокси, утилиты командной строки (`curl`) или на Android приложение TUN-to-SOCKS5 (NekoBox, v2rayNG, Hiddify) на `127.0.0.1:8085` (HTTP) или `127.0.0.1:8086` (SOCKS5). Установка корневого CA-сертификата не требуется.

## Стабильность и устойчивость соединения

`warpmux` рассчитан на длительную и надежную работу в ограниченных и нестабильных сетях:
- **Переключение между протоколами**: удобный переход между MASQUE HTTP/2 (TCP/TLS), MASQUE HTTP/3 (QUIC v1 / UDP) и WireGuard (UDP) в зависимости от условий сети.
- **Опции обхода DPI**: встроенная фрагментация TLS ClientHello и разделение записи SNI для HTTP/2, профили обфускации пакетов WireGuard `Noize` (`gfw` или пользовательский) и настраиваемый интервал keepalive.
- **Автоматическое сканирование шлюзов**: сканирование подсети Cloudflare MASQUE `/24` для поиска отвечающих узлов вместо зависимости от одного жестко заданного IP.
- **Изоляция независимых профилей**: обычные (`warpmux.toml`, `warpmux-masque.toml`) и Zero Trust (`warpmux-zt.toml`, `warpmux-masque-zt.toml`) учетные данные хранятся в разных файлах, поэтому включение или выключение Zero Trust никогда не перезаписывает и не повреждает ни одну из конфигураций.
- **Низкие накладные расходы**: чистый C11 с `TCP_NODELAY`, кэшированным `SSL_CTX`, настроенными окнами TCP в lwIP (`TCP_WND = 128 * TCP_MSS`, `TCP_SND_BUF = 48 * TCP_MSS`) и очищенными статическими сборками без внешних DLL-зависимостей.

## Установка

### Установка одной командой (Termux, Linux, macOS)

[`warpmux.sh`](https://github.com/onmux/warpmux/blob/main/warpmux.sh) определяет вашу ОС, libc (`glibc` или `musl`) и архитектуру ЦП, скачивает подходящий архив из GitHub Releases, проверяет его хэш SHA-256 и устанавливает `warpmux` в `PATH`:

```bash
curl -fsSL https://raw.githubusercontent.com/onmux/warpmux/main/warpmux.sh -o warpmux.sh && chmod +x warpmux.sh && ./warpmux.sh install
```

Запустите `./warpmux.sh` без аргументов для интерактивного меню или передайте команду напрямую:

```bash
./warpmux.sh install          # установить последний релиз
./warpmux.sh install v1.1.0   # установить конкретный тег
./warpmux.sh reinstall        # принудительно переустановить
./warpmux.sh update           # обновить до более нового релиза
./warpmux.sh status           # показать путь и версию
./warpmux.sh uninstall        # удалить бинарник (сохраняя файлы TOML)
```

В Android (Termux) перед запуском `warpmux` выполните `termux-wake-lock`, чтобы Android не приостанавливал процесс в фоне.

### Готовые бинарные файлы

Архивы релизов и файлы `.sha256` публикуются на странице [Releases](https://github.com/onmux/warpmux/releases):

- Windows: `x86_64` (статическая сборка MinGW-w64 с BoringSSL, ngtcp2, nghttp3, nghttp2, lwIP и cJSON)
- Linux: `x86_64`, `arm64`, `armv7` (`glibc` и `musl`)
- macOS: `arm64`, `x86_64`
- Android (Termux): `arm64`, `armv7`, `x86_64`

В macOS снимите карантин Gatekeeper с неподписанных бинарников:

```bash
xattr -d com.apple.quarantine warpmux
```

## Быстрый старт

1. Запустите `warpmux --menu` (Windows: `.\warpmux.exe --menu`), чтобы открыть компактное консольное меню (умещается в 48 колонок для Termux).
2. Выберите `[1] Start Tunnel Now`. Режим по умолчанию - MASQUE HTTP/2 (TCP/TLS), прослушивающий:
   - HTTP/CONNECT: `127.0.0.1:8085`
   - SOCKS5: `127.0.0.1:8086`
3. Проверьте туннель:

```bash
curl -x http://127.0.0.1:8085 https://www.cloudflare.com/cdn-cgi/trace
curl -x socks5h://127.0.0.1:8086 https://www.cloudflare.com/cdn-cgi/trace
```

Проверьте наличие `warp=on` (или `warp=plus`) в ответе.

## Zero Trust (Cloudflare Teams)

`warpmux` поддерживает полноценную регистрацию в Cloudflare Zero Trust и переключение режима прямо из терминала. Окно браузера или шаг `Inspect` в DevTools не требуются, поэтому один и тот же сценарий удобно работает на Windows, Linux, macOS и Android (Termux).

### Раздельные файлы профилей

Обычные учетные данные и учетные данные Zero Trust хранятся раздельно, чтобы переключение режимов никогда не удаляло и не перезаписывало существующую регистрацию:

| Протокол | Обычный профиль | Профиль Zero Trust |
| :--- | :--- | :--- |
| MASQUE (H2 / H3) | `warpmux-masque.toml` | `warpmux-masque-zt.toml` |
| WireGuard | `warpmux.toml` | `warpmux-zt.toml` |

### Включение и выключение Zero Trust в меню

Откройте `warpmux --menu`, перейдите в `[6] Zero Trust (Teams)` и выберите:
- `[1] Toggle Zero Trust Mode`: переключает между `OFF` (обычный) и `ON` (Zero Trust). В заголовке главного меню отображается активный файл конфигурации и режим, например: `Config : warpmux-masque-zt.toml (Zero Trust)`.
- `[2] Enroll with Service Token`: регистрирует устройство Zero Trust с помощью `CF-Access-Client-Id` и `CF-Access-Client-Secret` (рекомендуется).
- `[3] Enroll with Access JWT`: выполняет регистрацию при вставке необработанного Access JWT или callback URL.
- `[4] Switch Target Protocol`: переключает целевой профиль между `MASQUE` и `WireGuard` внутри меню Zero Trust.
- `[5] Setup Guide`: выводит краткий чеклист настройки Cloudflare One в терминал.

После включения Zero Trust `ON` (или завершения регистрации) вернитесь в главное меню (`[0]`) и нажмите `[1] Start Tunnel Now`, чтобы подключиться с вашей учетной записью Zero Trust. Повторный выбор `[1] Toggle Zero Trust Mode` сразу возвращает режим `OFF` (обычный).

### Настройка Cloudflare One (Service Token)

1. Откройте панель Cloudflare One.
2. Создайте Service Token:
   - Перейдите в **Access controls -> Service credentials -> Service Tokens**.
   - Нажмите **Create Service Token**, задайте имя и скопируйте `CF-Access-Client-Id` и `CF-Access-Client-Secret`.
3. Настройте политику Device Enrollment:
   - Перейдите в **Team & Resources -> Devices -> Management -> Device enrollment -> Manage -> Policies**.
   - Добавьте или измените политику:
     - **Action**: `Service Auth` (ВАЖНО: использование `Allow` вместо `Service Auth` приведет к ошибке HTTP `403` от Cloudflare для Service Token).
     - **Include**: `Service Token` -> выберите созданный токен.
4. Зарегистрируйтесь в `warpmux`:
   - Интерактивное меню: `[6] Zero Trust (Teams) -> [2] Enroll with Service Token`.
   - Или флаги CLI:

```bash
# Регистрация профиля MASQUE Zero Trust (warpmux-masque-zt.toml)
warpmux --zero-trust --zt-team <team> --zt-client-id <CLIENT_ID> --zt-client-secret <CLIENT_SECRET>

# Регистрация профиля WireGuard Zero Trust (warpmux-zt.toml)
warpmux --wg --zero-trust --zt-team <team> --zt-client-id <CLIENT_ID> --zt-client-secret <CLIENT_SECRET>

# Регистрация с помощью необработанного Access JWT или callback URL
warpmux --zero-trust --zt-token <JWT>

# Прямой запуск уже зарегистрированного профиля Zero Trust
warpmux --zero-trust
warpmux --wg --zero-trust
```

Также можно задать переменные окружения: `WARPMUX_ZERO_TRUST=1`, `WARPMUX_ZT_TEAM`, `WARPMUX_ZT_CLIENT_ID`, `WARPMUX_ZT_CLIENT_SECRET` и `WARPMUX_ZT_TOKEN`.

Примечание по безопасности: секреты Service Token и Access JWT используются только во время запроса регистрации, сразу после этого обнуляются в памяти и никогда не записываются в журналы или на диск.

## Сборка из исходного кода

Написано на C11 с флагами `-std=c11 -O2 -Wall -Wextra -Werror -ffunction-sections -fdata-sections`. Собирается с помощью GCC, MinGW-w64 и Clang/Termux.

### Linux / macOS / Termux (Make)

```bash
git clone https://github.com/onmux/warpmux.git
cd warpmux
make all
make test
```

### Windows (MinGW-w64)

```powershell
git clone https://github.com/onmux/warpmux.git
cd warpmux
mingw32-make clean
mingw32-make all
mingw32-make test
```

`make test` собирает и запускает `test_suite` (`test_suite.exe` в Windows), покрывая base64/конфигурацию, маршрутизацию/SNI sniffing, DNS/NAT64, криптографию/JSON регистрации, разбор токена Zero Trust, кодирование MASQUE capsule/varint, SOCKS5 loopback, HTTP `CONNECT` loopback и WireGuard Noise IKpsk2/AEAD.

### CMake (облегченная stripped Release-сборка)

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target warpmux -j
strip build/warpmux
```

### Зависимости: обязательные и опциональные

- Обязательные (включены в репозиторий): `third_party/cjson/` (легковесный парсер JSON).
- Опциональные (только для полных сборок MASQUE H2/H3 + lwIP, загружаются автоматически скриптом `scripts/fetch_deps.sh`): `BoringSSL`, `nghttp2`, `nghttp3`, `ngtcp2` и `lwIP`.
- Без этих опциональных библиотек `warpmux` все равно корректно компилируется с системным OpenSSL в более компактной сборке только с WireGuard.
- Чтобы сначала скачать и собрать все опциональные статические библиотеки, выполните:

```bash
bash scripts/fetch_deps.sh
```

В Release-сборках включены `-ffunction-sections -fdata-sections`, `-Wl,--gc-sections` (`-Wl,-dead_strip` на macOS) и `-s` / `strip` для удаления неиспользуемого кода и отладочных символов. В Windows MinGW-w64 используйте:

```powershell
mingw32-make -j4 LDFLAGS="-s -Wl,--gc-sections -static-libgcc -static-libstdc++"
```

Теги и лицензии сторонних библиотек приведены в [THIRD_PARTY.md](../THIRD_PARTY.md).

## Использование CLI

У каждого флага есть соответствующая переменная окружения `WARPMUX_*`. Флаги CLI имеют приоритет над переменными окружения.

```text
Протокол:
  --masque                 использовать туннель MASQUE (по умолчанию: HTTP/2 поверх TLS)
  --h2, --http2            принудительно MASQUE поверх HTTP/2 (TCP/TLS, по умолчанию)
  --h3, --quic             принудительно MASQUE поверх HTTP/3 (UDP/QUIC v1)
  --wg, --wireguard, --warp
                           использовать туннель WireGuard (UDP)
  --protocol <name>        masque | wg

Zero Trust (Cloudflare Teams):
  --zero-trust, --zt       использовать профиль Zero Trust (-zt.toml) / регистрация
  --zt-team <name>         имя команды из <team>.cloudflareaccess.com
  --zt-client-id <id>      CF-Access-Client-Id (Service Token)
  --zt-client-secret <s>   CF-Access-Client-Secret (Service Token)
  --zt-token <jwt|url>     Access JWT или callback URL

Узел и TLS:
  --peer <ip:port>         принудительный endpoint, пропуск автосканирования
  --wg-peer <ip:port>      принудительный endpoint WireGuard
  --masque-peer <ip:port>  принудительный endpoint MASQUE
  --masque-sni <host>      переопределение TLS SNI (например www.cloudflare.com)
  --quic-v2                включить QUIC v2 (по умолчанию: QUIC v1)
  --no-quic-v2             принудительно QUIC v1
  -4 / -6 / --dual         выбрать IPv4, IPv6 или оба (по умолчанию: -4)
  --ip <v4|v6|both>        явный выбор семейства IP

Обход DPI и опции туннеля:
  --noize <profile>        профиль обфускации пакетов WireGuard (например gfw)
  --keepalive <secs>       интервал keepalive WireGuard в секундах
  --fragment               включить фрагментацию TLS ClientHello (HTTP/2)
  --fragment-sni           разделять запись TLS внутри поля SNI
  --fragment-size <n>      размер фрагмента TLS в байтах
  --fragment-delay <ms>    задержка между фрагментами TLS в миллисекундах
  --insecure               пропустить проверку TLS-сертификата
  --tls-verify             требовать проверку TLS-сертификата

Прокси и маршрутизация:
  --http-proxy <addr:port|off>
                           локальный HTTP/CONNECT прокси (по умолчанию: 127.0.0.1:8085)
  --bind <addr:port>       локальный адрес прослушивания SOCKS5 (по умолчанию: 127.0.0.1:8086)
  --upstream <url>         подключение через upstream прокси socks5:// или http://
  --route-block <list>     блокировать домены, CIDR или порты
  --route-direct <list>    направлять мимо туннеля домены, CIDR или порты
  --mark <n>               установить SO_MARK для исходящих сокетов (Linux)
  --nat64 <spec>           переопределение префикса NAT64
  --serve                  запустить только локальные прокси (без туннеля)

Конфигурация, логи и информация:
  --config <path>          TOML профиля WireGuard (по умолчанию: warpmux.toml)
  --masque-config <path>   TOML профиля MASQUE (по умолчанию: warpmux-masque.toml)
  --stats                  периодически выводить счетчики трафика
  --stats-secs <n>         интервал отчетов статистики в секундах (по умолчанию: 60)
  --log-level <level>      error | warn | info | debug | trace (по умолчанию: info)
  --verbose                сокращение для --log-level debug
  -m, --menu               открыть интерактивное консольное меню
  -v, --version            показать только номер версии и выйти
  --about                  показать версию, описание и URL репозитория
  --flags                  показать компактный список всех флагов и выйти
  -h, --help, help         показать полный текст справки и выйти

Тестовые режимы:
  --masque-h2-test         проверить рукопожатие MASQUE HTTP/2 и выйти
  --masque-h3-test         проверить рукопожатие MASQUE HTTP/3 и выйти
  --wg-test                проверить рукопожатие WireGuard и выйти
  --probe-test             сканировать шлюзы Cloudflare MASQUE /24
  --register-test          зарегистрировать профиль WARP и сохранить TOML
  --trace-test             запросить /cdn-cgi/trace и выйти
  --keygen-test            проверить локальную генерацию ключей X25519/P-256
  --doh-test <domain>      проверить разрешение DNS-over-HTTPS
```

### Примеры

```bash
# MASQUE HTTP/2 с фрагментацией TLS
warpmux --masque --h2 --fragment

# MASQUE HTTP/3 (QUIC v1 / UDP)
warpmux --masque --h3

# WireGuard с профилем Noize gfw
warpmux --wg --noize gfw

# Только SOCKS5 на порту 1080
warpmux --http-proxy off --bind 127.0.0.1:1080

# Проверка рукопожатия с конкретным узлом и SNI
warpmux --masque-h2-test --peer 162.159.198.2:443 --masque-sni www.cloudflare.com

# Сканирование шлюзов Cloudflare MASQUE /24
warpmux --probe-test
```

## Цепочки прокси

`warpmux` можно объединять в цепочки в любом направлении:

1. Приложение -> `warpmux` -> Cloudflare: укажите браузерам, Xray, sing-box, Clash или любому HTTP/SOCKS5-клиенту адрес `127.0.0.1:8085` (HTTP) или `127.0.0.1:8086` (SOCKS5).
2. Приложение -> `warpmux` -> Upstream -> Cloudflare: передайте `--upstream socks5://127.0.0.1:PORT` или `--upstream http://127.0.0.1:PORT` (также настраивается в меню `[5] -> [3]`). Это работает с MASQUE HTTP/2, `--serve`, `--register-test`, `--trace-test` и `--doh-test`. MASQUE HTTP/3 и WireGuard используют UDP и не проходят через TCP HTTP/SOCKS5 upstream.

Если другой инструмент уже использует порт `8085`, измените один из них, например: `warpmux --http-proxy 127.0.0.1:8087`.

## Интерактивное меню (`--menu`)

Форматирование рассчитано на ширину до 48 колонок для Termux:

- `[1] Start Tunnel Now`: запуск с текущими настройками
- `[2] Select Active Mode`: переключение между `masque-h2`, `masque-h3`, `wireguard` или `local-only`
- `[3] Peer, SNI & TLS Settings`: переопределение узла, SNI, семейство IP (`v4`/`v6`/`both`), версия QUIC (`v1`/`v2`), проверка TLS, пути TOML
- `[4] Anti-DPI & Tunnel Options`: профиль Noize (`off`/`gfw`/`custom`), keepalive, фрагментация H2 TLS, разделение H2 SNI, размер фрагмента, задержка
- `[5] Network, Ports & Log Settings`: режим/порты прокси, URL upstream, правила block/direct, NAT64, Linux `SO_MARK`, уровень логов, интервал статистики
- `[6] Zero Trust (Teams)`: переключение Zero Trust `ON`/`OFF`, регистрация с Service Token или Access JWT, выбор целевого протокола (`MASQUE`/`WireGuard`), руководство по настройке
- `[7] Tools & Diagnostics`: тесты рукопожатия H2/H3/WG, сканирование `/24`, регистрация, trace, тест keygen
- `[8] Help & Flags Reference`: компактный список флагов
- `[9] About warpmux`: версия, прослушиваемые адреса, URL репозитория
- `[R] Reset Settings to Defaults`: восстановить значения сеанса по умолчанию (сбрасывает Zero Trust в `OFF`)
- `[0] Close`: выход из меню

Внутри подменю: `0` или `back` поднимает на один уровень вверх, `00` возвращает в главное меню, `Enter` оставляет текущее значение, а `-` очищает текстовое поле. Изменения действуют только в текущем сеансе; для постоянного сохранения используйте флаги CLI или переменные окружения `WARPMUX_*`.

## Формат логов

```text
2026-12-18T09:30:12.415Z | INF | app       | [h2/tcp|UP] warpmux MASQUE H2 tunnel | HTTP 127.0.0.1:8085 | SOCKS5 127.0.0.1:8086
```

Теги транспорта: `h2/tcp`, `h3/qudp`, `wg/udp`, `socks5/tcp`, `init/-`.

## Заметки о производительности и TLS

- Для исходящих TCP-сокетов включен `TCP_NODELAY` (`src/net/socket.c`), чтобы избежать задержек Nagle при TLS-рукопожатиях и фрейминге HTTP/2.
- В `src/tunnel/lwip_port/lwipopts.h` значение `TCP_WND` равно `128 * TCP_MSS` (~156 KiB с масштабированием окна), а `TCP_SND_BUF` равно `48 * TCP_MSS` (~58.5 KiB).
- Соединения без mTLS совместно используют кэшированный `SSL_CTX` (`src/crypto/tls.c`), чтобы не перезагружать системные CA-сертификаты при каждом рукопожатии.
- Полные сборки статически линкуются с BoringSSL, так как `ngtcp2` и колбэки экспорта ключей QUIC TLS 1.3 работают с ним напрямую без внешних DLL.

## Устранение неполадок

- Zero Trust возвращает HTTP `403`: проверьте, что в политике Device enrollment в Cloudflare One используется **Action: `Service Auth`** (а не `Allow`) и включен ваш Service Token.
- Рукопожатие не удается или истекает по таймауту: попробуйте MASQUE HTTP/2 с фрагментацией (`--masque --h2 --fragment --fragment-sni`), проверьте другой SNI (`--masque-sni www.cloudflare.com`) или выберите рабочий узел из `--probe-test`. Для WireGuard попробуйте `--wg --noize gfw`.
- Порт `8085` или `8086` уже занят: переопределите с помощью `--http-proxy 127.0.0.1:8087 --bind 127.0.0.1:8088` или отключите HTTP через `--http-proxy off`.
- Старое поведение после обновления: удалите старый бинарник и пересоберите командой `make clean && make all` (`mingw32-make clean && mingw32-make all` в Windows). Проверьте `warpmux --version`.
- Termux отключается в фоне: выполните `termux-wake-lock` и исключите Termux из оптимизации батареи.

## Сообщения об ошибках и контакты

- Репозиторий: https://github.com/onmux/warpmux
- Issues: https://github.com/onmux/warpmux/issues
- Email: sysmux@gmail.com

## Лицензия

Лицензировано под [Apache License 2.0](../LICENSE). См. [NOTICE](../NOTICE) для информации об авторстве и [THIRD_PARTY.md](../THIRD_PARTY.md) для лицензий сторонних библиотек.
