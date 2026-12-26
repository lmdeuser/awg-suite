# AWG Suite для Android

**Языки:** [English](README.md) | Русский

**Бесплатный open-source VPN-клиент для Android со встроенной блокировкой рекламы, умной маршрутизацией и нулевой телеметрией.**

> **Примечание:** AWG Suite является независимым open-source проектом. Он **не** связан с [AmneziaVPN](https://amnezia.org/), не спонсируется и не одобряется компанией Amnezia.
> Этот репозиторий на GitHub является **публичным зеркалом только для чтения** (разделы Issues, Pull Requests и Wiki отключены; см. [PUBLIC_SNAPSHOT.md](PUBLIC_SNAPSHOT.md)).

[**Скачать последний APK (Releases)**](https://github.com/lmdeuser/awg-suite/releases/latest) | [Скриншоты](#скриншоты) | [Быстрый старт](#быстрый-старт) | [Глоссарий](#глоссарий-что-означают-термины) | [Политика безопасности](SECURITY.ru.md) | [Сборка из исходников](#для-разработчиков-воспроизводимая-сборка)

---

## Зачем нужен AWG Suite?

Android разрешает одновременно работать только **одному** VPN-приложению (правило платформы [Android VpnService](https://developer.android.com/reference/android/net/VpnService)). Обычно это значит, что приходится выбирать между VPN-клиентом и локальным блокировщиком рекламы.

AWG Suite совмещает VPN и блокировщик рекламы в одном лёгком тёмном ([AMOLED](https://en.wikipedia.org/wiki/AMOLED)) Android-приложении **без рекламы, аналитики и слежки Google Play Services**:

- **Работает с [Amnezia Premium](https://amnezia.org/en/premium) и собственными серверами ([Self-Hosted](https://en.wikipedia.org/wiki/Self-hosting_(web_services))):**
  - Подключение по [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go) 1.0-3.1, транспортам Phase 2 (VLESS + Reality, Shadowsocks AEAD, Trojan TLS) и 2-hop Double VPN (`hop1` + `hop2`).
  - Более 50 стран с поиском, списком избранного и проверкой задержки (`мс`).
  - Управление ключом подписки и слотами устройств или развёртывание и управление пирами на собственном [VPS](https://en.wikipedia.org/wiki/Virtual_private_server) по [SSH](https://en.wikipedia.org/wiki/Secure_Shell).
  - Импорт ключей, `vless://` / `ss://` / `trojan://` / Xray JSON и HTTPS-подписок встроенным сканером [QR-кодов](https://en.wikipedia.org/wiki/QR_code) или из галереи.
- **Встроенная блокировка рекламы и трекеров (второе приложение не нужно):**
  - На базе [AdGuard DnsLibs](https://github.com/AdguardTeam/DnsLibs) (тот же open-source DNS-фильтр, что использует AdGuard) и [Unbound](https://nlnetlabs.nl/projects/unbound/about/) ([DNS](https://en.wikipedia.org/wiki/Domain_Name_System)-резолвер с поддержкой [DNSSEC](https://en.wikipedia.org/wiki/Domain_Name_System_Security_Extensions) и шифрованного [DNS-over-TLS](https://en.wikipedia.org/wiki/DNS_over_TLS)).
  - Включает **Kill Switch** (с безопасной паузой по TTL), L4-файрвол по приложениям для Wi-Fi/сотовой сети, опциональную локальную HTTPS/косметическую фильтрацию (уникальный CA устройства `0600`, банки и pinned-приложения всегда в обходе) и журнал DNS-запросов **только в ОЗУ**.
- **Умная маршрутизация (Split Tunneling):**
  - Выбирайте, какие приложения, сайты (домены) или IP-адреса идут через VPN, а какие подключаются напрямую.
  - Необязательная **автомаршрутизация** автоматически оставляет локальные банковские и торговые приложения и домены работающими напрямую, не затирая ручные правила.
  - Необязательный **автообход доверенной домашней сети** приостанавливает VPN-туннель, когда вы находитесь в доверенной домашней сети.
- **Инструменты приватности и проверка сети в одно касание:**
  - **Нулевая телеметрия:** без аналитики, сборщиков отчётов о сбоях, рекламных SDK и проприетарных библиотек Google.
  - **Fake GPS:** необязательная подмена геолокации в соответствии с выбранной страной VPN с проверкой согласованности часового пояса и языка.
  - **Встроенный аудит сети и утечек:** проверка страны выхода, утечек DNS / [IPv6](https://en.wikipedia.org/wiki/IPv6) / [DoH](https://en.wikipedia.org/wiki/DNS_over_HTTPS), блокировки рекламы и доступности AI-сервисов в одно касание.

---

## Скриншоты

Сняты на Android 15 (`arm64-v8a`) без ключей, IP-адресов и персональных данных.

| Главная | Серверы | Маршруты | Защита | Настройки |
|---|---|---|---|---|
| ![Главная](docs/screenshots/01-home.png) | ![Серверы](docs/screenshots/02-servers.png) | ![Маршруты](docs/screenshots/03-routes.png) | ![Защита](docs/screenshots/04-protection.png) | ![Настройки](docs/screenshots/05-settings.png) |

---

## Быстрый старт

### Системные требования
- **Android 13+ (основная сборка):** версия 13 или новее (`minSdk 33`, 64-битные устройства `arm64-v8a` с выравниванием под 16 КБ страницы; рекомендуется от 4 ГБ ОЗУ).
- **Android 10-12 (отдельные сборки):** отдельные APK под Android 10+ (`minSdk 29`) для 64-битных (`arm64-v8a`) и 32-битных (`armeabi-v7a`) устройств (оптимизированы под устройства с 2-3 ГБ ОЗУ: автовыбор компактного кеша резолвера и собственные AMOLED-переключатели, устойчивые к OEM Force Dark).
- **Память и Root:** не менее 300 МБ свободного места. Root **не** требуется (работает на обычных телефонах с заблокированным загрузчиком).

### Шаги установки
1. **Скачайте APK** со [страницы Releases](https://github.com/lmdeuser/awg-suite/releases/latest) (файл можно проверить по приложенному `SHA256SUMS.txt`).
2. **Отключите любое другое активное VPN-приложение** в том же профиле Android (Android допускает только одно активное VPN-подключение).
3. **Выключите [Android Private DNS](https://source.android.com/docs/core/connect/private-dns):** *Настройки -> Сеть и интернет -> Частный DNS -> Выкл.* Это позволит встроенному блокировщику рекламы и шифрованному DNS-резолверу AWG Suite корректно фильтровать запросы (та же рекомендация, что и у AdGuard).
4. **Добавьте ключ или сервер:** откройте AWG Suite, перейдите в **Серверы** (или меню в правом верхнем углу) и отсканируйте [QR-код AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go) / [Amnezia Premium](https://amnezia.org/en/premium), вставьте ключ или конфигурацию либо добавьте собственный SSH-сервер.
5. **Нажмите большую кнопку питания** на главном экране и подтвердите запрос разрешения VPN Android.

*(При необходимости: для Fake GPS включите режим «Для разработчиков» в настройках Android и выберите AWG Suite в пункте «Выбрать приложение для подмены геолокации».)*

---

## Глоссарий: что означают термины

Впервые сталкиваетесь с VPN и сетевыми терминами? Вот что означает каждая функция простыми словами:

- **[VPN](https://en.wikipedia.org/wiki/Virtual_private_network) (виртуальная частная сеть):** создаёт шифрованный туннель между телефоном и удалённым сервером, чтобы интернет-провайдер и публичные сети Wi-Fi не могли видеть и блокировать ваш трафик.
- **[WireGuard](https://www.wireguard.com/) и [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-go):** WireGuard является современным быстрым VPN-протоколом. AmneziaWG добавляет поверх него обфускацию трафика, чтобы сети не могли легко его распознать и заблокировать.
- **DNS-фильтрация / блокировка рекламы:** прежде чем телефон откроет сайт или загрузит рекламу, он запрашивает у DNS адрес сервера. AWG Suite блокирует адреса рекламы и трекеров на этом этапе, до загрузки.
- **[Split Tunneling](https://en.wikipedia.org/wiki/Split_tunneling) (умная маршрутизация):** позволяет пускать одни приложения или сайты через VPN, а локальные приложения (банки, доставку) оставлять напрямую, чтобы они продолжали работать.
- **[Kill Switch](https://en.wikipedia.org/wiki/Internet_kill_switch#VPN_kill_switch):** автоматически блокирует интернет при неожиданном обрыве VPN, чтобы реальный IP-адрес не утёк.
- **[Private DNS](https://source.android.com/docs/core/connect/private-dns) / [DoT](https://en.wikipedia.org/wiki/DNS_over_TLS) / [DoH](https://en.wikipedia.org/wiki/DNS_over_HTTPS):** способы шифрования DNS-запросов. Отключение системного Private DNS позволяет AWG Suite обрабатывать шифрованные DNS-запросы внутри приложения вместе с блокировкой рекламы.
- **Нулевая телеметрия:** приложение никогда не отправляет наружу статистику использования, идентификаторы устройства или журналы сбоев.
- **Собственный [VPS](https://en.wikipedia.org/wiki/Virtual_private_server) (Self-Hosted):** ваш арендованный виртуальный сервер, на который вы сами устанавливаете AmneziaWG вместо подписки.
- **AMOLED-тема:** использует чисто чёрные пиксели (`#000000`), которые на OLED/AMOLED-экранах полностью отключаются, экономя заряд батареи и снижая утомляемость глаз.

---

## Open-source компоненты и лицензия

AWG Suite распространяется под лицензией **[GNU General Public License v3.0 only (GPL-3.0-only)](LICENSE)** ([официальный текст GNU](https://www.gnu.org/licenses/gpl-3.0.en.html)).

Основные open-source библиотеки собраны из закреплённых и проверенных по SHA-256 исходных архивов (см. [vendor/MANIFEST](vendor/MANIFEST)):

| Компонент | Назначение | Лицензия |
|---|---|---|
| [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go) | Движок туннеля AmneziaWG 1.0-3.1 | MIT |
| [libagw](https://github.com/amnezia-vpn/libagw) | Клиент API Amnezia Gateway и отказоустойчивого переключения | GPL-3.0-only |
| [AdGuard DnsLibs](https://github.com/AdguardTeam/DnsLibs) | Нативный C++ DNS-фильтр рекламы и трекеров | Apache-2.0 |
| [Unbound](https://nlnetlabs.nl/projects/unbound/about/) + [OpenSSL](https://www.openssl.org/) + [libevent](https://libevent.org/) | Резолвер с проверкой DNSSEC и поддержкой DNS-over-TLS | BSD-3-Clause / Apache-2.0 |
| [lwIP](https://savannah.nongnu.org/projects/lwip/) | Встроенный TCP/IP-стек для `tun0` | BSD-3-Clause |
| [libsodium](https://doc.libsodium.org/) | Современная криптография (X25519 / AEAD) | ISC |
| [quirc](https://github.com/dlbeer/quirc) | Офлайн-декодер QR-кодов | ISC |

---

## Для разработчиков: воспроизводимая сборка

<details>
<summary>Архитектура, host-тесты и этапы офлайн-сборки Android APK</summary>

### Архитектура
- Чистое нативное ядро на C++20 (`core/`), собираемое с помощью [Android NDK](https://developer.android.com/ndk) в `libawgcore.so`.
- Единый Go-архив (`app/go/awgbridge`) для AmneziaWG, Gateway и SSH ([ADR 0002](docs/decisions/0002-dnslibs-and-single-go-archive.md)).
- Интерфейс на чистом Android SDK (`app/app/src/main/java/dev/awg/suite/`) без Compose, Material, Firebase и GMS ([docs/api-contracts.md](docs/api-contracts.md)).
- Полная спецификация и архитектурные решения: [SPEC.md](SPEC.md), [docs/decisions/](docs/decisions/), [docs/port-ledger.md](docs/port-ledger.md), [PUBLIC_SNAPSHOT.md](PUBLIC_SNAPSHOT.md).

### Требования к сборке
Linux-хост `x86_64`, Android SDK (`ANDROID_HOME`) + NDK `30.0.16248370`, CMake `4.1+`, Ninja, JDK 21, Gradle `9.6+`, Go `1.27+`, Clang/LLVM, Python `3.11+`.

### Команды
```bash
# 1. Скачать и проверить по SHA-256 все закреплённые сторонние архивы
export AWG_VENDOR_CACHE="$PWD/.vendor-cache"
export AWG_SCRATCH="/var/tmp"
python3 -B tools/vendor_manifest.py fetch --cache "$AWG_VENDOR_CACHE"

# 2. Запустить статические проверки, проверки слоёв, zero-telemetry, parity-векторы (540 кейсов) и C++ ASan/UBSan host-тесты
GATE_STRICT=1 tools/gate.sh host

# 3. Запустить Android unit-тесты, проверку нулевой телеметрии и собрать основной release APK под Android 13+ arm64-v8a (16 КБ страницы)
#    (Опционально: передай -PAWG_GATEWAY_CONFIG=/path/to/gateway-config.json, чтобы вшить bootstrap шлюза на этапе сборки,
#     либо импортируй gateway-config.json прямо через UI приложения.)
gradle -p app :app:testDebugUnitTest :app:verifyZeroTelemetry :app:assembleRelease --console=plain

# 4. (Опционально) Собрать отдельные release APK под Android 10+ (minSdk 29) для arm64-v8a или 32-битного armeabi-v7a
gradle -p app -PAWG_MIN_SDK=29 -PAWG_ABIS=arm64-v8a :app:assembleRelease --console=plain
gradle -p app -PAWG_MIN_SDK=29 -PAWG_ABIS=armeabi-v7a :app:assembleRelease --console=plain
```

</details>
