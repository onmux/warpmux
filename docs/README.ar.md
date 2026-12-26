# WarpMux

<p align="center"><img src="logo.webp" alt="WarpMux" width="760"></p>

[English](../README.md) | [中文](README.zh-CN.md) | [Русский](README.ru.md) | العربية | [Türkçe](README.tr.md) | [فارسی](README.fa.md)

> **ملاحظة:** تم إنشاء هذا المحتوى بواسطة الترجمة التلقائية وقد يحتوي على تفاصيل غير مكتملة أو غير دقيقة. يرجى المساهمة في تصحيحه إن أمكن أو الرجوع إلى [النسخة الإنجليزية الأصلية من README](../README.md).

`warpmux` هو عميل Cloudflare WARP أصلي مدمج مكتوب بلغة C11 (حجم بناء Windows الثابت حوالي 3 ميجابايت، الإصدار `v1.1.0`). يقوم بتشغيل بروكسي محلي HTTP/CONNECT (`127.0.0.1:8085`) و SOCKS5 (`127.0.0.1:8086`) في مساحة المستخدم دون الحاجة إلى تعريف TUN في النواة أو صلاحيات الجذر (root) أو صلاحيات المسؤول.

البروتوكولات المدعومة:
- MASQUE عبر HTTP/2 (TCP/TLS، الافتراضي)
- MASQUE عبر HTTP/3 (QUIC v1 / UDP، CONNECT-IP)
- WireGuard (UDP، Noise IKpsk2)

ملاحظة: `warpmux` هو بروكسي محلي وليس تعريف VPN/TUN للنظام بالكامل. وجّه المتصفح أو إعدادات البروكسي للنظام أو أدوات سطر الأوامر (`curl`) أو على أندرويد تطبيق TUN-to-SOCKS5 (مثل NekoBox أو v2rayNG أو Hiddify) إلى `127.0.0.1:8085` (HTTP) أو `127.0.0.1:8086` (SOCKS5). لا يتطلب شهادة Root CA.

## استقرار الاتصال والمرونة

صُمم `warpmux` لتوفير اتصالات طويلة الأمد وموثوقة عبر الشبكات المقيدة وغير المستقرة:
- **دعم متعدد البروتوكولات**: التبديل بسلاسة بين MASQUE HTTP/2 (TCP/TLS) و MASQUE HTTP/3 (QUIC v1 / UDP) و WireGuard (UDP) بحسب ما تسمح به شبكتك.
- **خيارات النقل المضادة لـ DPI**: تجزئة TLS ClientHello وتقسيم سجل SNI مدمجة لبروتوكول HTTP/2، بالإضافة إلى ملفات تمويه الحزم `Noize` لبروتوكول WireGuard (`gfw` أو مخصصة) وفواصل keepalive قابلة للتعديل.
- **فحص البوابات تلقائياً**: يمسح نطاقات Cloudflare MASQUE `/24` للعثور على نقاط اتصال مستجيبة بدلاً من الاعتماد على عنوان IP ثابت واحد.
- **عزل الهويات المستقل**: تُحفظ هويات الاستخدام العادي (`warpmux.toml` و `warpmux-masque.toml`) وهويات Zero Trust (`warpmux-zt.toml` و `warpmux-masque-zt.toml`) في ملفات منفصلة، لذا فإن تشغيل أو إيقاف Zero Trust لا يستبدل أياً من الإعدادين ولا يعطّله.
- **بيئة تشغيل أصلية منخفضة الاستهلاك**: لغة C11 خالصة مع `TCP_NODELAY` وتخزين `SSL_CTX` مؤقتاً وضبط نوافذ lwIP TCP (`TCP_WND = 128 * TCP_MSS` و `TCP_SND_BUF = 48 * TCP_MSS`) وبناءات ثابتة منقحة بدون أي اعتماديات DLL خارجية.

## التثبيت

### التثبيت بسطر واحد (Termux و Linux و macOS)

يكتشف [`warpmux.sh`](https://github.com/onmux/warpmux/blob/main/warpmux.sh) نظام التشغيل ونوع libc (`glibc` أو `musl`) ومعمارية المعالج، ويحمّل الأرشيف المطابق من GitHub Releases، ويتحقق من بصمة SHA-256، ثم يثبّت `warpmux` في `PATH`:

```bash
curl -fsSL https://raw.githubusercontent.com/onmux/warpmux/main/warpmux.sh -o warpmux.sh && chmod +x warpmux.sh && ./warpmux.sh install
```

شغّل `./warpmux.sh` بدون معاملات لفتح القائمة التفاعلية، أو مرّر أمراً مباشرة:

```bash
./warpmux.sh install          # تثبيت أحدث إصدار
./warpmux.sh install v1.1.0   # تثبيت وسم محدد
./warpmux.sh reinstall        # إعادة التثبيت إجبارياً
./warpmux.sh update           # التحديث إلى إصدار أحدث
./warpmux.sh status           # عرض المسار والإصدار
./warpmux.sh uninstall        # إزالة الملف التنفيذي (مع إبقاء ملفات TOML)
```

على أندرويد (Termux)، نفّذ `termux-wake-lock` قبل تشغيل `warpmux` لمنع النظام من إيقافه في الخلفية.

### الملفات التنفيذية الجاهزة

تُنشر أرشيفات الإصدار وملفات `.sha256` في صفحة [Releases](https://github.com/onmux/warpmux/releases):

- Windows: `x86_64` (بناء ثابت MinGW-w64 مع BoringSSL و ngtcp2 و nghttp3 و nghttp2 و lwIP و cJSON)
- Linux: `x86_64` و `arm64` و `armv7` (`glibc` و `musl`)
- macOS: `arm64` و `x86_64`
- Android (Termux): `arm64` و `armv7` و `x86_64`

على macOS، أزل حجر Gatekeeper من الملفات التنفيذية غير الموقّعة:

```bash
xattr -d com.apple.quarantine warpmux
```

## البدء السريع

1. شغّل `warpmux --menu` (في Windows: `.\warpmux.exe --menu`) لفتح قائمة وحدة التحكم المدمجة (تناسب عرض 48 عموداً في Termux).
2. اختر `[1] Start Tunnel Now`. الوضع الافتراضي هو MASQUE HTTP/2 (TCP/TLS) ويستمع على:
   - HTTP/CONNECT: `127.0.0.1:8085`
   - SOCKS5: `127.0.0.1:8086`
3. اختبر النفق:

```bash
curl -x http://127.0.0.1:8085 https://www.cloudflare.com/cdn-cgi/trace
curl -x socks5h://127.0.0.1:8086 https://www.cloudflare.com/cdn-cgi/trace
```

تحقق من وجود `warp=on` (أو `warp=plus`) في الاستجابة.

## Zero Trust (Cloudflare Teams)

يدعم `warpmux` التسجيل الكامل في Cloudflare Zero Trust والتبديل أثناء التشغيل مباشرة من الطرفية. لا يلزم فتح نافذة متصفح أو خطوة `Inspect` في أدوات المطور، لذا يعمل نفس الأسلوب بسلاسة على Windows و Linux و macOS و Android (Termux).

### ملفات تعريف منفصلة

تُخزّن هويات الاستخدام العادي وهويات Zero Trust بشكل منفصل حتى لا يؤدي تبديل الأوضاع إلى حذف أو استبدال تسجيلك الحالي:

| البروتوكول | ملف الاستخدام العادي | ملف Zero Trust |
| :--- | :--- | :--- |
| MASQUE (H2 / H3) | `warpmux-masque.toml` | `warpmux-masque-zt.toml` |
| WireGuard | `warpmux.toml` | `warpmux-zt.toml` |

### تشغيل / إيقاف Zero Trust في القائمة

افتح `warpmux --menu` وانتقل إلى `[6] Zero Trust (Teams)` واختر:
- `[1] Toggle Zero Trust Mode`: يبدّل بين `OFF` (الاستخدام العادي) و `ON` (Zero Trust). يعرض شريط القائمة الرئيسية ملف الإعداد والوضع النشطين، مثلاً: `Config : warpmux-masque-zt.toml (Zero Trust)`.
- `[2] Enroll with Service Token`: يسجّل جهاز Zero Trust باستخدام `CF-Access-Client-Id` و `CF-Access-Client-Secret` (موصى به).
- `[3] Enroll with Access JWT`: يسجّل بلصق Access JWT خام أو رابط callback.
- `[4] Switch Target Protocol`: يبدّل بين ملفي الهدف `MASQUE` و `WireGuard` داخل قائمة Zero Trust.
- `[5] Setup Guide`: يطبع قائمة تحقق إعداد Cloudflare One السريعة في الطرفية.

بعد تبديل Zero Trust إلى `ON` (أو إتمام التسجيل)، عد إلى القائمة الرئيسية (`[0]`) واضغط `[1] Start Tunnel Now` للاتصال باستخدام هوية Zero Trust. اختيار `[1] Toggle Zero Trust Mode` مجدداً يعيدك فوراً إلى `OFF` (الاستخدام العادي).

### إعداد Cloudflare One (Service Token)

1. افتح لوحة تحكم Cloudflare One.
2. أنشئ Service Token:
   - انتقل إلى **Access controls -> Service credentials -> Service Tokens**.
   - انقر **Create Service Token** وأعطه اسماً، ثم انسخ كلاً من `CF-Access-Client-Id` و `CF-Access-Client-Secret`.
3. اضبط سياسة تسجيل الأجهزة (Device Enrollment):
   - انتقل إلى **Team & Resources -> Devices -> Management -> Device enrollment -> Manage -> Policies**.
   - أضف أو عدّل سياسة بحيث تكون:
     - **Action**: `Service Auth` (مهم: استخدام `Allow` بدلاً من `Service Auth` يجعل Cloudflare يعيد الخطأ HTTP `403` لرموز Service Token).
     - **Include**: `Service Token` -> اختر الرمز الذي أنشأته.
4. سجّل في `warpmux`:
   - القائمة التفاعلية: `[6] Zero Trust (Teams) -> [2] Enroll with Service Token`.
   - أو أعلام سطر الأوامر:

```bash
# تسجيل ملف MASQUE Zero Trust (warpmux-masque-zt.toml)
warpmux --zero-trust --zt-team <team> --zt-client-id <CLIENT_ID> --zt-client-secret <CLIENT_SECRET>

# تسجيل ملف WireGuard Zero Trust (warpmux-zt.toml)
warpmux --wg --zero-trust --zt-team <team> --zt-client-id <CLIENT_ID> --zt-client-secret <CLIENT_SECRET>

# التسجيل باستخدام Access JWT خام أو رابط callback
warpmux --zero-trust --zt-token <JWT>

# تشغيل ملف Zero Trust مسجّل مسبقاً مباشرة
warpmux --zero-trust
warpmux --wg --zero-trust
```

يمكنك أيضاً ضبط متغيرات البيئة: `WARPMUX_ZERO_TRUST=1` و `WARPMUX_ZT_TEAM` و `WARPMUX_ZT_CLIENT_ID` و `WARPMUX_ZT_CLIENT_SECRET` و `WARPMUX_ZT_TOKEN`.

ملاحظة أمنية: تُستخدم أسرار Service Token ورموز Access JWT فقط أثناء طلب التسجيل، وتُمسح من الذاكرة فوراً بعد ذلك، ولا تُسجّل في السجلات أو تُكتب على القرص أبداً.

## البناء من المصدر

مكتوب بلغة C11 باستخدام `-std=c11 -O2 -Wall -Wextra -Werror -ffunction-sections -fdata-sections`. يُبنى باستخدام GCC و MinGW-w64 و Clang/Termux.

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

يبني `make test` ويشغّل `test_suite` (`test_suite.exe` في Windows) التي تغطي base64/الإعدادات، التوجيه/تحليل SNI، DNS/NAT64، التشفير/JSON التسجيل، تحليل رمز Zero Trust، ترميز MASQUE capsule/varint، اختبار SOCKS5 المحلي، اختبار HTTP `CONNECT` المحلي، و WireGuard Noise IKpsk2/AEAD.

### CMake (بناء Release خفيف ومجرّد)

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target warpmux -j
strip build/warpmux
```

### الاعتماديات: الأساسية مقابل الاختيارية

- الأساسية (مضمّنة في المستودع): `third_party/cjson/` (محلل JSON خفيف الوزن).
- الاختيارية (فقط لبناءات MASQUE H2/H3 + lwIP الكاملة، تُجلب تلقائياً بواسطة `scripts/fetch_deps.sh`): `BoringSSL` و `nghttp2` و `nghttp3` و `ngtcp2` و `lwIP`.
- بدون هذه المكتبات الاختيارية، لا يزال `warpmux` يُجمّع بنظافة باستخدام OpenSSL للنظام في بناء أصغر مخصص لـ WireGuard فقط.
- لجلب وبناء جميع المكتبات الثابتة الاختيارية أولاً، نفّذ:

```bash
bash scripts/fetch_deps.sh
```

تفعّل بناءات Release الخيارات `-ffunction-sections -fdata-sections` و `-Wl,--gc-sections` (`-Wl,-dead_strip` في macOS) و `-s` / `strip` لإزالة الشيفرة غير المستخدمة ورموز التنقيح. في Windows MinGW-w64 استخدم:

```powershell
mingw32-make -j4 LDFLAGS="-s -Wl,--gc-sections -static-libgcc -static-libstdc++"
```

للاطلاع على وسوم وتراخيص المكتبات الأصلية، راجع [THIRD_PARTY.md](../THIRD_PARTY.md).

## استخدام CLI

لكل علم متغير بيئة مطابق باسم `WARPMUX_*`. تتفوّق أعلام CLI على متغيرات البيئة.

```text
البروتوكول:
  --masque                 استخدام نفق MASQUE (الافتراضي: HTTP/2 عبر TLS)
  --h2, --http2            فرض MASQUE عبر HTTP/2 (TCP/TLS، الافتراضي)
  --h3, --quic             فرض MASQUE عبر HTTP/3 (UDP/QUIC v1)
  --wg, --wireguard, --warp
                           استخدام نفق WireGuard (UDP)
  --protocol <name>        masque | wg

Zero Trust (Cloudflare Teams):
  --zero-trust, --zt       استخدام ملف Zero Trust (-zt.toml) / التسجيل
  --zt-team <name>         اسم الفريق من <team>.cloudflareaccess.com
  --zt-client-id <id>      CF-Access-Client-Id (Service Token)
  --zt-client-secret <s>   CF-Access-Client-Secret (Service Token)
  --zt-token <jwt|url>     Access JWT أو رابط callback

الخادم و TLS:
  --peer <ip:port>         فرض نقطة الاتصال وتخطي الفحص التلقائي
  --wg-peer <ip:port>      فرض نقطة اتصال WireGuard
  --masque-peer <ip:port>  فرض نقطة اتصال MASQUE
  --masque-sni <host>      تجاوز TLS SNI (مثلاً www.cloudflare.com)
  --quic-v2                تفعيل QUIC v2 (الافتراضي: QUIC v1)
  --no-quic-v2             فرض QUIC v1
  -4 / -6 / --dual         اختيار IPv4 أو IPv6 أو كليهما (الافتراضي: -4)
  --ip <v4|v6|both>        تحديد عائلة IP صراحة

مكافحة DPI وخيارات النفق:
  --noize <profile>        ملف تمويه حزم WireGuard (مثلاً gfw)
  --keepalive <secs>       فاصل keepalive لـ WireGuard بالثواني
  --fragment               تفعيل تجزئة TLS ClientHello (HTTP/2)
  --fragment-sni           تقسيم سجل TLS داخل حقل SNI
  --fragment-size <n>      حجم قطعة تجزئة TLS بالبايت
  --fragment-delay <ms>    التأخير بين قطع TLS بالمللي ثانية
  --insecure               تخطي التحقق من شهادة TLS
  --tls-verify             فرض التحقق من شهادة TLS

البروكسي والتوجيه:
  --http-proxy <addr:port|off>
                           بروكسي HTTP/CONNECT المحلي (الافتراضي: 127.0.0.1:8085)
  --bind <addr:port>       عنوان استماع SOCKS5 المحلي (الافتراضي: 127.0.0.1:8086)
  --upstream <url>         الاتصال عبر بروكسي upstream بصيغة socks5:// أو http://
  --route-block <list>     حظر نطاقات أو CIDR أو منافذ
  --route-direct <list>    تجاوز النفق لنطاقات أو CIDR أو منافذ
  --mark <n>               تعيين SO_MARK للمقابس الصادرة (Linux)
  --nat64 <spec>           تجاوز بادئة NAT64
  --serve                  تشغيل البروكسيات المحلية فقط (بدون نفق)

الإعدادات والسجلات والمعلومات:
  --config <path>          ملف TOML لهوية WireGuard (الافتراضي: warpmux.toml)
  --masque-config <path>   ملف TOML لهوية MASQUE (الافتراضي: warpmux-masque.toml)
  --stats                  تسجيل عدادات حركة المرور دورياً
  --stats-secs <n>         فاصل تقارير الإحصاءات بالثواني (الافتراضي: 60)
  --log-level <level>      error | warn | info | debug | trace (الافتراضي: info)
  --verbose                اختصار لـ --log-level debug
  -m, --menu               فتح القائمة التفاعلية في الطرفية
  -v, --version            عرض رقم الإصدار فقط والخروج
  --about                  عرض الإصدار والوصف ورابط المستودع
  --flags                  عرض قائمة مضغوطة بجميع الأعلام والخروج
  -h, --help, help         عرض نص المساعدة الكامل والخروج

أوضاع الاختبار:
  --masque-h2-test         التحقق من مصافحة MASQUE HTTP/2 والخروج
  --masque-h3-test         التحقق من مصافحة MASQUE HTTP/3 والخروج
  --wg-test                التحقق من مصافحة WireGuard والخروج
  --probe-test             فحص بوابات Cloudflare MASQUE /24
  --register-test          تسجيل هوية WARP وحفظ TOML
  --trace-test             جلب /cdn-cgi/trace والخروج
  --keygen-test            التحقق من توليد مفاتيح X25519/P-256 محلياً
  --doh-test <domain>      اختبار دقة DNS-over-HTTPS
```

### أمثلة

```bash
# MASQUE HTTP/2 مع تجزئة TLS
warpmux --masque --h2 --fragment

# MASQUE HTTP/3 (QUIC v1 / UDP)
warpmux --masque --h3

# WireGuard مع ملف Noize gfw
warpmux --wg --noize gfw

# SOCKS5 فقط على المنفذ 1080
warpmux --http-proxy off --bind 127.0.0.1:1080

# اختبار المصافحة مع خادم و SNI محددين
warpmux --masque-h2-test --peer 162.159.198.2:443 --masque-sni www.cloudflare.com

# فحص بوابات Cloudflare MASQUE /24
warpmux --probe-test
```

## ربط البروكسيات (Proxy Chaining)

يمكنك ربط `warpmux` في أي اتجاه:

1. التطبيق -> `warpmux` -> Cloudflare: وجّه المتصفحات أو Xray أو sing-box أو Clash أو أي عميل HTTP/SOCKS5 إلى `127.0.0.1:8085` (HTTP) أو `127.0.0.1:8086` (SOCKS5).
2. التطبيق -> `warpmux` -> Upstream -> Cloudflare: مرّر `--upstream socks5://127.0.0.1:PORT` أو `--upstream http://127.0.0.1:PORT` (متاح أيضاً في القائمة `[5] -> [3]`). يعمل هذا مع MASQUE HTTP/2 و `--serve` و `--register-test` و `--trace-test` و `--doh-test`. يستخدم MASQUE HTTP/3 و WireGuard بروتوكول UDP ولا يمرّان عبر بروكسيات TCP HTTP/SOCKS5 الصاعدة.

إذا كانت أداة أخرى تستخدم المنفذ `8085` مسبقاً، فغيّر أحدهما، مثلاً: `warpmux --http-proxy 127.0.0.1:8087`.

## القائمة التفاعلية (`--menu`)

منسّقة لتناسب 48 عموداً لـ Termux:

- `[1] Start Tunnel Now`: البدء بالإعدادات الحالية
- `[2] Select Active Mode`: التبديل بين `masque-h2` أو `masque-h3` أو `wireguard` أو `local-only`
- `[3] Peer, SNI & TLS Settings`: تجاوز الخادم و SNI وعائلة IP (`v4`/`v6`/`both`) وإصدار QUIC (`v1`/`v2`) والتحقق من TLS ومسارات TOML
- `[4] Anti-DPI & Tunnel Options`: ملف Noize (`off`/`gfw`/`custom`) و keepalive وتجزئة H2 TLS وتقسيم H2 SNI وحجم القطعة والتأخير
- `[5] Network, Ports & Log Settings`: وضع ومنافذ البروكسي ورابط upstream وقواعد الحظر/المباشر و NAT64 و Linux `SO_MARK` ومستوى السجل وفاصل الإحصاءات
- `[6] Zero Trust (Teams)`: تشغيل/إيقاف Zero Trust، التسجيل بـ Service Token أو Access JWT، تبديل البروتوكول المستهدف (`MASQUE`/`WireGuard`)، دليل الإعداد
- `[7] Tools & Diagnostics`: اختبارات مصافحة H2/H3/WG، فحص `/24`، التسجيل، trace، اختبار keygen
- `[8] Help & Flags Reference`: قائمة الأعلام المضغوطة
- `[9] About warpmux`: الإصدار، المستمعون، رابط المستودع
- `[R] Reset Settings to Defaults`: استعادة قيم الجلسة الافتراضية (يعيد مفتاح Zero Trust إلى `OFF`)
- `[0] Close`: الخروج من القائمة

داخل القوائم الفرعية: `0` أو `back` يصعد مستوى واحداً، و `00` يعود إلى القائمة الرئيسية، و `Enter` يبقي القيمة الحالية، و `-` يمسح الحقل النصي. تسري التغييرات على الجلسة الحالية فقط؛ استخدم أعلام CLI أو متغيرات البيئة `WARPMUX_*` لجعلها دائمة.

## تنسيق السجل

```text
2026-12-18T09:30:12.415Z | INF | app       | [h2/tcp|UP] warpmux MASQUE H2 tunnel | HTTP 127.0.0.1:8085 | SOCKS5 127.0.0.1:8086
```

وسوم النقل: `h2/tcp` و `h3/qudp` و `wg/udp` و `socks5/tcp` و `init/-`.

## ملاحظات حول الأداء و TLS

- تم تفعيل `TCP_NODELAY` على مقابس TCP الصادرة (`src/net/socket.c`) لتجنب تأخيرات Nagle أثناء مصافحات TLS وتأطير HTTP/2.
- في `src/tunnel/lwip_port/lwipopts.h`، تبلغ قيمة `TCP_WND` نحو `128 * TCP_MSS` (~156 KiB مع تحجيم النافذة) و `TCP_SND_BUF` نحو `48 * TCP_MSS` (~58.5 KiB).
- تشترك اتصالات غير mTLS في `SSL_CTX` مخزّن مؤقتاً (`src/crypto/tls.c`) لتجنب إعادة تحميل شهادات CA للنظام في كل مصافحة.
- ترتبط البناءات الكاملة بشكل ثابت مع BoringSSL لأن `ngtcp2` واستدعاءات تصدير مفاتيح QUIC TLS 1.3 تعمل معه مباشرة دون الحاجة إلى مكتبات DLL خارجية وقت التشغيل.

## استكشاف الأخطاء وإصلاحها

- خطأ HTTP `403` في Zero Trust: تحقق من أن سياسة Device enrollment في Cloudflare One تستخدم **Action: `Service Auth`** (وليس `Allow`) وتتضمن رمز Service Token الخاص بك.
- فشل المصافحة أو انتهاء المهلة: جرّب MASQUE HTTP/2 مع التجزئة (`--masque --h2 --fragment --fragment-sni`)، أو اختبر SNI مختلفاً (`--masque-sni www.cloudflare.com`)، أو اختر خادماً عاملاً من `--probe-test`. لـ WireGuard جرّب `--wg --noize gfw`.
- المنفذ `8085` أو `8086` مستخدم بالفعل: تجاوزه بـ `--http-proxy 127.0.0.1:8087 --bind 127.0.0.1:8088` أو عطّل HTTP بـ `--http-proxy off`.
- سلوك قديم بعد التحديث: احذف الملف التنفيذي القديم وأعد البناء باستخدام `make clean && make all` (`mingw32-make clean && mingw32-make all` في Windows). تحقق من `warpmux --version`.
- توقف Termux في الخلفية: شغّل `termux-wake-lock` واستثنِ Termux من تحسين البطارية.

## الإبلاغ عن الأخطاء والتواصل

- المستودع: https://github.com/onmux/warpmux
- Issues: https://github.com/onmux/warpmux/issues
- البريد الإلكتروني: sysmux@gmail.com

## الترخيص

مرخّص بموجب [Apache License 2.0](../LICENSE). راجع [NOTICE](../NOTICE) للإسناد و [THIRD_PARTY.md](../THIRD_PARTY.md) لتراخيص المكتبات الخارجية.
