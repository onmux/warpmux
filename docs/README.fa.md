# WarpMux

<p align="center"><img src="logo.webp" alt="WarpMux" width="760"></p>

[English](../README.md) | [中文](README.zh-CN.md) | [Русский](README.ru.md) | [العربية](README.ar.md) | [Türkçe](README.tr.md) | فارسی

> **توجه:** محتوای این صفحه با ترجمه خودکار ایجاد شده است و ممکن است شامل جزئیات ناقص یا نادقیق باشد. در صورت امکان آن را اصلاح کنید یا [نسخه اصلی انگلیسی README](../README.md) را مطالعه فرمایید.

`warpmux` یک کلاینت فشرده و بومی Cloudflare WARP به زبان C11 است (حجم بیلد استاتیک ویندوز حدود ۳ مگابایت، نسخه `v1.1.0`). این برنامه بدون نیاز به درایور TUN کرنل، دسترسی root یا مجوز ادمین، پراکسی‌های محلی HTTP/CONNECT (`127.0.0.1:8085`) و SOCKS5 (`127.0.0.1:8086`) را در فضای کاربر اجرا می‌کند.

پروتکل‌های پشتیبانی‌شده:
- MASQUE روی HTTP/2 (TCP/TLS، پیش‌فرض)
- MASQUE روی HTTP/3 (QUIC v1 / UDP، CONNECT-IP)
- WireGuard (UDP، Noise IKpsk2)

نکته: `warpmux` یک پراکسی محلی است، نه درایور VPN/TUN کل سیستم. مرورگر، تنظیمات پراکسی سیستم، ابزارهای خط فرمان (`curl`) یا در اندروید یک برنامه TUN-to-SOCKS5 (مانند NekoBox، v2rayNG یا Hiddify) را روی `127.0.0.1:8085` (HTTP) یا `127.0.0.1:8086` (SOCKS5) تنظیم کنید. نیازی به نصب گواهی Root CA نیست.

## پایداری اتصال و مقاومت

`warpmux` برای ایجاد اتصال‌های پایدار و طولانی‌مدت در شبکه‌های محدود و ناپایدار طراحی شده است:
- **پشتیبانی چندپروتکلی**: جابه‌جایی روان میان MASQUE HTTP/2 (TCP/TLS)، MASQUE HTTP/3 (QUIC v1 / UDP) و WireGuard (UDP) بسته به شرایطی که شبکه شما اجازه می‌دهد.
- **گزینه‌های انتقال ضد DPI**: تکه‌تکه کردن داخلی TLS ClientHello و شکستن رکورد SNI برای HTTP/2، به‌همراه پروفایل‌های مبهم‌سازی بسته `Noize` برای WireGuard (`gfw` یا سفارشی) و بازه‌های قابل تنظیم keepalive.
- **اسکن خودکار گیت‌وی**: رنج `/24` سرویس Cloudflare MASQUE را اسکن می‌کند تا سرورهای پاسخ‌گو را پیدا کند، به‌جای اینکه فقط به یک IP ثابت وابسته باشد.
- **جداسازی مستقل هویت‌ها**: هویت‌های نسخه عادی (`warpmux.toml` و `warpmux-masque.toml`) و نسخه Zero Trust (`warpmux-zt.toml` و `warpmux-masque-zt.toml`) در فایل‌های جداگانه ذخیره می‌شوند، بنابراین روشن یا خاموش کردن Zero Trust هیچ‌کدام از تنظیمات را بازنویسی یا خراب نمی‌کند.
- **محیط اجرای بومی کم‌مصرف**: زبان خالص C11 با فعال‌سازی `TCP_NODELAY`، کش کردن `SSL_CTX`، پنجره‌های TCP تنظیم‌شده در lwIP (`TCP_WND = 128 * TCP_MSS` و `TCP_SND_BUF = 48 * TCP_MSS`) و بیلدهای استاتیک سبک بدون هیچ وابستگی خارجی به DLL.

## نصب

### نصب تک‌خطی (Termux، Linux، macOS)

اسکریپت [`warpmux.sh`](https://github.com/onmux/warpmux/blob/main/warpmux.sh) سیستم‌عامل، نوع libc (`glibc` یا `musl`) و معماری پردازنده شما را تشخیص می‌دهد، فایل فشرده مناسب را از GitHub Releases دانلود می‌کند، هش SHA-256 آن را بررسی می‌کند و `warpmux` را در `PATH` نصب می‌نماید:

```bash
curl -fsSL https://raw.githubusercontent.com/onmux/warpmux/main/warpmux.sh -o warpmux.sh && chmod +x warpmux.sh && ./warpmux.sh install
```

برای باز شدن منوی تعاملی، `./warpmux.sh` را بدون آرگومان اجرا کنید یا دستور را مستقیماً وارد نمایید:

```bash
./warpmux.sh install          # نصب آخرین نسخه
./warpmux.sh install v1.1.0   # نصب تگ مشخص
./warpmux.sh reinstall        # نصب مجدد اجباری
./warpmux.sh update           # به‌روزرسانی به نسخه جدیدتر
./warpmux.sh status           # نمایش مسیر و نسخه
./warpmux.sh uninstall        # حذف فایل اجرایی (حفظ فایل‌های TOML)
```

در اندروید (Termux)، قبل از اجرای `warpmux` دستور `termux-wake-lock` را اجرا کنید تا اندروید برنامه را در پس‌زمینه متوقف نکند.

### فایل‌های اجرایی آماده

آرشیوهای نسخه و فایل‌های `.sha256` در صفحه [Releases](https://github.com/onmux/warpmux/releases) منتشر می‌شوند:

- Windows: `x86_64` (باینری استاتیک MinGW-w64 همراه با BoringSSL، ngtcp2، nghttp3، nghttp2، lwIP و cJSON)
- Linux: `x86_64`، `arm64`، `armv7` (`glibc` و `musl`)
- macOS: `arm64`، `x86_64`
- Android (Termux): `arm64`، `armv7`، `x86_64`

در macOS، قرنطینه Gatekeeper را از روی باینری‌های امضانشده حذف کنید:

```bash
xattr -d com.apple.quarantine warpmux
```

## شروع سریع

1. دستور `warpmux --menu` (در ویندوز: `.\warpmux.exe --menu`) را اجرا کنید تا منوی فشرده کنسول (سازگار با عرض ۴۸ ستون Termux) باز شود.
2. گزینه `[1] Start Tunnel Now` را انتخاب کنید. حالت پیش‌فرض MASQUE HTTP/2 (TCP/TLS) است و روی این آدرس‌ها گوش می‌دهد:
   - HTTP/CONNECT: `127.0.0.1:8085`
   - SOCKS5: `127.0.0.1:8086`
3. تونل را تست کنید:

```bash
curl -x http://127.0.0.1:8085 https://www.cloudflare.com/cdn-cgi/trace
curl -x socks5h://127.0.0.1:8086 https://www.cloudflare.com/cdn-cgi/trace
```

وجود `warp=on` (یا `warp=plus`) را در پاسخ بررسی کنید.

## Zero Trust (Cloudflare Teams)

`warpmux` از ثبت‌نام کامل Cloudflare Zero Trust و تغییر حالت در لحظه به‌صورت مستقیم از ترمینال پشتیبانی می‌کند. هیچ نیازی به پنجره مرورگر یا مرحله `Inspect` در DevTools نیست، بنابراین دقیقاً همان روند روی Windows، Linux، macOS و Android (Termux) به سادگی کار می‌کند.

### فایل‌های پروفایل جداگانه

هویت‌های نسخه عادی و Zero Trust به‌صورت جداگانه ذخیره می‌شوند تا تغییر حالت هرگز ثبت‌نام قبلی شما را حذف یا بازنویسی نکند:

| پروتکل | پروفایل عادی | پروفایل Zero Trust |
| :--- | :--- | :--- |
| MASQUE (H2 / H3) | `warpmux-masque.toml` | `warpmux-masque-zt.toml` |
| WireGuard | `warpmux.toml` | `warpmux-zt.toml` |

### فعال / غیرفعال کردن Zero Trust در منو

`warpmux --menu` را باز کنید، به `[6] Zero Trust (Teams)` بروید و انتخاب کنید:
- `[1] Toggle Zero Trust Mode`: بین `OFF` (عادی) و `ON` (Zero Trust) جابه‌جا می‌شود. هدر منوی اصلی فایل پیکربندی و حالت فعال را نمایش می‌دهد، برای مثال: `Config : warpmux-masque-zt.toml (Zero Trust)`.
- `[2] Enroll with Service Token`: یک دستگاه Zero Trust را با استفاده از `CF-Access-Client-Id` و `CF-Access-Client-Secret` ثبت می‌کند (پیشنهادی).
- `[3] Enroll with Access JWT`: با چسباندن Access JWT خام یا آدرس callback ثبت‌نام را انجام می‌دهد.
- `[4] Switch Target Protocol`: داخل منوی Zero Trust بین پروفایل هدف `MASQUE` و `WireGuard` جابه‌جا می‌شود.
- `[5] Setup Guide`: چک‌لیست سریع راه‌اندازی Cloudflare One را در ترمینال چاپ می‌کند.

پس از روشن کردن Zero Trust (`ON`) (یا تکمیل ثبت‌نام)، به منوی اصلی (`[0]`) برگردید و `[1] Start Tunnel Now` را بزنید تا با هویت Zero Trust متصل شوید. انتخاب مجدد `[1] Toggle Zero Trust Mode` بلافاصله به حالت `OFF` (عادی) برمی‌گردد.

### راه‌اندازی Cloudflare One (Service Token)

1. داشبورد Cloudflare One را باز کنید.
2. یک Service Token بسازید:
   - به مسیر **Access controls -> Service credentials -> Service Tokens** بروید.
   - روی **Create Service Token** کلیک کنید، نامی انتخاب کنید و هر دو مقدار `CF-Access-Client-Id` و `CF-Access-Client-Secret` را کپی نمایید.
3. سیاست Device Enrollment خود را تنظیم کنید:
   - به مسیر **Team & Resources -> Devices -> Management -> Device enrollment -> Manage -> Policies** بروید.
   - یک Policy با این تنظیمات اضافه یا ویرایش کنید:
     - **Action**: `Service Auth` (بسیار مهم: استفاده از `Allow` به‌جای `Service Auth` باعث می‌شود Cloudflare برای Service Token خطای HTTP `403` برگرداند.)
     - **Include**: `Service Token` -> توکنی که ساخته‌اید را انتخاب کنید.
4. در `warpmux` ثبت‌نام کنید:
   - منوی تعاملی: `[6] Zero Trust (Teams) -> [2] Enroll with Service Token`.
   - یا فلگ‌های CLI:

```bash
# ثبت پروفایل MASQUE Zero Trust (warpmux-masque-zt.toml)
warpmux --zero-trust --zt-team <team> --zt-client-id <CLIENT_ID> --zt-client-secret <CLIENT_SECRET>

# ثبت پروفایل WireGuard Zero Trust (warpmux-zt.toml)
warpmux --wg --zero-trust --zt-team <team> --zt-client-id <CLIENT_ID> --zt-client-secret <CLIENT_SECRET>

# ثبت با Access JWT خام یا آدرس callback
warpmux --zero-trust --zt-token <JWT>

# اجرای مستقیم یک پروفایل Zero Trust ثبت‌شده
warpmux --zero-trust
warpmux --wg --zero-trust
```

همچنین می‌توانید متغیرهای محیطی زیر را تنظیم کنید: `WARPMUX_ZERO_TRUST=1`، `WARPMUX_ZT_TEAM`، `WARPMUX_ZT_CLIENT_ID`، `WARPMUX_ZT_CLIENT_SECRET` و `WARPMUX_ZT_TOKEN`.

نکته امنیتی: کلیدهای Service Token و توکن‌های Access JWT فقط هنگام ارسال درخواست ثبت‌نام استفاده می‌شوند، بلافاصله پس از آن در حافظه صفر (پاک) می‌شوند و هرگز در لاگ ثبت یا روی دیسک ذخیره نمی‌گردند.

## ساخت از سورس

با زبان C11 و پرچم‌های `-std=c11 -O2 -Wall -Wextra -Werror -ffunction-sections -fdata-sections` نوشته شده است. با GCC، MinGW-w64 و Clang/Termux کامپایل می‌شود.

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

دستور `make test` فایل `test_suite` (در ویندوز `test_suite.exe`) را می‌سازد و اجرا می‌کند که بخش‌های base64/پیکربندی، مسیریابی/تشخیص SNI، DNS/NAT64، رمزنگاری/JSON ثبت‌نام، تجزیه توکن Zero Trust، کدگذاری MASQUE capsule/varint، تست لوپ‌بک SOCKS5، تست لوپ‌بک HTTP `CONNECT` و WireGuard Noise IKpsk2/AEAD را پوشش می‌دهد.

### CMake (بیلد Release سبک و stripped)

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target warpmux -j
strip build/warpmux
```

### وابستگی‌ها: ضروری در برابر اختیاری

- ضروری (موجود در مخزن): `third_party/cjson/` (تجزیه‌گر سبک JSON).
- اختیاری (فقط برای بیلدهای کامل MASQUE H2/H3 + lwIP، دریافت خودکار توسط `scripts/fetch_deps.sh`): `BoringSSL`، `nghttp2`، `nghttp3`، `ngtcp2` و `lwIP`.
- بدون این کتابخانه‌های اختیاری، `warpmux` همچنان با OpenSSL سیستم به‌صورت تمیز در یک بیلد کوچک‌تر مختص WireGuard کامپایل می‌شود.
- برای دریافت و ساخت اولیه تمام کتابخانه‌های استاتیک اختیاری، اجرا کنید:

```bash
bash scripts/fetch_deps.sh
```

بیلدهای Release گزینه‌های `-ffunction-sections -fdata-sections`، `-Wl,--gc-sections` (در macOS: `-Wl,-dead_strip`) و `-s` / `strip` را برای حذف کدهای استفاده‌نشده و نمادهای دیباگ فعال می‌کنند. در ویندوز MinGW-w64 از دستور زیر استفاده کنید:

```powershell
mingw32-make -j4 LDFLAGS="-s -Wl,--gc-sections -static-libgcc -static-libstdc++"
```

برای تگ‌ها و مجوزهای کتابخانه‌های بالادستی، [THIRD_PARTY.md](../THIRD_PARTY.md) را ببینید.

## استفاده از CLI

هر فلگ یک متغیر محیطی متناظر `WARPMUX_*` دارد. فلگ‌های CLI بر متغیرهای محیطی اولویت دارند.

```text
پروتکل:
  --masque                 استفاده از تونل MASQUE (پیش‌فرض: HTTP/2 روی TLS)
  --h2, --http2            اجبار MASQUE روی HTTP/2 (TCP/TLS، پیش‌فرض)
  --h3, --quic             اجبار MASQUE روی HTTP/3 (UDP/QUIC v1)
  --wg, --wireguard, --warp
                           استفاده از تونل WireGuard (UDP)
  --protocol <name>        masque | wg

Zero Trust (Cloudflare Teams):
  --zero-trust, --zt       استفاده از پروفایل Zero Trust (-zt.toml) / ثبت‌نام
  --zt-team <name>         نام تیم از <team>.cloudflareaccess.com
  --zt-client-id <id>      CF-Access-Client-Id (Service Token)
  --zt-client-secret <s>   CF-Access-Client-Secret (Service Token)
  --zt-token <jwt|url>     Access JWT یا آدرس callback

Peer و TLS:
  --peer <ip:port>         اجبار endpoint، رد کردن اسکن خودکار
  --wg-peer <ip:port>      اجبار endpoint برای WireGuard
  --masque-peer <ip:port>  اجبار endpoint برای MASQUE
  --masque-sni <host>      بازنویسی TLS SNI (مثلاً www.cloudflare.com)
  --quic-v2                فعال‌سازی QUIC v2 (پیش‌فرض: QUIC v1)
  --no-quic-v2             اجبار QUIC v1
  -4 / -6 / --dual         انتخاب IPv4، IPv6 یا هر دو (پیش‌فرض: -4)
  --ip <v4|v6|both>        انتخاب صریح خانواده IP

ضد DPI و گزینه‌های تونل:
  --noize <profile>        پروفایل مبهم‌سازی بسته WireGuard (مثلاً gfw)
  --keepalive <secs>       فاصله keepalive برای WireGuard به ثانیه
  --fragment               فعال‌سازی تکه‌تکه کردن TLS ClientHello (HTTP/2)
  --fragment-sni           شکستن رکورد TLS داخل فیلد SNI
  --fragment-size <n>      اندازه هر تکه TLS به بایت
  --fragment-delay <ms>    تاخیر بین تکه‌های TLS به میلی‌ثانیه
  --insecure               رد کردن بررسی گواهی TLS
  --tls-verify             اجبار بررسی گواهی TLS

پراکسی و مسیریابی:
  --http-proxy <addr:port|off>
                           پراکسی محلی HTTP/CONNECT (پیش‌فرض: 127.0.0.1:8085)
  --bind <addr:port>       آدرس گوش دادن SOCKS5 محلی (پیش‌فرض: 127.0.0.1:8086)
  --upstream <url>         اتصال از طریق پراکسی بالادستی socks5:// یا http://
  --route-block <list>     مسدود کردن دامنه‌ها، CIDRها یا پورت‌ها
  --route-direct <list>    عبور مستقیم بدون تونل برای دامنه‌ها، CIDRها یا پورت‌ها
  --mark <n>               تنظیم SO_MARK روی سوکت‌های خروجی (Linux)
  --nat64 <spec>           بازنویسی پیشوند NAT64
  --serve                  اجرای فقط پراکسی‌های محلی (بدون تونل)

پیکربندی، لاگ و اطلاعات:
  --config <path>          فایل TOML هویت WireGuard (پیش‌فرض: warpmux.toml)
  --masque-config <path>   فایل TOML هویت MASQUE (پیش‌فرض: warpmux-masque.toml)
  --stats                  ثبت دوره‌ای شمارنده‌های ترافیک
  --stats-secs <n>         فاصله گزارش آمار به ثانیه (پیش‌فرض: 60)
  --log-level <level>      error | warn | info | debug | trace (پیش‌فرض: info)
  --verbose                میان‌بر برای --log-level debug
  -m, --menu               باز کردن منوی تعاملی کنسول
  -v, --version            نمایش فقط شماره نسخه و خروج
  --about                  نمایش نسخه، توضیحات و آدرس مخزن
  --flags                  نمایش فهرست فشرده همه فلگ‌ها و خروج
  -h, --help, help         نمایش متن کامل راهنما و خروج

حالت‌های تست:
  --masque-h2-test         بررسی دست‌دادن MASQUE HTTP/2 و خروج
  --masque-h3-test         بررسی دست‌دادن MASQUE HTTP/3 و خروج
  --wg-test                بررسی دست‌دادن WireGuard و خروج
  --probe-test             اسکن گیت‌وی‌های Cloudflare MASQUE /24
  --register-test          ثبت یک هویت WARP و ذخیره TOML
  --trace-test             دریافت /cdn-cgi/trace و خروج
  --keygen-test            بررسی تولید محلی کلید X25519/P-256
  --doh-test <domain>      تست حل نام DNS-over-HTTPS
```

### مثال‌ها

```bash
# MASQUE HTTP/2 با تکه‌تکه کردن TLS
warpmux --masque --h2 --fragment

# MASQUE HTTP/3 (QUIC v1 / UDP)
warpmux --masque --h3

# WireGuard با پروفایل Noize gfw
warpmux --wg --noize gfw

# فقط SOCKS5 روی پورت 1080
warpmux --http-proxy off --bind 127.0.0.1:1080

# تست دست‌دادن با یک peer و SNI مشخص
warpmux --masque-h2-test --peer 162.159.198.2:443 --masque-sni www.cloudflare.com

# اسکن گیت‌وی‌های Cloudflare MASQUE /24
warpmux --probe-test
```

## زنجیره‌سازی پراکسی (Proxy Chaining)

می‌توانید `warpmux` را در هر دو جهت زنجیره کنید:

1. برنامه -> `warpmux` -> Cloudflare: مرورگرها، Xray، sing-box، Clash یا هر کلاینت HTTP/SOCKS5 را به `127.0.0.1:8085` (HTTP) یا `127.0.0.1:8086` (SOCKS5) متصل کنید.
2. برنامه -> `warpmux` -> Upstream -> Cloudflare: آرگومان `--upstream socks5://127.0.0.1:PORT` یا `--upstream http://127.0.0.1:PORT` را بدهید (از منوی `[5] -> [3]` نیز قابل تنظیم است). این قابلیت با MASQUE HTTP/2، `--serve`، `--register-test`، `--trace-test` و `--doh-test` کار می‌کند. MASQUE HTTP/3 و WireGuard از UDP استفاده می‌کنند و از طریق پراکسی‌های TCP HTTP/SOCKS5 بالادستی عبور نمی‌کنند.

اگر ابزار دیگری هم‌اکنون از پورت `8085` استفاده می‌کند، یکی از آن‌ها را تغییر دهید، برای مثال: `warpmux --http-proxy 127.0.0.1:8087`.

## منوی تعاملی (`--menu`)

طراحی‌شده برای جا شدن در ۴۸ ستون در Termux:

- `[1] Start Tunnel Now`: شروع با تنظیمات فعلی
- `[2] Select Active Mode`: جابه‌جایی بین `masque-h2`، `masque-h3`، `wireguard` یا `local-only`
- `[3] Peer, SNI & TLS Settings`: بازنویسی peer، SNI، خانواده IP (`v4`/`v6`/`both`)، نسخه QUIC (`v1`/`v2`)، بررسی TLS و مسیرهای TOML
- `[4] Anti-DPI & Tunnel Options`: پروفایل Noize (`off`/`gfw`/`custom`)، keepalive، تکه‌تکه کردن H2 TLS، شکستن H2 SNI، اندازه تکه، تاخیر
- `[5] Network, Ports & Log Settings`: حالت/پورت‌های پراکسی، آدرس upstream، قوانین block/direct، NAT64، `SO_MARK` لینوکس، سطح لاگ، فاصله آمار
- `[6] Zero Trust (Teams)`: روشن/خاموش کردن Zero Trust، ثبت با Service Token یا Access JWT، تغییر پروتکل هدف (`MASQUE`/`WireGuard`)، راهنمای راه‌اندازی
- `[7] Tools & Diagnostics`: تست‌های دست‌دادن H2/H3/WG، اسکن `/24`، ثبت هویت، trace، تست keygen
- `[8] Help & Flags Reference`: فهرست فشرده فلگ‌ها
- `[9] About warpmux`: نسخه، شنونده‌ها و آدرس مخزن
- `[R] Reset Settings to Defaults`: بازگرداندن مقادیر پیش‌فرض نشست (کلید Zero Trust را به `OFF` برمی‌گرداند)
- `[0] Close`: خروج از منو

داخل زیرمنوها: `0` یا `back` یک سطح بالا می‌رود، `00` به منوی اصلی برمی‌گردد، `Enter` مقدار فعلی را نگه می‌دارد و `-` یک فیلد متنی را پاک می‌کند. تغییرات فقط روی نشست فعلی اعمال می‌شوند؛ برای دائمی کردن آن‌ها از فلگ‌های CLI یا متغیرهای محیطی `WARPMUX_*` استفاده کنید.

## قالب لاگ

```text
2026-12-18T09:30:12.415Z | INF | app       | [h2/tcp|UP] warpmux MASQUE H2 tunnel | HTTP 127.0.0.1:8085 | SOCKS5 127.0.0.1:8086
```

برچسب‌های انتقال: `h2/tcp`، `h3/qudp`، `wg/udp`، `socks5/tcp`، `init/-`.

## نکات عملکرد و TLS

- قابلیت `TCP_NODELAY` روی سوکت‌های TCP خروجی فعال است (`src/net/socket.c`) تا از تاخیرهای Nagle در طول دست‌دادن TLS و فریم‌بندی HTTP/2 جلوگیری شود.
- در `src/tunnel/lwip_port/lwipopts.h`، مقدار `TCP_WND` برابر `128 * TCP_MSS` (~156 KiB با مقیاس‌بندی پنجره) و `TCP_SND_BUF` برابر `48 * TCP_MSS` (~58.5 KiB) است.
- اتصال‌های غیر mTLS یک `SSL_CTX` کش‌شده را به اشتراک می‌گذارند (`src/crypto/tls.c`) تا از بارگذاری مجدد گواهی‌های CA سیستم در هر دست‌دادن جلوگیری شود.
- بیلدهای کامل به‌صورت استاتیک به BoringSSL لینک می‌شوند زیرا `ngtcp2` و فراخوانی‌های استخراج کلید QUIC TLS 1.3 بدون نیاز به DLLهای خارجی مستقیماً با آن کار می‌کنند.

## عیب‌یابی

- Zero Trust خطای HTTP `403` برمی‌گرداند: مطمئن شوید Policy مربوط به Device enrollment در Cloudflare One از **Action: `Service Auth`** (نه `Allow`) استفاده می‌کند و شامل Service Token شما است.
- دست‌دادن شکست می‌خورد یا تایم‌اوت می‌شود: MASQUE HTTP/2 با تکه‌تکه کردن را امتحان کنید (`--masque --h2 --fragment --fragment-sni`)، یک SNI دیگر تست کنید (`--masque-sni www.cloudflare.com`) یا یک peer سالم از `--probe-test` انتخاب کنید. برای WireGuard، دستور `--wg --noize gfw` را امتحان نمایید.
- پورت `8085` یا `8086` در حال استفاده است: با `--http-proxy 127.0.0.1:8087 --bind 127.0.0.1:8088` تغییر دهید یا HTTP را با `--http-proxy off` غیرفعال کنید.
- رفتار قدیمی پس از به‌روزرسانی: فایل اجرایی قدیمی را حذف کنید و با `make clean && make all` (در ویندوز `mingw32-make clean && mingw32-make all`) دوباره بسازید. دستور `warpmux --version` را بررسی کنید.
- قطع شدن Termux در پس‌زمینه: `termux-wake-lock` را اجرا کرده و Termux را از بهینه‌سازی باتری مستثنی کنید.

## گزارش خطا و تماس

- مخزن: https://github.com/onmux/warpmux
- Issues: https://github.com/onmux/warpmux/issues
- ایمیل: sysmux@gmail.com

## مجوز

تحت مجوز [Apache License 2.0](../LICENSE) منتشر شده است. برای انتساب به [NOTICE](../NOTICE) و برای مجوزهای کتابخانه‌های شخص ثالث به [THIRD_PARTY.md](../THIRD_PARTY.md) مراجعه کنید.
