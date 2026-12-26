# WarpMux

<p align="center"><img src="logo.webp" alt="WarpMux" width="760"></p>

[English](../README.md) | [中文](README.zh-CN.md) | [Русский](README.ru.md) | [العربية](README.ar.md) | Türkçe | [فارسی](README.fa.md)

> **Not:** Bu içerik otomatik çeviri ile oluşturulmuştur ve eksik veya hatalı ayrıntılar içerebilir. Mümkünse düzeltme katkısında bulunun veya [orijinal İngilizce README](../README.md) sürümünü okuyun.

`warpmux`, C11 ile yazılmış kompakt ve yerel bir Cloudflare WARP istemcisidir (Windows statik derlemesi yaklaşık 3 MB, sürüm `v1.1.0`). Çekirdek TUN sürücüsü, root erişimi veya yönetici yetkisi gerektirmeden kullanıcı alanında yerel HTTP/CONNECT (`127.0.0.1:8085`) ve SOCKS5 (`127.0.0.1:8086`) proxy sunucularını çalıştırır.

Desteklenen protokoller:
- HTTP/2 üzerinden MASQUE (TCP/TLS, varsayılan)
- HTTP/3 üzerinden MASQUE (QUIC v1 / UDP, CONNECT-IP)
- WireGuard (UDP, Noise IKpsk2)

Not: `warpmux` sistem genelinde bir VPN/TUN sürücüsü değil, yerel bir proxy'dir. Tarayıcınızı, sistem proxy ayarlarınızı, CLI araçlarınızı (`curl`) veya Android'de bir TUN-to-SOCKS5 uygulamasını (NekoBox, v2rayNG, Hiddify) `127.0.0.1:8085` (HTTP) veya `127.0.0.1:8086` (SOCKS5) adresine yönlendirin. Root CA sertifikası gerekmez.

## Bağlantı Kararlılığı ve Dayanıklılık

`warpmux`, kısıtlı ve kararsız ağlarda uzun süreli ve güvenilir bağlantılar için tasarlanmıştır:
- **Çoklu protokol desteği**: Ağınızın izin verdiği koşullara göre MASQUE HTTP/2 (TCP/TLS), MASQUE HTTP/3 (QUIC v1 / UDP) ve WireGuard (UDP) arasında sorunsuz geçiş yapın.
- **Anti-DPI aktarım seçenekleri**: HTTP/2 için yerleşik TLS ClientHello parçalama ve SNI kayıt bölme, WireGuard için `Noize` paket gizleme profilleri (`gfw` veya özel) ve yapılandırılabilir keepalive aralıkları.
- **Otomatik ağ geçidi taraması**: Tek bir sabit IP'ye bağlı kalmak yerine yanıt veren düğümleri bulmak için Cloudflare MASQUE `/24` uç noktalarını tarar.
- **Bağımsız kimlik izolasyonu**: Normal (`warpmux.toml`, `warpmux-masque.toml`) ve Zero Trust (`warpmux-zt.toml`, `warpmux-masque-zt.toml`) kimlikleri ayrı dosyalarda tutulur; bu nedenle Zero Trust'ı açıp kapatmak hiçbir yapılandırmanın üzerine yazmaz veya bozmaz.
- **Düşük ek yüklü yerel çalışma zamanı**: `TCP_NODELAY`, önbelleklenmiş `SSL_CTX`, ayarlanmış lwIP TCP pencereleri (`TCP_WND = 128 * TCP_MSS`, `TCP_SND_BUF = 48 * TCP_MSS`) ve harici çalışma zamanı DLL bağımlılığı olmayan sadeleştirilmiş statik derlemeler ile saf C11.

## Kurulum

### Tek satırda kurulum (Termux, Linux, macOS)

[`warpmux.sh`](https://github.com/onmux/warpmux/blob/main/warpmux.sh) işletim sisteminizi, libc türünüzü (`glibc` veya `musl`) ve işlemci mimarinizi algılar, GitHub Releases üzerinden uygun arşivi indirir, SHA-256 özetini doğrular ve `warpmux` dosyasını `PATH` içine kurar:

```bash
curl -fsSL https://raw.githubusercontent.com/onmux/warpmux/main/warpmux.sh -o warpmux.sh && chmod +x warpmux.sh && ./warpmux.sh install
```

Etkileşimli menü için `./warpmux.sh` komutunu argümansız çalıştırın veya doğrudan bir komut verin:

```bash
./warpmux.sh install          # son sürümü kur
./warpmux.sh install v1.1.0   # belirli bir etiketi kur
./warpmux.sh reinstall        # zorla yeniden kur
./warpmux.sh update           # daha yeni sürüme güncelle
./warpmux.sh status           # yolu ve sürümü göster
./warpmux.sh uninstall        # ikili dosyayı kaldır (TOML dosyaları korunur)
```

Android (Termux) üzerinde, Android'in arka planda askıya almasını önlemek için `warpmux` başlatmadan önce `termux-wake-lock` çalıştırın.

### Hazır derlenmiş ikili dosyalar

Sürüm arşivleri ve `.sha256` dosyaları [Releases](https://github.com/onmux/warpmux/releases) sayfasında yayınlanır:

- Windows: `x86_64` (BoringSSL, ngtcp2, nghttp3, nghttp2, lwIP ve cJSON içeren MinGW-w64 statik ikili dosyası)
- Linux: `x86_64`, `arm64`, `armv7` (`glibc` ve `musl`)
- macOS: `arm64`, `x86_64`
- Android (Termux): `arm64`, `armv7`, `x86_64`

macOS'ta imzasız ikili dosyalar üzerindeki Gatekeeper karantinasını kaldırın:

```bash
xattr -d com.apple.quarantine warpmux
```

## Hızlı Başlangıç

1. Kompakt konsol menüsünü açmak için `warpmux --menu` (Windows: `.\warpmux.exe --menu`) çalıştırın (Termux için 48 sütuna sığar).
2. `[1] Start Tunnel Now` seçeneğini seçin. Varsayılan mod MASQUE HTTP/2 (TCP/TLS) olup şu adreslerde dinler:
   - HTTP/CONNECT: `127.0.0.1:8085`
   - SOCKS5: `127.0.0.1:8086`
3. Tüneli test edin:

```bash
curl -x http://127.0.0.1:8085 https://www.cloudflare.com/cdn-cgi/trace
curl -x socks5h://127.0.0.1:8086 https://www.cloudflare.com/cdn-cgi/trace
```

Yanıtta `warp=on` (veya `warp=plus`) olup olmadığını kontrol edin.

## Zero Trust (Cloudflare Teams)

`warpmux`, doğrudan terminalden tam Cloudflare Zero Trust kaydı ve çalışma zamanı geçişini destekler. Tarayıcı penceresi veya DevTools `Inspect` adımı gerekmez, bu nedenle aynı iş akışı Windows, Linux, macOS ve Android (Termux) üzerinde sorunsuz çalışır.

### Ayrı Profil Dosyaları

Normal ve Zero Trust kimlikleri ayrı ayrı saklanır, böylece mod değiştirmek mevcut kaydınızı asla silmez veya üzerine yazmaz:

| Protokol | Normal profil | Zero Trust profili |
| :--- | :--- | :--- |
| MASQUE (H2 / H3) | `warpmux-masque.toml` | `warpmux-masque-zt.toml` |
| WireGuard | `warpmux.toml` | `warpmux-zt.toml` |

### Menüden Zero Trust Açma / Kapatma

`warpmux --menu` açın, `[6] Zero Trust (Teams)` bölümüne gidin ve seçin:
- `[1] Toggle Zero Trust Mode`: `OFF` (Normal) ve `ON` (Zero Trust) arasında geçiş yapar. Ana menü başlığı etkin yapılandırma dosyasını ve modu gösterir, örneğin: `Config : warpmux-masque-zt.toml (Zero Trust)`.
- `[2] Enroll with Service Token`: `CF-Access-Client-Id` ve `CF-Access-Client-Secret` kullanarak bir Zero Trust cihazı kaydeder (önerilen).
- `[3] Enroll with Access JWT`: Ham Access JWT veya geri dönüş URL'si yapıştırarak kayıt yapar.
- `[4] Switch Target Protocol`: Zero Trust menüsü içinde `MASQUE` ve `WireGuard` hedef profilleri arasında geçiş yapar.
- `[5] Setup Guide`: Hızlı Cloudflare One kurulum kontrol listesini terminalde yazdırır.

Zero Trust'ı `ON` konumuna getirdikten (veya kaydı tamamladıktan) sonra ana menüye (`[0]`) dönün ve Zero Trust kimliğinizle bağlanmak için `[1] Start Tunnel Now` seçeneğine basın. `[1] Toggle Zero Trust Mode` seçeneğini tekrar seçmek anında `OFF` (Normal) moduna döner.

### Cloudflare One Kurulumu (Service Token)

1. Cloudflare One panelini açın.
2. Bir Service Token oluşturun:
   - **Access controls -> Service credentials -> Service Tokens** bölümüne gidin.
   - **Create Service Token** düğmesine tıklayın, bir ad verin ve hem `CF-Access-Client-Id` hem de `CF-Access-Client-Secret` değerlerini kopyalayın.
3. Device Enrollment politikanızı yapılandırın:
   - **Team & Resources -> Devices -> Management -> Device enrollment -> Manage -> Policies** bölümüne gidin.
   - Aşağıdaki ayarlarla bir politika ekleyin veya düzenleyin:
     - **Action**: `Service Auth` (ÖNEMLİ: `Service Auth` yerine `Allow` kullanmak Cloudflare'ın Service Token'lar için HTTP `403` döndürmesine neden olur.)
     - **Include**: `Service Token` -> oluşturduğunuz token'ı seçin.
4. `warpmux` içinde kayıt olun:
   - Etkileşimli menü: `[6] Zero Trust (Teams) -> [2] Enroll with Service Token`.
   - Veya CLI bayrakları:

```bash
# MASQUE Zero Trust profilini kaydet (warpmux-masque-zt.toml)
warpmux --zero-trust --zt-team <team> --zt-client-id <CLIENT_ID> --zt-client-secret <CLIENT_SECRET>

# WireGuard Zero Trust profilini kaydet (warpmux-zt.toml)
warpmux --wg --zero-trust --zt-team <team> --zt-client-id <CLIENT_ID> --zt-client-secret <CLIENT_SECRET>

# Ham Access JWT veya geri dönüş URL'si ile kayıt
warpmux --zero-trust --zt-token <JWT>

# Zaten kayıtlı bir Zero Trust profilini doğrudan başlat
warpmux --zero-trust
warpmux --wg --zero-trust
```

Ortam değişkenlerini de ayarlayabilirsiniz: `WARPMUX_ZERO_TRUST=1`, `WARPMUX_ZT_TEAM`, `WARPMUX_ZT_CLIENT_ID`, `WARPMUX_ZT_CLIENT_SECRET` ve `WARPMUX_ZT_TOKEN`.

Güvenlik notu: Service Token gizli anahtarları ve Access JWT'ler yalnızca kayıt isteği sırasında kullanılır, hemen ardından bellekte sıfırlanır ve hiçbir zaman günlüğe veya diske yazılmaz.

## Kaynaktan Derleme

`-std=c11 -O2 -Wall -Wextra -Werror -ffunction-sections -fdata-sections` ile C11'de yazılmıştır. GCC, MinGW-w64 ve Clang/Termux ile derlenir.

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

`make test`, base64/yapılandırma, yönlendirme/SNI koklama, DNS/NAT64, kripto/kayıt JSON, Zero Trust token ayrıştırma, MASQUE capsule/varint kodlama, SOCKS5 loopback, HTTP `CONNECT` loopback ve WireGuard Noise IKpsk2/AEAD testlerini kapsayan `test_suite` (Windows'ta `test_suite.exe`) dosyasını derler ve çalıştırır.

### CMake (ince stripped Release derlemesi)

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target warpmux -j
strip build/warpmux
```

### Bağımlılıklar: zorunlu ve isteğe bağlı

- Zorunlu (depoda dahil): `third_party/cjson/` (hafif JSON ayrıştırıcı).
- İsteğe bağlı (yalnızca tam MASQUE H2/H3 + lwIP derlemeleri için, `scripts/fetch_deps.sh` tarafından otomatik olarak indirilir): `BoringSSL`, `nghttp2`, `nghttp3`, `ngtcp2` ve `lwIP`.
- Bu isteğe bağlı kütüphaneler olmadan da `warpmux`, sistem OpenSSL'i kullanarak yalnızca WireGuard içeren daha küçük bir derlemede temiz bir şekilde derlenir.
- Tüm isteğe bağlı statik kütüphaneleri önce indirip derlemek için çalıştırın:

```bash
bash scripts/fetch_deps.sh
```

Release derlemeleri, kullanılmayan kodu ve hata ayıklama sembollerini atmak için `-ffunction-sections -fdata-sections`, `-Wl,--gc-sections` (macOS'ta `-Wl,-dead_strip`) ve `-s` / `strip` seçeneklerini etkinleştirir. Windows MinGW-w64 üzerinde şunu kullanın:

```powershell
mingw32-make -j4 LDFLAGS="-s -Wl,--gc-sections -static-libgcc -static-libstdc++"
```

Yukarı akış kütüphane etiketleri ve lisansları için [THIRD_PARTY.md](../THIRD_PARTY.md) dosyasına bakın.

## CLI Kullanımı

Her bayrağın eşleşen bir `WARPMUX_*` ortam değişkeni vardır. CLI bayrakları ortam değişkenlerini geçersiz kılar.

```text
Protokol:
  --masque                 MASQUE tünelini kullan (varsayılan: TLS üzerinden HTTP/2)
  --h2, --http2            HTTP/2 üzerinden MASQUE zorla (TCP/TLS, varsayılan)
  --h3, --quic             HTTP/3 üzerinden MASQUE zorla (UDP/QUIC v1)
  --wg, --wireguard, --warp
                           WireGuard tünelini kullan (UDP)
  --protocol <name>        masque | wg

Zero Trust (Cloudflare Teams):
  --zero-trust, --zt       Zero Trust profilini (-zt.toml) kullan / kayıt ol
  --zt-team <name>         <team>.cloudflareaccess.com içindeki takım adı
  --zt-client-id <id>      CF-Access-Client-Id (Service Token)
  --zt-client-secret <s>   CF-Access-Client-Secret (Service Token)
  --zt-token <jwt|url>     Access JWT veya geri dönüş URL'si

Eş (Peer) ve TLS:
  --peer <ip:port>         uç noktayı zorla, otomatik taramayı atla
  --wg-peer <ip:port>      WireGuard uç noktasını zorla
  --masque-peer <ip:port>  MASQUE uç noktasını zorla
  --masque-sni <host>      TLS SNI geçersiz kılma (örn. www.cloudflare.com)
  --quic-v2                QUIC v2 etkinleştir (varsayılan: QUIC v1)
  --no-quic-v2             QUIC v1 zorla
  -4 / -6 / --dual         IPv4, IPv6 veya her ikisini seç (varsayılan: -4)
  --ip <v4|v6|both>        açık IP ailesi seçimi

Anti-DPI ve Tünel Seçenekleri:
  --noize <profile>        WireGuard paket gizleme profili (örn. gfw)
  --keepalive <secs>       saniye cinsinden WireGuard keepalive aralığı
  --fragment               TLS ClientHello parçalama etkinleştir (HTTP/2)
  --fragment-sni           SNI alanı içinde TLS kaydını böl
  --fragment-size <n>      bayt cinsinden TLS parça boyutu
  --fragment-delay <ms>    milisaniye cinsinden TLS parçaları arası gecikme
  --insecure               TLS sertifika doğrulamasını atla
  --tls-verify             TLS sertifika doğrulamasını zorunlu kıl

Proxy ve Yönlendirme:
  --http-proxy <addr:port|off>
                           yerel HTTP/CONNECT proxy (varsayılan: 127.0.0.1:8085)
  --bind <addr:port>       yerel SOCKS5 dinleme adresi (varsayılan: 127.0.0.1:8086)
  --upstream <url>         socks5:// veya http:// upstream proxy üzerinden bağlan
  --route-block <list>     alan adlarını, CIDR'leri veya portları engelle
  --route-direct <list>    alan adları, CIDR'ler veya portlar için tüneli atla
  --mark <n>               giden soketlerde SO_MARK ayarla (Linux)
  --nat64 <spec>           NAT64 öneki geçersiz kılma
  --serve                  yalnızca yerel proxy'leri çalıştır (tünel olmadan)

Yapılandırma, Günlük ve Bilgi:
  --config <path>          WireGuard kimlik TOML dosyası (varsayılan: warpmux.toml)
  --masque-config <path>   MASQUE kimlik TOML dosyası (varsayılan: warpmux-masque.toml)
  --stats                  trafik sayaçlarını düzenli olarak kaydet
  --stats-secs <n>         saniye cinsinden istatistik rapor aralığı (varsayılan: 60)
  --log-level <level>      error | warn | info | debug | trace (varsayılan: info)
  --verbose                --log-level debug için kısayol
  -m, --menu               etkileşimli konsol menüsünü aç
  -v, --version            yalnızca sürüm numarasını göster ve çık
  --about                  sürüm, açıklama ve depo URL'sini göster
  --flags                  tüm bayrakların kısa listesini göster ve çık
  -h, --help, help         tam yardım metnini göster ve çık

Test Modları:
  --masque-h2-test         MASQUE HTTP/2 el sıkışmasını doğrula ve çık
  --masque-h3-test         MASQUE HTTP/3 el sıkışmasını doğrula ve çık
  --wg-test                WireGuard el sıkışmasını doğrula ve çık
  --probe-test             Cloudflare MASQUE /24 ağ geçitlerini tara
  --register-test          bir WARP kimliği kaydet ve TOML kaydet
  --trace-test             /cdn-cgi/trace getir ve çık
  --keygen-test            yerel X25519/P-256 anahtar üretimini doğrula
  --doh-test <domain>      DNS-over-HTTPS çözümlemesini test et
```

### Örnekler

```bash
# TLS parçalama ile MASQUE HTTP/2
warpmux --masque --h2 --fragment

# MASQUE HTTP/3 (QUIC v1 / UDP)
warpmux --masque --h3

# gfw Noize profili ile WireGuard
warpmux --wg --noize gfw

# Yalnızca 1080 portunda SOCKS5
warpmux --http-proxy off --bind 127.0.0.1:1080

# Belirli bir eş ve SNI ile el sıkışma testi
warpmux --masque-h2-test --peer 162.159.198.2:443 --masque-sni www.cloudflare.com

# Cloudflare MASQUE /24 ağ geçitlerini tara
warpmux --probe-test
```

## Proxy Zincirleme

`warpmux` her iki yönde de zincirlenebilir:

1. Uygulama -> `warpmux` -> Cloudflare: tarayıcıları, Xray, sing-box, Clash veya herhangi bir HTTP/SOCKS5 istemcisini `127.0.0.1:8085` (HTTP) veya `127.0.0.1:8086` (SOCKS5) adresine yönlendirin.
2. Uygulama -> `warpmux` -> Upstream -> Cloudflare: `--upstream socks5://127.0.0.1:PORT` veya `--upstream http://127.0.0.1:PORT` geçirin (ayrıca `[5] -> [3]` menüsünden yapılandırılabilir). Bu, MASQUE HTTP/2, `--serve`, `--register-test`, `--trace-test` ve `--doh-test` ile çalışır. MASQUE HTTP/3 ve WireGuard UDP kullanır ve TCP HTTP/SOCKS5 upstream'lerinden geçmez.

Başka bir araç zaten `8085` portunu kullanıyorsa birini değiştirin, örneğin: `warpmux --http-proxy 127.0.0.1:8087`.

## Etkileşimli Menü (`--menu`)

Termux için 48 sütuna sığacak şekilde biçimlendirilmiştir:

- `[1] Start Tunnel Now`: mevcut ayarlarla başlat
- `[2] Select Active Mode`: `masque-h2`, `masque-h3`, `wireguard` veya `local-only` arasında geçiş yap
- `[3] Peer, SNI & TLS Settings`: eş geçersiz kılmaları, SNI, IP ailesi (`v4`/`v6`/`both`), QUIC sürümü (`v1`/`v2`), TLS doğrulama, TOML yolları
- `[4] Anti-DPI & Tunnel Options`: Noize profili (`off`/`gfw`/`custom`), keepalive, H2 TLS frag, H2 SNI bölme, parça boyutu, gecikme
- `[5] Network, Ports & Log Settings`: proxy modu/portları, upstream URL, engelle/doğrudan kuralları, NAT64, Linux `SO_MARK`, günlük seviyesi, istatistik aralığı
- `[6] Zero Trust (Teams)`: Zero Trust `ON`/`OFF` açıp kapatma, Service Token veya Access JWT ile kayıt, hedef protokol değiştirme (`MASQUE`/`WireGuard`), kurulum kılavuzu
- `[7] Tools & Diagnostics`: H2/H3/WG el sıkışma testleri, `/24` tarama, kayıt, trace, keygen testi
- `[8] Help & Flags Reference`: kısa bayrak listesi
- `[9] About warpmux`: sürüm, dinleyiciler, depo URL'si
- `[R] Reset Settings to Defaults`: varsayılan oturum değerlerini geri yükle (Zero Trust anahtarını `OFF` olarak sıfırlar)
- `[0] Close`: menüden çık

Alt menülerde: `0` veya `back` bir seviye yukarı çıkar, `00` ana menüye döner, `Enter` mevcut değeri korur ve `-` bir metin alanını temizler. Değişiklikler yalnızca mevcut oturum için geçerlidir; kalıcı hale getirmek için CLI bayraklarını veya `WARPMUX_*` ortam değişkenlerini kullanın.

## Günlük Biçimi

```text
2026-12-18T09:30:12.415Z | INF | app       | [h2/tcp|UP] warpmux MASQUE H2 tunnel | HTTP 127.0.0.1:8085 | SOCKS5 127.0.0.1:8086
```

Aktarım etiketleri: `h2/tcp`, `h3/qudp`, `wg/udp`, `socks5/tcp`, `init/-`.

## Performans ve TLS Notları

- TLS el sıkışmaları ve HTTP/2 çerçeveleme sırasında Nagle gecikmelerini önlemek için giden TCP soketlerinde `TCP_NODELAY` etkindir (`src/net/socket.c`).
- `src/tunnel/lwip_port/lwipopts.h` içinde `TCP_WND` değeri `128 * TCP_MSS` (pencere ölçekleme ile ~156 KiB) ve `TCP_SND_BUF` değeri `48 * TCP_MSS` (~58.5 KiB) şeklindedir.
- mTLS olmayan bağlantılar, her el sıkışmada sistem CA sertifikalarını yeniden yüklemekten kaçınmak için önbelleğe alınmış bir `SSL_CTX` paylaşır (`src/crypto/tls.c`).
- Tam derlemeler BoringSSL ile statik olarak bağlanır çünkü `ngtcp2` ve QUIC TLS 1.3 anahtar dışa aktarma geri çağrıları harici çalışma zamanı DLL'lerine ihtiyaç duymadan onunla doğrudan çalışır.

## Sorun Giderme

- Zero Trust HTTP `403` döndürüyor: Cloudflare One Device enrollment politikanızın **Action: `Service Auth`** (`Allow` değil) kullandığını ve Service Token'ınızı içerdiğini doğrulayın.
- El sıkışma başarısız oluyor veya zaman aşımına uğruyor: parçalamalı MASQUE HTTP/2 deneyin (`--masque --h2 --fragment --fragment-sni`), farklı bir SNI test edin (`--masque-sni www.cloudflare.com`) veya `--probe-test` içinden çalışan bir eş seçin. WireGuard için `--wg --noize gfw` deneyin.
- `8085` veya `8086` portu zaten kullanımda: `--http-proxy 127.0.0.1:8087 --bind 127.0.0.1:8088` ile geçersiz kılın veya `--http-proxy off` ile HTTP'yi devre dışı bırakın.
- Güncellemeden sonra eski davranış: eski ikili dosyayı silin ve `make clean && make all` (Windows'ta `mingw32-make clean && mingw32-make all`) ile yeniden derleyin. `warpmux --version` kontrol edin.
- Termux arka planda düşüyor: `termux-wake-lock` çalıştırın ve Termux'u pil optimizasyonundan hariç tutun.

## Hata Raporları ve İletişim

- Depo: https://github.com/onmux/warpmux
- Issues: https://github.com/onmux/warpmux/issues
- E-posta: sysmux@gmail.com

## Lisans

[Apache License 2.0](../LICENSE) altında lisanslanmıştır. Atıf için [NOTICE](../NOTICE) ve üçüncü taraf kütüphane lisansları için [THIRD_PARTY.md](../THIRD_PARTY.md) dosyasına bakın.
