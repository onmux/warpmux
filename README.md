# WarpMux

<p align="center"><img src="docs/logo.webp" alt="WarpMux" width="760"></p>

English | [中文](docs/README.zh-CN.md) | [Русский](docs/README.ru.md) | [العربية](docs/README.ar.md) | [Türkçe](docs/README.tr.md) | [فارسی](docs/README.fa.md)

`warpmux` is a compact native C11 Cloudflare WARP client (~3 MB static Windows build, `v1.1.0`). It runs local user-space HTTP/CONNECT (`127.0.0.1:8085`) and SOCKS5 (`127.0.0.1:8086`) proxies without needing a kernel TUN driver, root access, or administrator rights.

Supported protocols:
- MASQUE over HTTP/2 (TCP/TLS, default)
- MASQUE over HTTP/3 (QUIC v1 / UDP, CONNECT-IP)
- WireGuard (UDP, Noise IKpsk2)

Note: `warpmux` is a local proxy, not a system-wide VPN/TUN driver. Point your browser, system proxy settings, CLI tools (`curl`), or on Android a TUN-to-SOCKS5 app (NekoBox, v2rayNG, Hiddify) to `127.0.0.1:8085` (HTTP) or `127.0.0.1:8086` (SOCKS5). No Root CA certificate is required.

## Connection Stability & Resilience

`warpmux` is designed for long-running, reliable connections across restrictive and unstable networks:
- **Multi-protocol fallback**: switch cleanly between MASQUE HTTP/2 (TCP/TLS), MASQUE HTTP/3 (QUIC v1 / UDP), and WireGuard (UDP) depending on what your network allows.
- **Anti-DPI transport options**: built-in TLS ClientHello fragmentation and SNI record splitting for HTTP/2, plus WireGuard `Noize` packet obfuscation profiles (`gfw` or custom) and configurable keepalive intervals.
- **Automatic gateway probing**: scans Cloudflare MASQUE `/24` endpoints to locate responsive peers instead of relying on a single hardcoded IP.
- **Independent identity isolation**: Consumer (`warpmux.toml`, `warpmux-masque.toml`) and Zero Trust (`warpmux-zt.toml`, `warpmux-masque-zt.toml`) identities live in separate files, so toggling Zero Trust ON or OFF never overwrites or breaks either setup.
- **Low-overhead native runtime**: pure C11 with `TCP_NODELAY`, cached `SSL_CTX`, tuned lwIP TCP windows (`TCP_WND = 128 * TCP_MSS`, `TCP_SND_BUF = 48 * TCP_MSS`), and stripped static builds with zero external runtime DLL dependencies.

## Installing

### One-line install (Termux, Linux, macOS)

[`warpmux.sh`](https://github.com/onmux/warpmux/blob/main/warpmux.sh) detects your OS, libc (`glibc` or `musl`), and CPU architecture, downloads the matching archive from GitHub Releases, checks its SHA-256 hash, and installs `warpmux` into your `PATH`:

```bash
curl -fsSL https://raw.githubusercontent.com/onmux/warpmux/main/warpmux.sh -o warpmux.sh && chmod +x warpmux.sh && ./warpmux.sh install
```

Run `./warpmux.sh` with no arguments for the interactive menu, or pass a command directly:

```bash
./warpmux.sh install          # install latest release
./warpmux.sh install v1.1.0   # install specific tag
./warpmux.sh reinstall        # force reinstall
./warpmux.sh update           # update to newer release
./warpmux.sh status           # show path and version
./warpmux.sh uninstall        # remove binary (keeps TOML files)
```

On Android (Termux), run `termux-wake-lock` before starting `warpmux` to prevent Android from suspending it in the background.

### Prebuilt binaries

Release archives and `.sha256` files are published on the [Releases](https://github.com/onmux/warpmux/releases) page:

- Windows: `x86_64` (MinGW-w64 static binary with BoringSSL, ngtcp2, nghttp3, nghttp2, lwIP, and cJSON)
- Linux: `x86_64`, `arm64`, `armv7` (`glibc` and `musl`)
- macOS: `arm64`, `x86_64`
- Android (Termux): `arm64`, `armv7`, `x86_64`

On macOS, clear Gatekeeper quarantine on unsigned binaries:

```bash
xattr -d com.apple.quarantine warpmux
```

## Quick Start

1. Run `warpmux --menu` (Windows: `.\warpmux.exe --menu`) to open the compact console menu (fits within 48 columns for Termux).
2. Select `[1] Start Tunnel Now`. Default mode is MASQUE HTTP/2 (TCP/TLS), listening on:
   - HTTP/CONNECT: `127.0.0.1:8085`
   - SOCKS5: `127.0.0.1:8086`
3. Test the tunnel:

```bash
curl -x http://127.0.0.1:8085 https://www.cloudflare.com/cdn-cgi/trace
curl -x socks5h://127.0.0.1:8086 https://www.cloudflare.com/cdn-cgi/trace
```

Check for `warp=on` (or `warp=plus`) in the response.

## Zero Trust (Cloudflare Teams)

`warpmux` supports full Cloudflare Zero Trust enrollment and runtime toggling directly from the terminal. No browser window or DevTools `Inspect` step is required, so the same workflow works smoothly on Windows, Linux, macOS, and Android (Termux).

### Separate Profile Files

Consumer and Zero Trust identities are stored separately so switching modes never deletes or overwrites your existing registration:

| Protocol | Consumer profile | Zero Trust profile |
| :--- | :--- | :--- |
| MASQUE (H2 / H3) | `warpmux-masque.toml` | `warpmux-masque-zt.toml` |
| WireGuard | `warpmux.toml` | `warpmux-zt.toml` |

### Toggle Zero Trust ON / OFF in the Menu

Open `warpmux --menu`, go to `[6] Zero Trust (Teams)`, and select:
- `[1] Toggle Zero Trust Mode`: switches between `OFF` (Consumer) and `ON` (Zero Trust). The main menu header shows the active config file and mode, for example: `Config : warpmux-masque-zt.toml (Zero Trust)`.
- `[2] Enroll with Service Token`: enrolls a Zero Trust device using `CF-Access-Client-Id` and `CF-Access-Client-Secret` (recommended).
- `[3] Enroll with Access JWT`: enrolls by pasting a raw Access JWT or callback URL.
- `[4] Switch Target Protocol`: switches between `MASQUE` and `WireGuard` target profiles inside the Zero Trust menu.
- `[5] Setup Guide`: prints the quick Cloudflare One setup checklist in the terminal.

After toggling Zero Trust `ON` (or completing enrollment), return to the main menu (`[0]`) and press `[1] Start Tunnel Now` to connect using your Zero Trust identity. Selecting `[1] Toggle Zero Trust Mode` again switches back to `OFF` (Consumer) immediately.

### Cloudflare One Setup (Service Token)

1. Open the Cloudflare One dashboard.
2. Create a Service Token:
   - Go to **Access controls -> Service credentials -> Service Tokens**.
   - Click **Create Service Token**, give it a name, and copy both `CF-Access-Client-Id` and `CF-Access-Client-Secret`.
3. Configure your Device Enrollment policy:
   - Go to **Team & Resources -> Devices -> Management -> Device enrollment -> Manage -> Policies**.
   - Add or edit a policy with:
     - **Action**: `Service Auth` (IMPORTANT: using `Allow` instead of `Service Auth` causes Cloudflare to return HTTP `403` for Service Tokens.)
     - **Include**: `Service Token` -> select the token you created.
4. Enroll in `warpmux`:
   - Interactive menu: `[6] Zero Trust (Teams) -> [2] Enroll with Service Token`.
   - Or CLI flags:

```bash
# Enroll MASQUE Zero Trust profile (warpmux-masque-zt.toml)
warpmux --zero-trust --zt-team <team> --zt-client-id <CLIENT_ID> --zt-client-secret <CLIENT_SECRET>

# Enroll WireGuard Zero Trust profile (warpmux-zt.toml)
warpmux --wg --zero-trust --zt-team <team> --zt-client-id <CLIENT_ID> --zt-client-secret <CLIENT_SECRET>

# Enroll using a raw Access JWT or callback URL
warpmux --zero-trust --zt-token <JWT>

# Start an already-enrolled Zero Trust profile directly
warpmux --zero-trust
warpmux --wg --zero-trust
```

You can also set environment variables: `WARPMUX_ZERO_TRUST=1`, `WARPMUX_ZT_TEAM`, `WARPMUX_ZT_CLIENT_ID`, `WARPMUX_ZT_CLIENT_SECRET`, and `WARPMUX_ZT_TOKEN`.

Security note: Service Token secrets and Access JWTs are used only during the enrollment request, zeroed in memory immediately afterward, and never logged or written to disk.

## Building from Source

Written in C11 with `-std=c11 -O2 -Wall -Wextra -Werror -ffunction-sections -fdata-sections`. Builds with GCC, MinGW-w64, and Clang/Termux.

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

`make test` builds and runs `test_suite` (`test_suite.exe` on Windows) covering base64/config, routing/SNI sniffing, DNS/NAT64, crypto/registration JSON, Zero Trust token parsing, MASQUE capsule/varint encoding, SOCKS5 loopback, HTTP `CONNECT` loopback, and WireGuard Noise IKpsk2/AEAD.

### CMake (slim stripped Release build)

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target warpmux -j
strip build/warpmux
```

### Dependencies: required vs optional

- Required (included in repo): `third_party/cjson/` (lightweight JSON parser).
- Optional (only for full MASQUE H2/H3 + lwIP builds, fetched automatically by `scripts/fetch_deps.sh`): `BoringSSL`, `nghttp2`, `nghttp3`, `ngtcp2`, and `lwIP`.
- Without those optional libraries, `warpmux` still compiles cleanly using system OpenSSL in a smaller WireGuard-only build.
- To fetch and build all optional static libraries first, run:

```bash
bash scripts/fetch_deps.sh
```

Release builds enable `-ffunction-sections -fdata-sections`, `-Wl,--gc-sections` (`-Wl,-dead_strip` on macOS), and `-s` / `strip` to drop unused code and debug symbols. On Windows MinGW-w64, use:

```powershell
mingw32-make -j4 LDFLAGS="-s -Wl,--gc-sections -static-libgcc -static-libstdc++"
```

For upstream library tags and licenses, see [THIRD_PARTY.md](THIRD_PARTY.md).

## CLI Usage

Every flag has a matching `WARPMUX_*` environment variable. CLI flags override environment variables.

```text
Protocol:
  --masque                 use MASQUE tunnel (default: HTTP/2 over TLS)
  --h2, --http2            force MASQUE over HTTP/2 (TCP/TLS, default)
  --h3, --quic             force MASQUE over HTTP/3 (UDP/QUIC v1)
  --wg, --wireguard, --warp
                           use WireGuard tunnel (UDP)
  --protocol <name>        masque | wg

Zero Trust (Cloudflare Teams):
  --zero-trust, --zt       use Zero Trust profile (-zt.toml) / enroll
  --zt-team <name>         team name from <team>.cloudflareaccess.com
  --zt-client-id <id>      CF-Access-Client-Id (Service Token)
  --zt-client-secret <s>   CF-Access-Client-Secret (Service Token)
  --zt-token <jwt|url>     Access JWT or callback URL

Peer & TLS:
  --peer <ip:port>         force endpoint, skip automatic scan
  --wg-peer <ip:port>      force WireGuard endpoint
  --masque-peer <ip:port>  force MASQUE endpoint
  --masque-sni <host>      TLS SNI override (e.g. www.cloudflare.com)
  --quic-v2                enable QUIC v2 (default: QUIC v1)
  --no-quic-v2             force QUIC v1
  -4 / -6 / --dual         select IPv4, IPv6, or both (default: -4)
  --ip <v4|v6|both>        explicit IP family selection

Anti-DPI & Tunnel Options:
  --noize <profile>        WireGuard packet obfuscation profile (e.g. gfw)
  --keepalive <secs>       WireGuard keepalive interval in seconds
  --fragment               enable TLS ClientHello fragmentation (HTTP/2)
  --fragment-sni           split TLS record inside SNI field
  --fragment-size <n>      TLS fragment chunk size in bytes
  --fragment-delay <ms>    delay between TLS fragments in milliseconds
  --insecure               skip TLS certificate verification
  --tls-verify             enforce TLS certificate verification

Proxy & Routing:
  --http-proxy <addr:port|off>
                           local HTTP/CONNECT proxy (default: 127.0.0.1:8085)
  --bind <addr:port>       local SOCKS5 listen address (default: 127.0.0.1:8086)
  --upstream <url>         dial through socks5:// or http:// upstream proxy
  --route-block <list>     block domains, CIDRs, or ports
  --route-direct <list>    bypass tunnel for domains, CIDRs, or ports
  --mark <n>               set SO_MARK on outbound sockets (Linux)
  --nat64 <spec>           NAT64 prefix override
  --serve                  run local proxies only (without tunnel)

Config, Logging & Info:
  --config <path>          WireGuard identity TOML (default: warpmux.toml)
  --masque-config <path>   MASQUE identity TOML (default: warpmux-masque.toml)
  --stats                  log traffic counters periodically
  --stats-secs <n>         stats reporting interval in seconds (default: 60)
  --log-level <level>      error | warn | info | debug | trace (default: info)
  --verbose                shortcut for --log-level debug
  -m, --menu               open interactive console menu
  -v, --version            show version number only and exit
  --about                  show version, description, and repository URL
  --flags                  show compact list of all flags and exit
  -h, --help, help         show full help text and exit

Test Modes:
  --masque-h2-test         verify MASQUE HTTP/2 handshake and exit
  --masque-h3-test         verify MASQUE HTTP/3 handshake and exit
  --wg-test                verify WireGuard handshake and exit
  --probe-test             scan Cloudflare MASQUE /24 gateways
  --register-test          register a WARP identity and save TOML
  --trace-test             fetch /cdn-cgi/trace and exit
  --keygen-test            verify local X25519/P-256 key generation
  --doh-test <domain>      test DNS-over-HTTPS resolution
```

### Examples

```bash
# MASQUE HTTP/2 with TLS fragmentation
warpmux --masque --h2 --fragment

# MASQUE HTTP/3 (QUIC v1 / UDP)
warpmux --masque --h3

# WireGuard with gfw Noize profile
warpmux --wg --noize gfw

# SOCKS5 only on port 1080
warpmux --http-proxy off --bind 127.0.0.1:1080

# Test handshake against a specific peer and SNI
warpmux --masque-h2-test --peer 162.159.198.2:443 --masque-sni www.cloudflare.com

# Scan Cloudflare MASQUE /24 gateways
warpmux --probe-test
```

## Proxy Chaining

You can chain `warpmux` in either direction:

1. App -> `warpmux` -> Cloudflare: point browsers, Xray, sing-box, Clash, or any HTTP/SOCKS5 client to `127.0.0.1:8085` (HTTP) or `127.0.0.1:8086` (SOCKS5).
2. App -> `warpmux` -> Upstream -> Cloudflare: pass `--upstream socks5://127.0.0.1:PORT` or `--upstream http://127.0.0.1:PORT` (also configurable from menu `[5] -> [3]`). This works with MASQUE HTTP/2, `--serve`, `--register-test`, `--trace-test`, and `--doh-test`. MASQUE HTTP/3 and WireGuard use UDP and do not go through TCP HTTP/SOCKS5 upstreams.

If another tool already uses port `8085`, change one of them, for example: `warpmux --http-proxy 127.0.0.1:8087`.

## Interactive Menu (`--menu`)

Formatted to fit within 48 columns for Termux:

- `[1] Start Tunnel Now`: start with current settings
- `[2] Select Active Mode`: switch between `masque-h2`, `masque-h3`, `wireguard`, or `local-only`
- `[3] Peer, SNI & TLS Settings`: peer overrides, SNI, IP family (`v4`/`v6`/`both`), QUIC version (`v1`/`v2`), TLS verify, TOML paths
- `[4] Anti-DPI & Tunnel Options`: Noize profile (`off`/`gfw`/`custom`), keepalive, H2 TLS frag, H2 SNI split, chunk size, delay
- `[5] Network, Ports & Log Settings`: proxy mode/ports, upstream URL, block/direct rules, NAT64, Linux `SO_MARK`, log level, stats interval
- `[6] Zero Trust (Teams)`: toggle Zero Trust `ON`/`OFF`, enroll with Service Token or Access JWT, switch target protocol (`MASQUE`/`WireGuard`), setup guide
- `[7] Tools & Diagnostics`: H2/H3/WG handshake tests, `/24` probe, registration, trace, keygen test
- `[8] Help & Flags Reference`: compact flag list
- `[9] About warpmux`: version, listeners, repo URL
- `[R] Reset Settings to Defaults`: restore default session values (resets Zero Trust toggle to `OFF`)
- `[0] Close`: exit menu

Inside sub-menus: `0` or `back` goes up one level, `00` returns to main menu, `Enter` keeps the current value, and `-` clears a text field. Changes apply only to the current session; use CLI flags or `WARPMUX_*` env vars to make them persistent.

## Log Format

```text
2026-12-18T09:30:12.415Z | INF | app       | [h2/tcp|UP] warpmux MASQUE H2 tunnel | HTTP 127.0.0.1:8085 | SOCKS5 127.0.0.1:8086
```

Transport tags: `h2/tcp`, `h3/qudp`, `wg/udp`, `socks5/tcp`, `init/-`.

## Notes on Performance & TLS

- `TCP_NODELAY` is enabled on outbound TCP sockets (`src/net/socket.c`) to avoid Nagle delays during TLS handshakes and HTTP/2 framing.
- In `src/tunnel/lwip_port/lwipopts.h`, `TCP_WND` is `128 * TCP_MSS` (~156 KiB with window scaling) and `TCP_SND_BUF` is `48 * TCP_MSS` (~58.5 KiB).
- Non-mTLS connections share a cached `SSL_CTX` (`src/crypto/tls.c`) to avoid reloading system CA certificates on each handshake.
- Full builds link statically against BoringSSL because `ngtcp2` and QUIC TLS 1.3 key-export callbacks work directly with it without needing external runtime DLLs.

## Troubleshooting

- Zero Trust returns HTTP `403`: verify your Cloudflare One Device enrollment policy uses **Action: `Service Auth`** (not `Allow`) and includes your Service Token.
- Handshake fails or times out: try MASQUE HTTP/2 with fragmentation (`--masque --h2 --fragment --fragment-sni`), test a different SNI (`--masque-sni www.cloudflare.com`), or pick a working peer from `--probe-test`. For WireGuard, try `--wg --noize gfw`.
- Port `8085` or `8086` already in use: override with `--http-proxy 127.0.0.1:8087 --bind 127.0.0.1:8088` or disable HTTP with `--http-proxy off`.
- Old behavior after updating: delete the old binary and rebuild with `make clean && make all` (`mingw32-make clean && mingw32-make all` on Windows). Check `warpmux --version`.
- Termux drops in the background: run `termux-wake-lock` and exclude Termux from battery optimization.

## Bug Reports & Contact

- Repository: https://github.com/onmux/warpmux
- Issues: https://github.com/onmux/warpmux/issues
- Email: sysmux@gmail.com

## License

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution and [THIRD_PARTY.md](THIRD_PARTY.md) for third-party library licenses.
