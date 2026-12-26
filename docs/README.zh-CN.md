# WarpMux

<p align="center"><img src="logo.webp" alt="WarpMux" width="760"></p>

[English](../README.md) | 中文 | [Русский](README.ru.md) | [العربية](README.ar.md) | [Türkçe](README.tr.md) | [فارسی](README.fa.md)

`warpmux` 是一个紧凑的原生 C11 Cloudflare WARP 客户端(Windows 静态构建约 3 MB,版本 `v1.1.0`)。它在用户空间运行本地 HTTP/CONNECT(`127.0.0.1:8085`)和 SOCKS5(`127.0.0.1:8086`)代理,无需内核 TUN 驱动、root 权限或管理员权限。

支持的协议:
- MASQUE over HTTP/2(TCP/TLS,默认)
- MASQUE over HTTP/3(QUIC v1 / UDP,CONNECT-IP)
- WireGuard(UDP,Noise IKpsk2)

说明:`warpmux` 是本地代理,而不是系统级 VPN/TUN 驱动。请将浏览器、系统代理设置、命令行工具(`curl`)或 Android 上的 TUN-to-SOCKS5 应用(NekoBox、v2rayNG、Hiddify)指向 `127.0.0.1:8085`(HTTP)或 `127.0.0.1:8086`(SOCKS5)。无需安装 Root CA 证书。

## 连接稳定性与弹性

`warpmux` 专为在受限和不稳定网络环境下保持长时间、可靠连接而设计:
- **多协议切换**:可根据网络允许的情况在 MASQUE HTTP/2(TCP/TLS)、MASQUE HTTP/3(QUIC v1 / UDP)和 WireGuard(UDP)之间平滑切换。
- **反 DPI 传输选项**:内置面向 HTTP/2 的 TLS ClientHello 分片与 SNI 记录分割,以及面向 WireGuard 的 `Noize` 数据包混淆配置(`gfw` 或自定义)和可配置的 keepalive 间隔。
- **自动网关探测**:扫描 Cloudflare MASQUE `/24` 端点以定位响应正常的节点,而不是依赖单一硬编码 IP。
- **独立身份隔离**:普通版(`warpmux.toml`、`warpmux-masque.toml`)与 Zero Trust(`warpmux-zt.toml`、`warpmux-masque-zt.toml`)身份保存在独立文件中,开关 Zero Trust 不会覆盖或破坏任一配置。
- **低开销原生运行时**:纯 C11 编写,启用 `TCP_NODELAY`、缓存 `SSL_CTX`、调优的 lwIP TCP 窗口(`TCP_WND = 128 * TCP_MSS`,`TCP_SND_BUF = 48 * TCP_MSS`),以及无外部运行时 DLL 依赖的精简静态构建。

## 安装

### 一键安装(Termux、Linux、macOS)

[`warpmux.sh`](https://github.com/onmux/warpmux/blob/main/warpmux.sh) 会自动检测你的操作系统、libc(`glibc` 或 `musl`)与 CPU 架构,从 GitHub Releases 下载匹配的压缩包,校验其 SHA-256 哈希,并将 `warpmux` 安装到你的 `PATH` 中:

```bash
curl -fsSL https://raw.githubusercontent.com/onmux/warpmux/main/warpmux.sh -o warpmux.sh && chmod +x warpmux.sh && ./warpmux.sh install
```

不带参数运行 `./warpmux.sh` 可打开交互式菜单,也可直接传入命令:

```bash
./warpmux.sh install          # 安装最新版本
./warpmux.sh install v1.1.0   # 安装指定标签
./warpmux.sh reinstall        # 强制重新安装
./warpmux.sh update           # 更新到较新版本
./warpmux.sh status           # 显示路径和版本
./warpmux.sh uninstall        # 移除二进制文件(保留 TOML 文件)
```

在 Android(Termux)上,启动 `warpmux` 前请先运行 `termux-wake-lock`,以防止 Android 在后台挂起进程。

### 预编译二进制文件

发布压缩包与 `.sha256` 文件发布在 [Releases](https://github.com/onmux/warpmux/releases) 页面:

- Windows: `x86_64`(MinGW-w64 静态二进制文件,包含 BoringSSL、ngtcp2、nghttp3、nghttp2、lwIP 和 cJSON)
- Linux: `x86_64`、`arm64`、`armv7`(`glibc` 和 `musl`)
- macOS: `arm64`、`x86_64`
- Android(Termux): `arm64`、`armv7`、`x86_64`

在 macOS 上,为未签名的二进制文件清除 Gatekeeper 隔离属性:

```bash
xattr -d com.apple.quarantine warpmux
```

## 快速开始

1. 运行 `warpmux --menu`(Windows:`.\warpmux.exe --menu`)打开紧凑控制台菜单(适配 Termux 的 48 列宽度)。
2. 选择 `[1] Start Tunnel Now`。默认模式是 MASQUE HTTP/2(TCP/TLS),监听地址为:
   - HTTP/CONNECT: `127.0.0.1:8085`
   - SOCKS5: `127.0.0.1:8086`
3. 测试隧道:

```bash
curl -x http://127.0.0.1:8085 https://www.cloudflare.com/cdn-cgi/trace
curl -x socks5h://127.0.0.1:8086 https://www.cloudflare.com/cdn-cgi/trace
```

检查响应中是否包含 `warp=on`(或 `warp=plus`)。

## Zero Trust(Cloudflare Teams)

`warpmux` 支持直接从终端完成完整的 Cloudflare Zero Trust 注册与运行时开关切换。无需浏览器窗口或开发者工具 `Inspect` 步骤,因此在 Windows、Linux、macOS 和 Android(Termux)上都能使用完全相同的流程。

### 独立配置文件

普通版与 Zero Trust 身份分开存储,因此切换模式不会删除或覆盖你现有的注册信息:

| 协议 | 普通版配置文件 | Zero Trust 配置文件 |
| :--- | :--- | :--- |
| MASQUE(H2 / H3) | `warpmux-masque.toml` | `warpmux-masque-zt.toml` |
| WireGuard | `warpmux.toml` | `warpmux-zt.toml` |

### 在菜单中开启 / 关闭 Zero Trust

打开 `warpmux --menu`,进入 `[6] Zero Trust (Teams)`,然后选择:
- `[1] Toggle Zero Trust Mode`:在 `OFF`(普通版)和 `ON`(Zero Trust)之间切换。主菜单顶部会显示当前配置文件和模式,例如:`Config : warpmux-masque-zt.toml (Zero Trust)`。
- `[2] Enroll with Service Token`:使用 `CF-Access-Client-Id` 和 `CF-Access-Client-Secret` 注册 Zero Trust 设备(推荐)。
- `[3] Enroll with Access JWT`:通过粘贴原始 Access JWT 或回调 URL 进行注册。
- `[4] Switch Target Protocol`:在 Zero Trust 菜单内切换 `MASQUE` 与 `WireGuard` 目标配置文件。
- `[5] Setup Guide`:在终端中打印 Cloudflare One 快速配置清单。

将 Zero Trust 切换为 `ON`(或完成注册)后,返回主菜单(`[0]`)并按 `[1] Start Tunnel Now`,即可使用你的 Zero Trust 身份连接。再次选择 `[1] Toggle Zero Trust Mode` 可立即切换回 `OFF`(普通版)。

### Cloudflare One 配置(Service Token)

1. 打开 Cloudflare One 控制台。
2. 创建 Service Token:
   - 前往 **Access controls -> Service credentials -> Service Tokens**。
   - 点击 **Create Service Token**,设置名称,并复制 `CF-Access-Client-Id` 和 `CF-Access-Client-Secret`。
3. 配置 Device Enrollment 策略:
   - 前往 **Team & Resources -> Devices -> Management -> Device enrollment -> Manage -> Policies**。
   - 添加或编辑策略:
     - **Action**: `Service Auth`(重要:如果使用 `Allow` 而不是 `Service Auth`,Cloudflare 会对 Service Token 返回 HTTP `403`)。
     - **Include**: `Service Token` -> 选择你创建的令牌。
4. 在 `warpmux` 中注册:
   - 交互式菜单:`[6] Zero Trust (Teams) -> [2] Enroll with Service Token`。
   - 或 CLI 参数:

```bash
# 注册 MASQUE Zero Trust 配置文件(warpmux-masque-zt.toml)
warpmux --zero-trust --zt-team <team> --zt-client-id <CLIENT_ID> --zt-client-secret <CLIENT_SECRET>

# 注册 WireGuard Zero Trust 配置文件(warpmux-zt.toml)
warpmux --wg --zero-trust --zt-team <team> --zt-client-id <CLIENT_ID> --zt-client-secret <CLIENT_SECRET>

# 使用原始 Access JWT 或回调 URL 注册
warpmux --zero-trust --zt-token <JWT>

# 直接启动已注册的 Zero Trust 配置文件
warpmux --zero-trust
warpmux --wg --zero-trust
```

也可以设置环境变量:`WARPMUX_ZERO_TRUST=1`、`WARPMUX_ZT_TEAM`、`WARPMUX_ZT_CLIENT_ID`、`WARPMUX_ZT_CLIENT_SECRET` 和 `WARPMUX_ZT_TOKEN`。

安全说明:Service Token 密钥和 Access JWT 仅在注册请求期间使用,完成后立即在内存中清零,绝不会写入日志或磁盘。

## 从源码构建

使用 C11 编写,编译参数为 `-std=c11 -O2 -Wall -Wextra -Werror -ffunction-sections -fdata-sections`。支持 GCC、MinGW-w64 和 Clang/Termux。

### Linux / macOS / Termux(Make)

```bash
git clone https://github.com/onmux/warpmux.git
cd warpmux
make all
make test
```

### Windows(MinGW-w64)

```powershell
git clone https://github.com/onmux/warpmux.git
cd warpmux
mingw32-make clean
mingw32-make all
mingw32-make test
```

`make test` 会构建并运行 `test_suite`(Windows 上为 `test_suite.exe`),涵盖 base64/配置、路由/SNI 嗅探、DNS/NAT64、加密/注册 JSON、Zero Trust 令牌解析、MASQUE capsule/varint 编码、SOCKS5 回环、HTTP `CONNECT` 回环以及 WireGuard Noise IKpsk2/AEAD。

### CMake(精简 stripped Release 构建)

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target warpmux -j
strip build/warpmux
```

### 依赖说明:必需与可选

- 必需(已包含在仓库中):`third_party/cjson/`(轻量级 JSON 解析器)。
- 可选(仅用于完整 MASQUE H2/H3 + lwIP 构建,可由 `scripts/fetch_deps.sh` 自动拉取):`BoringSSL`、`nghttp2`、`nghttp3`、`ngtcp2` 和 `lwIP`。
- 没有这些可选库时,`warpmux` 仍可使用系统 OpenSSL 干净地编译为体积更小的仅 WireGuard 版本。
- 如需先获取并构建全部可选静态库,请运行:

```bash
bash scripts/fetch_deps.sh
```

Release 构建启用了 `-ffunction-sections -fdata-sections`、`-Wl,--gc-sections`(macOS 上为 `-Wl,-dead_strip`)以及 `-s` / `strip`,以移除未使用的代码和调试符号。在 Windows MinGW-w64 上请使用:

```powershell
mingw32-make -j4 LDFLAGS="-s -Wl,--gc-sections -static-libgcc -static-libstdc++"
```

上游库标签与许可证信息请参阅 [THIRD_PARTY.md](../THIRD_PARTY.md)。

## CLI 用法

每个参数都有对应的 `WARPMUX_*` 环境变量。CLI 参数优先于环境变量。

```text
协议:
  --masque                 使用 MASQUE 隧道(默认:基于 TLS 的 HTTP/2)
  --h2, --http2            强制使用 MASQUE over HTTP/2(TCP/TLS,默认)
  --h3, --quic             强制使用 MASQUE over HTTP/3(UDP/QUIC v1)
  --wg, --wireguard, --warp
                           使用 WireGuard 隧道(UDP)
  --protocol <name>        masque | wg

Zero Trust(Cloudflare Teams):
  --zero-trust, --zt       使用 Zero Trust 配置文件(-zt.toml) / 注册
  --zt-team <name>         <team>.cloudflareaccess.com 中的团队名称
  --zt-client-id <id>      CF-Access-Client-Id(Service Token)
  --zt-client-secret <s>   CF-Access-Client-Secret(Service Token)
  --zt-token <jwt|url>     Access JWT 或回调 URL

节点与 TLS:
  --peer <ip:port>         强制指定端点,跳过自动扫描
  --wg-peer <ip:port>      强制指定 WireGuard 端点
  --masque-peer <ip:port>  强制指定 MASQUE 端点
  --masque-sni <host>      覆盖 TLS SNI(例如 www.cloudflare.com)
  --quic-v2                启用 QUIC v2(默认:QUIC v1)
  --no-quic-v2             强制使用 QUIC v1
  -4 / -6 / --dual         选择 IPv4、IPv6 或双栈(默认:-4)
  --ip <v4|v6|both>        显式选择 IP 协议族

反 DPI 与隧道选项:
  --noize <profile>        WireGuard 数据包混淆配置(例如 gfw)
  --keepalive <secs>       WireGuard keepalive 间隔(秒)
  --fragment               启用 TLS ClientHello 分片(HTTP/2)
  --fragment-sni           在 SNI 字段内部拆分 TLS 记录
  --fragment-size <n>      TLS 分片块大小(字节)
  --fragment-delay <ms>    TLS 分片之间的延迟(毫秒)
  --insecure               跳过 TLS 证书校验
  --tls-verify             强制校验 TLS 证书

代理与路由:
  --http-proxy <addr:port|off>
                           本地 HTTP/CONNECT 代理(默认:127.0.0.1:8085)
  --bind <addr:port>       本地 SOCKS5 监听地址(默认:127.0.0.1:8086)
  --upstream <url>         通过 socks5:// 或 http:// 上游代理拨号
  --route-block <list>     拦截域名、CIDR 或端口
  --route-direct <list>    绕过隧道直连的域名、CIDR 或端口
  --mark <n>               为出站套接字设置 SO_MARK(Linux)
  --nat64 <spec>           覆盖 NAT64 前缀
  --serve                  仅运行本地代理(不启动隧道)

配置、日志与信息:
  --config <path>          WireGuard 身份 TOML(默认:warpmux.toml)
  --masque-config <path>   MASQUE 身份 TOML(默认:warpmux-masque.toml)
  --stats                  定期记录流量计数器
  --stats-secs <n>         统计报告间隔(秒,默认:60)
  --log-level <level>      error | warn | info | debug | trace(默认:info)
  --verbose                --log-level debug 的快捷方式
  -m, --menu               打开交互式控制台菜单
  -v, --version            仅显示版本号并退出
  --about                  显示版本、描述和仓库 URL
  --flags                  显示所有参数的紧凑列表并退出
  -h, --help, help         显示完整帮助文本并退出

测试模式:
  --masque-h2-test         验证 MASQUE HTTP/2 握手并退出
  --masque-h3-test         验证 MASQUE HTTP/3 握手并退出
  --wg-test                验证 WireGuard 握手并退出
  --probe-test             扫描 Cloudflare MASQUE /24 网关
  --register-test          注册 WARP 身份并保存 TOML
  --trace-test             获取 /cdn-cgi/trace 并退出
  --keygen-test            验证本地 X25519/P-256 密钥生成
  --doh-test <domain>      测试 DNS-over-HTTPS 解析
```

### 示例

```bash
# 带 TLS 分片的 MASQUE HTTP/2
warpmux --masque --h2 --fragment

# MASQUE HTTP/3(QUIC v1 / UDP)
warpmux --masque --h3

# 使用 gfw Noize 配置的 WireGuard
warpmux --wg --noize gfw

# 仅在 1080 端口运行 SOCKS5
warpmux --http-proxy off --bind 127.0.0.1:1080

# 针对指定节点和 SNI 测试握手
warpmux --masque-h2-test --peer 162.159.198.2:443 --masque-sni www.cloudflare.com

# 扫描 Cloudflare MASQUE /24 网关
warpmux --probe-test
```

## 代理链

你可以从任意方向串联使用 `warpmux`:

1. 应用 -> `warpmux` -> Cloudflare:将浏览器、Xray、sing-box、Clash 或任何 HTTP/SOCKS5 客户端指向 `127.0.0.1:8085`(HTTP)或 `127.0.0.1:8086`(SOCKS5)。
2. 应用 -> `warpmux` -> 上游代理 -> Cloudflare:传入 `--upstream socks5://127.0.0.1:PORT` 或 `--upstream http://127.0.0.1:PORT`(也可在菜单 `[5] -> [3]` 中配置)。这适用于 MASQUE HTTP/2、`--serve`、`--register-test`、`--trace-test` 和 `--doh-test`。MASQUE HTTP/3 和 WireGuard 使用 UDP,不会经过 TCP HTTP/SOCKS5 上游代理。

如果其他工具已占用 `8085` 端口,请修改其中一个,例如:`warpmux --http-proxy 127.0.0.1:8087`。

## 交互式菜单(`--menu`)

布局控制在 48 列以内以适配 Termux:

- `[1] Start Tunnel Now`:使用当前设置启动
- `[2] Select Active Mode`:在 `masque-h2`、`masque-h3`、`wireguard` 或 `local-only` 之间切换
- `[3] Peer, SNI & TLS Settings`:节点覆盖、SNI、IP 协议族(`v4`/`v6`/`both`)、QUIC 版本(`v1`/`v2`)、TLS 校验、TOML 路径
- `[4] Anti-DPI & Tunnel Options`:Noize 配置(`off`/`gfw`/`custom`)、keepalive、H2 TLS 分片、H2 SNI 分割、分片大小、延迟
- `[5] Network, Ports & Log Settings`:代理模式/端口、上游 URL、拦截/直连规则、NAT64、Linux `SO_MARK`、日志级别、统计间隔
- `[6] Zero Trust (Teams)`:开启/关闭 Zero Trust、使用 Service Token 或 Access JWT 注册、切换目标协议(`MASQUE`/`WireGuard`)、配置指南
- `[7] Tools & Diagnostics`:H2/H3/WG 握手测试、`/24` 探测、注册、trace、密钥生成测试
- `[8] Help & Flags Reference`:参数紧凑列表
- `[9] About warpmux`:版本、监听地址、仓库 URL
- `[R] Reset Settings to Defaults`:恢复默认会话值(并将 Zero Trust 开关重置为 `OFF`)
- `[0] Close`:退出菜单

在子菜单中:`0` 或 `back` 返回上一级,`00` 返回主菜单,`Enter` 保留当前值,`-` 清空文本字段。修改仅对当前会话生效;如需持久化,请使用 CLI 参数或 `WARPMUX_*` 环境变量。

## 日志格式

```text
2026-12-18T09:30:12.415Z | INF | app       | [h2/tcp|UP] warpmux MASQUE H2 tunnel | HTTP 127.0.0.1:8085 | SOCKS5 127.0.0.1:8086
```

传输标签:`h2/tcp`、`h3/qudp`、`wg/udp`、`socks5/tcp`、`init/-`。

## 性能与 TLS 说明

- 出站 TCP 套接字启用了 `TCP_NODELAY`(`src/net/socket.c`),避免 TLS 握手和 HTTP/2 帧传输期间的 Nagle 延迟。
- 在 `src/tunnel/lwip_port/lwipopts.h` 中,`TCP_WND` 为 `128 * TCP_MSS`(启用窗口缩放约 156 KiB),`TCP_SND_BUF` 为 `48 * TCP_MSS`(约 58.5 KiB)。
- 非 mTLS 连接共享缓存的 `SSL_CTX`(`src/crypto/tls.c`),避免每次握手都重新加载系统 CA 证书。
- 完整构建静态链接 BoringSSL,因为 `ngtcp2` 和 QUIC TLS 1.3 密钥导出回调可直接与其配合工作,无需外部运行时 DLL。

## 故障排查

- Zero Trust 返回 HTTP `403`:请确认 Cloudflare One 的 Device enrollment 策略使用的是 **Action: `Service Auth`**(而非 `Allow`),并包含你的 Service Token。
- 握手失败或超时:尝试带分片的 MASQUE HTTP/2(`--masque --h2 --fragment --fragment-sni`),测试其他 SNI(`--masque-sni www.cloudflare.com`),或从 `--probe-test` 中选择可用节点。对于 WireGuard,请尝试 `--wg --noize gfw`。
- 端口 `8085` 或 `8086` 已被占用:使用 `--http-proxy 127.0.0.1:8087 --bind 127.0.0.1:8088` 覆盖,或使用 `--http-proxy off` 禁用 HTTP。
- 更新后仍是旧行为:删除旧二进制文件并用 `make clean && make all`(Windows 上为 `mingw32-make clean && mingw32-make all`)重新构建。检查 `warpmux --version`。
- Termux 在后台掉线:运行 `termux-wake-lock`,并将 Termux 从电池优化中排除。

## 错误报告与联系方式

- 仓库: https://github.com/onmux/warpmux
- Issues: https://github.com/onmux/warpmux/issues
- 邮箱: sysmux@gmail.com

## 许可证

基于 [Apache License 2.0](../LICENSE) 授权。署名信息请参阅 [NOTICE](../NOTICE),第三方库许可证请参阅 [THIRD_PARTY.md](../THIRD_PARTY.md)。
