# Third-Party Dependencies

Large vendored libraries are excluded from this repository via `.gitignore` (except `third_party/cjson/`, which is a lightweight JSON parser included directly).

Clone and build them under `third_party/` using the exact upstream sources and tags below:

| Library | Upstream Repository | Version / Tag | License | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **BoringSSL** | `https://github.com/google/boringssl` | `0.20261208.0` | `Apache-2.0` / `ISC` / `OpenSSL` | TLS 1.3, mTLS, QUIC crypto |
| **ngtcp2** | `https://github.com/ngtcp2/ngtcp2` | `v1.26.0` | `MIT` | QUIC transport & RFC 9221 datagrams |
| **nghttp3** | `https://github.com/ngtcp2/nghttp3` | `v1.19.0` | `MIT` | HTTP/3 framing & RFC 9297/9484 datagrams |
| **nghttp2** | `https://github.com/nghttp2/nghttp2` | — | `MIT` | HTTP/2 MASQUE (`--h2`) |
| **lwIP** | `https://github.com/lwip-tcpip/lwip` | — | `BSD-3-Clause` | Userspace TCP/IP stack (`NO_SYS=1`) |
| **cJSON** (compatible minimal parser) | `https://github.com/DaveGamble/cJSON` | — | `MIT` | JSON parser (included in `third_party/cjson/`) |

> **Note on license compliance:** Full upstream license texts are kept inside each library's cloned directory (`third_party/<name>/LICENSE` or `COPYING`). When distributing prebuilt static binaries (for example in GitHub Releases or an Android app), include the corresponding copyright and license notices in your archive or in your app's *Open Source Licenses* screen.

## Quick Clone & Static Build (Windows MinGW-w64)

```powershell
# 1. nghttp3 (note --recursive for sfparse submodule)
git clone --recursive --branch v1.19.0 --depth 1 https://github.com/ngtcp2/nghttp3 third_party/nghttp3
cmake -S third_party/nghttp3 -B third_party/nghttp3/build -G "MinGW Makefiles" `
  -DCMAKE_BUILD_TYPE=Release -DENABLE_LIB_ONLY=ON -DENABLE_STATIC_LIB=ON `
  -DENABLE_SHARED_LIB=OFF -DBUILD_TESTING=OFF
cmake --build third_party/nghttp3/build -j4

# 2. ngtcp2 (linked against BoringSSL)
$BSSL = ($PWD.Path -replace '\\', '/') + "/third_party/boringssl"
git clone --recursive --branch v1.26.0 --depth 1 https://github.com/ngtcp2/ngtcp2 third_party/ngtcp2
cmake -S third_party/ngtcp2 -B third_party/ngtcp2/build -G "MinGW Makefiles" `
  -DCMAKE_BUILD_TYPE=Release -DENABLE_LIB_ONLY=ON -DENABLE_STATIC_LIB=ON `
  -DENABLE_SHARED_LIB=OFF -DBUILD_TESTING=OFF -DENABLE_OPENSSL=OFF `
  -DENABLE_BORINGSSL=ON -DBORINGSSL_INCLUDE_DIR="$BSSL/include" `
  -DBORINGSSL_LIBRARIES="$BSSL/build/libssl.a;$BSSL/build/libcrypto.a"
cmake --build third_party/ngtcp2/build -j4
```
