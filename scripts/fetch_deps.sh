#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TP_DIR="${TP_DIR:-${ROOT_DIR}/third_party}"
mkdir -p "${TP_DIR}"

BSSL_TAG="${BSSL_TAG:-0.20261208.0}"
NGHTTP3_TAG="${NGHTTP3_TAG:-v1.19.0}"
NGTCP2_TAG="${NGTCP2_TAG:-v1.26.0}"
NGHTTP2_REF="${NGHTTP2_REF:-}"
LWIP_REF="${LWIP_REF:-}"

JOBS="${JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)}"

CMAKE_GEN_ARGS=()
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    CMAKE_GEN_ARGS=(-G "MinGW Makefiles")
    ;;
esac

CMAKE_EXTRA=()
if [[ -n "${CMAKE_EXTRA_ARGS:-}" ]]; then
  read -r -a CMAKE_EXTRA <<< "${CMAKE_EXTRA_ARGS}"
fi

clone_repo() {
  local url="$1"
  local dest="$2"
  local ref="$3"
  local recursive="${4:-0}"

  if [[ -d "${dest}/.git" ]]; then
    echo "[skip] ${dest} already cloned"
    return 0
  fi

  local args=(clone --depth 1)
  if [[ "${recursive}" == "1" ]]; then
    args+=(--recursive)
  fi
  if [[ -n "${ref}" ]]; then
    args+=(--branch "${ref}")
  fi
  git "${args[@]}" "${url}" "${dest}"
}

# 1. BoringSSL (static libssl.a + libcrypto.a)
if [[ ! -f "${TP_DIR}/boringssl/build/libssl.a" || ! -f "${TP_DIR}/boringssl/build/libcrypto.a" ]]; then
  echo "[deps] Building BoringSSL (${BSSL_TAG})..."
  clone_repo "https://github.com/google/boringssl.git" "${TP_DIR}/boringssl" "${BSSL_TAG}" 0
  cmake -S "${TP_DIR}/boringssl" -B "${TP_DIR}/boringssl/build" \
    ${CMAKE_GEN_ARGS[@]+"${CMAKE_GEN_ARGS[@]}"} \
    ${CMAKE_EXTRA[@]+"${CMAKE_EXTRA[@]}"} \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=OFF \
    -DCMAKE_C_FLAGS="-Wno-error" \
    -DCMAKE_CXX_FLAGS="-Wno-error"
  cmake --build "${TP_DIR}/boringssl/build" --target ssl crypto -j "${JOBS}"
else
  echo "[skip] BoringSSL already built"
fi

# 2. nghttp2 (force static libnghttp2.a, no DLL)
if [[ ! -f "${TP_DIR}/nghttp2/build/lib/libnghttp2.a" ]]; then
  echo "[deps] Building nghttp2 (static)..."
  clone_repo "https://github.com/nghttp2/nghttp2.git" "${TP_DIR}/nghttp2" "${NGHTTP2_REF}" 0
  rm -rf "${TP_DIR}/nghttp2/build"
  cmake -S "${TP_DIR}/nghttp2" -B "${TP_DIR}/nghttp2/build" \
    ${CMAKE_GEN_ARGS[@]+"${CMAKE_GEN_ARGS[@]}"} \
    ${CMAKE_EXTRA[@]+"${CMAKE_EXTRA[@]}"} \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=OFF \
    -DBUILD_STATIC_LIBS=ON \
    -DENABLE_LIB_ONLY=ON \
    -DENABLE_STATIC_LIB=ON \
    -DENABLE_SHARED_LIB=OFF \
    -DBUILD_TESTING=OFF
  cmake --build "${TP_DIR}/nghttp2/build" -j "${JOBS}"
else
  echo "[skip] nghttp2 already built"
fi

# 3. nghttp3 (static libnghttp3.a, recursive for sfparse)
if [[ ! -f "${TP_DIR}/nghttp3/build/lib/libnghttp3.a" ]]; then
  echo "[deps] Building nghttp3 (${NGHTTP3_TAG})..."
  clone_repo "https://github.com/ngtcp2/nghttp3.git" "${TP_DIR}/nghttp3" "${NGHTTP3_TAG}" 1
  cmake -S "${TP_DIR}/nghttp3" -B "${TP_DIR}/nghttp3/build" \
    ${CMAKE_GEN_ARGS[@]+"${CMAKE_GEN_ARGS[@]}"} \
    ${CMAKE_EXTRA[@]+"${CMAKE_EXTRA[@]}"} \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=OFF \
    -DENABLE_LIB_ONLY=ON \
    -DENABLE_STATIC_LIB=ON \
    -DENABLE_SHARED_LIB=OFF \
    -DBUILD_TESTING=OFF
  cmake --build "${TP_DIR}/nghttp3/build" -j "${JOBS}"
else
  echo "[skip] nghttp3 already built"
fi

# 4. ngtcp2 (static libngtcp2.a + BoringSSL crypto backend)
if [[ ! -f "${TP_DIR}/ngtcp2/build/lib/libngtcp2.a" || ! -f "${TP_DIR}/ngtcp2/build/crypto/boringssl/libngtcp2_crypto_boringssl.a" ]]; then
  echo "[deps] Building ngtcp2 (${NGTCP2_TAG})..."
  clone_repo "https://github.com/ngtcp2/ngtcp2.git" "${TP_DIR}/ngtcp2" "${NGTCP2_TAG}" 1
  BSSL_DIR="${TP_DIR}/boringssl"
  if command -v cygpath >/dev/null 2>&1; then
    BSSL_DIR="$(cygpath -m "${BSSL_DIR}")"
  fi
  cmake -S "${TP_DIR}/ngtcp2" -B "${TP_DIR}/ngtcp2/build" \
    ${CMAKE_GEN_ARGS[@]+"${CMAKE_GEN_ARGS[@]}"} \
    ${CMAKE_EXTRA[@]+"${CMAKE_EXTRA[@]}"} \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=OFF \
    -DENABLE_LIB_ONLY=ON \
    -DENABLE_STATIC_LIB=ON \
    -DENABLE_SHARED_LIB=OFF \
    -DBUILD_TESTING=OFF \
    -DENABLE_OPENSSL=OFF \
    -DENABLE_BORINGSSL=ON \
    -DBORINGSSL_INCLUDE_DIR="${BSSL_DIR}/include" \
    -DBORINGSSL_LIBRARIES="${BSSL_DIR}/build/libssl.a;${BSSL_DIR}/build/libcrypto.a"
  cmake --build "${TP_DIR}/ngtcp2/build" -j "${JOBS}"
else
  echo "[skip] ngtcp2 already built"
fi

# 5. lwIP (source only, compiled directly by Makefile/CMake)
if [[ ! -f "${TP_DIR}/lwip/src/core/init.c" ]]; then
  echo "[deps] Fetching lwIP..."
  clone_repo "https://github.com/lwip-tcpip/lwip.git" "${TP_DIR}/lwip" "${LWIP_REF}" 0
else
  echo "[skip] lwIP already present"
fi

echo "[deps] All third-party dependencies are ready under ${TP_DIR}."
