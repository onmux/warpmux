cmake_minimum_required(VERSION 3.16)
project(warpmux VERSION 1.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(MSVC)
    add_compile_options(/W4)
else()
    add_compile_options(-Wall -Wextra -Werror -ffunction-sections -fdata-sections)
    if(NOT WIN32)
        add_compile_definitions(_POSIX_C_SOURCE=200809L)
    endif()
endif()

set(WARPMUX_CORE_SRCS
    src/core/base.c
    src/core/config.c
    src/core/cli.c
    src/net/socket.c
    src/net/dns.c
    src/net/prober.c
    src/crypto/keys.c
    src/crypto/tls.c
    src/tunnel/http.c
    src/tunnel/masque_h2.c
    src/tunnel/masque_h3.c
    src/tunnel/wireguard.c
    src/tunnel/netstack.c
    src/proxy/routing.c
    src/proxy/socks5.c
    third_party/cjson/cJSON.c
)

set(WARPMUX_INCS
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/cjson
)

# Optional vendored lwIP
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/lwip/src/core/init.c")
    add_compile_definitions(WARPMUX_HAS_LWIP)
    list(APPEND WARPMUX_INCS
        ${CMAKE_CURRENT_SOURCE_DIR}/src/tunnel/lwip_port
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/lwip/src/include
    )
    list(APPEND WARPMUX_CORE_SRCS
        third_party/lwip/src/core/init.c
        third_party/lwip/src/core/def.c
        third_party/lwip/src/core/inet_chksum.c
        third_party/lwip/src/core/ip.c
        third_party/lwip/src/core/mem.c
        third_party/lwip/src/core/memp.c
        third_party/lwip/src/core/netif.c
        third_party/lwip/src/core/pbuf.c
        third_party/lwip/src/core/raw.c
        third_party/lwip/src/core/stats.c
        third_party/lwip/src/core/sys.c
        third_party/lwip/src/core/tcp.c
        third_party/lwip/src/core/tcp_in.c
        third_party/lwip/src/core/tcp_out.c
        third_party/lwip/src/core/timeouts.c
        third_party/lwip/src/core/udp.c
        third_party/lwip/src/core/ipv4/icmp.c
        third_party/lwip/src/core/ipv4/ip4.c
        third_party/lwip/src/core/ipv4/ip4_addr.c
        third_party/lwip/src/core/ipv4/ip4_frag.c
        third_party/lwip/src/core/ipv6/icmp6.c
        third_party/lwip/src/core/ipv6/ip6.c
        third_party/lwip/src/core/ipv6/ip6_addr.c
        third_party/lwip/src/core/ipv6/ip6_frag.c
        third_party/lwip/src/core/ipv6/nd6.c
    )
endif()

add_library(warpmux_core STATIC ${WARPMUX_CORE_SRCS})
target_include_directories(warpmux_core PUBLIC ${WARPMUX_INCS})

# Optional nghttp3 + ngtcp2 + ngtcp2_crypto_boringssl (must precede BoringSSL in link order)
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/nghttp3/build/lib/libnghttp3.a" AND
   EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/ngtcp2/build/lib/libngtcp2.a" AND
   EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/ngtcp2/build/crypto/boringssl/libngtcp2_crypto_boringssl.a")
    target_compile_definitions(warpmux_core PUBLIC WARPMUX_HAS_NGHTTP3 NGHTTP3_STATICLIB NGTCP2_STATICLIB)
    target_include_directories(warpmux_core PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/nghttp3/lib/includes
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/nghttp3/build/lib/includes
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/ngtcp2/lib/includes
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/ngtcp2/build/lib/includes
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/ngtcp2/crypto/includes
    )
    target_link_libraries(warpmux_core PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/nghttp3/build/lib/libnghttp3.a
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/ngtcp2/build/crypto/boringssl/libngtcp2_crypto_boringssl.a
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/ngtcp2/build/lib/libngtcp2.a
    )
endif()

# TLS backend: vendored BoringSSL or system OpenSSL
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/boringssl/build/libssl.a")
    target_include_directories(warpmux_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/third_party/boringssl/include)
    target_link_libraries(warpmux_core PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/boringssl/build/libssl.a
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/boringssl/build/libcrypto.a
    )
    if(ANDROID)
        enable_language(CXX)
        set_target_properties(warpmux_core PROPERTIES LINKER_LANGUAGE CXX)
    else()
        target_link_libraries(warpmux_core PUBLIC stdc++)
    endif()
    if(WIN32)
        target_link_libraries(warpmux_core PUBLIC crypt32)
    endif()
else()
    find_package(OpenSSL REQUIRED)
    target_link_libraries(warpmux_core PUBLIC OpenSSL::SSL OpenSSL::Crypto)
endif()

# Optional nghttp2
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/nghttp2/build/lib/libnghttp2.a")
    target_compile_definitions(warpmux_core PUBLIC WARPMUX_HAS_NGHTTP2 NGHTTP2_STATICLIB)
    target_include_directories(warpmux_core PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/nghttp2/lib/includes
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/nghttp2/build/lib/includes
    )
    target_link_libraries(warpmux_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/third_party/nghttp2/build/lib/libnghttp2.a)
elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/nghttp2/build/lib/libnghttp2.dll.a")
    target_compile_definitions(warpmux_core PUBLIC WARPMUX_HAS_NGHTTP2)
    target_include_directories(warpmux_core PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/nghttp2/lib/includes
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/nghttp2/build/lib/includes
    )
    target_link_libraries(warpmux_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/third_party/nghttp2/build/lib/libnghttp2.dll.a)
else()
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(NGHTTP2 QUIET libnghttp2)
        if(NGHTTP2_FOUND)
            target_compile_definitions(warpmux_core PUBLIC WARPMUX_HAS_NGHTTP2)
            target_include_directories(warpmux_core PUBLIC ${NGHTTP2_INCLUDE_DIRS})
            target_link_directories(warpmux_core PUBLIC ${NGHTTP2_LIBRARY_DIRS})
            target_link_libraries(warpmux_core PUBLIC ${NGHTTP2_LIBRARIES})
        endif()
    endif()
endif()

find_package(Threads REQUIRED)
target_link_libraries(warpmux_core PUBLIC Threads::Threads)
if(WIN32)
    target_link_libraries(warpmux_core PUBLIC ws2_32)
endif()

add_executable(warpmux src/app/main.c)
target_link_libraries(warpmux PRIVATE warpmux_core)
if(ANDROID)
    set_target_properties(warpmux PROPERTIES LINKER_LANGUAGE CXX)
endif()
if(APPLE)
    target_link_options(warpmux PRIVATE -Wl,-dead_strip)
elseif(NOT MSVC)
    target_link_options(warpmux PRIVATE -Wl,--gc-sections -s)
endif()

enable_testing()
add_executable(test_suite tests/test_suite.c)
if(NOT MSVC)
    target_compile_options(test_suite PRIVATE -UNDEBUG)
endif()
target_link_libraries(test_suite PRIVATE warpmux_core)
add_test(NAME warpmux_unit_tests COMMAND test_suite)
