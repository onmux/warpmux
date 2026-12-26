ifeq ($(origin CC),default)
CC := gcc
endif

CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -ffunction-sections -fdata-sections
ifneq ($(OS),Windows_NT)
	CFLAGS += -D_POSIX_C_SOURCE=200809L
endif
ifeq ($(OS),Windows_NT)
LDFLAGS ?= -s -Wl,--gc-sections -static-libgcc -static-libstdc++
else
LDFLAGS ?= -s -Wl,--gc-sections
endif
INCLUDES := -Iinclude -Ithird_party/cjson

CORE_SRCS := \
	src/core/base.c \
	src/core/config.c \
	src/core/cli.c \
	src/net/socket.c \
	src/net/dns.c \
	src/net/prober.c \
	src/crypto/keys.c \
	src/crypto/tls.c \
	src/tunnel/http.c \
	src/tunnel/masque_h2.c \
	src/tunnel/masque_h3.c \
	src/tunnel/wireguard.c \
	src/tunnel/netstack.c \
	src/proxy/routing.c \
	src/proxy/socks5.c \
	third_party/cjson/cJSON.c

APP_SRCS  := $(CORE_SRCS) src/app/main.c
TEST_SRCS := $(CORE_SRCS) tests/test_suite.c

# Optional vendored BoringSSL
ifneq ($(wildcard third_party/boringssl/build/libssl.a),)
	INCLUDES += -Ithird_party/boringssl/include
	TLS_LIBS := third_party/boringssl/build/libssl.a third_party/boringssl/build/libcrypto.a
	ifeq ($(OS),Windows_NT)
		TLS_LIBS += -lstdc++ -lcrypt32
	else
		TLS_LIBS += -lstdc++
	endif
else
	TLS_LIBS := -lssl -lcrypto
endif

# Optional vendored nghttp2 (supports static libnghttp2.a or MinGW import libnghttp2.dll.a)
ifneq ($(wildcard third_party/nghttp2/build/lib/libnghttp2.a),)
	CFLAGS   += -DWARPMUX_HAS_NGHTTP2 -DNGHTTP2_STATICLIB
	INCLUDES += -Ithird_party/nghttp2/lib/includes -Ithird_party/nghttp2/build/lib/includes
	H2_LIBS  := third_party/nghttp2/build/lib/libnghttp2.a
else ifneq ($(wildcard third_party/nghttp2/build/lib/libnghttp2.dll.a),)
	CFLAGS   += -DWARPMUX_HAS_NGHTTP2
	INCLUDES += -Ithird_party/nghttp2/lib/includes -Ithird_party/nghttp2/build/lib/includes
	H2_LIBS  := third_party/nghttp2/build/lib/libnghttp2.dll.a
else
	H2_LIBS  :=
endif

# Optional vendored nghttp3 + ngtcp2 + ngtcp2_crypto_boringssl
ifneq ($(wildcard third_party/nghttp3/build/lib/libnghttp3.a),)
ifneq ($(wildcard third_party/ngtcp2/build/lib/libngtcp2.a),)
ifneq ($(wildcard third_party/ngtcp2/build/crypto/boringssl/libngtcp2_crypto_boringssl.a),)
	CFLAGS   += -DWARPMUX_HAS_NGHTTP3 -DNGHTTP3_STATICLIB -DNGTCP2_STATICLIB
	INCLUDES += -Ithird_party/nghttp3/lib/includes -Ithird_party/nghttp3/build/lib/includes
	INCLUDES += -Ithird_party/ngtcp2/lib/includes -Ithird_party/ngtcp2/build/lib/includes -Ithird_party/ngtcp2/crypto/includes
	H3_LIBS  := third_party/nghttp3/build/lib/libnghttp3.a \
	            third_party/ngtcp2/build/crypto/boringssl/libngtcp2_crypto_boringssl.a \
	            third_party/ngtcp2/build/lib/libngtcp2.a
else
	H3_LIBS  :=
endif
else
	H3_LIBS  :=
endif
else
	H3_LIBS  :=
endif

# Optional vendored lwIP (NO_SYS=1)
ifneq ($(wildcard third_party/lwip/src/core/init.c),)
ifneq ($(wildcard third_party/lwip/src/include/lwip/opt.h)$(wildcard third_party/lwip/include/lwip/opt.h),)
	CFLAGS   += -DWARPMUX_HAS_LWIP
	INCLUDES += -Isrc/tunnel/lwip_port -Ithird_party/lwip/src/include -Ithird_party/lwip/include
	LWIP_SRCS := \
		third_party/lwip/src/core/init.c \
		third_party/lwip/src/core/def.c \
		third_party/lwip/src/core/inet_chksum.c \
		third_party/lwip/src/core/ip.c \
		third_party/lwip/src/core/mem.c \
		third_party/lwip/src/core/memp.c \
		third_party/lwip/src/core/netif.c \
		third_party/lwip/src/core/pbuf.c \
		third_party/lwip/src/core/raw.c \
		third_party/lwip/src/core/stats.c \
		third_party/lwip/src/core/sys.c \
		third_party/lwip/src/core/tcp.c \
		third_party/lwip/src/core/tcp_in.c \
		third_party/lwip/src/core/tcp_out.c \
		third_party/lwip/src/core/timeouts.c \
		third_party/lwip/src/core/udp.c \
		third_party/lwip/src/core/ipv4/icmp.c \
		third_party/lwip/src/core/ipv4/ip4.c \
		third_party/lwip/src/core/ipv4/ip4_addr.c \
		third_party/lwip/src/core/ipv4/ip4_frag.c \
		third_party/lwip/src/core/ipv6/icmp6.c \
		third_party/lwip/src/core/ipv6/ip6.c \
		third_party/lwip/src/core/ipv6/ip6_addr.c \
		third_party/lwip/src/core/ipv6/ip6_frag.c \
		third_party/lwip/src/core/ipv6/nd6.c
else
	LWIP_SRCS :=
endif
else
	LWIP_SRCS :=
endif

LWIP_OBJS := $(LWIP_SRCS:.c=.o)

ifeq ($(OS),Windows_NT)
	BIN_EXT := .exe
	SYS_LIBS := -lws2_32 -pthread
else
	BIN_EXT :=
	SYS_LIBS := -pthread
endif

TARGET   := warpmux$(BIN_EXT)
TEST_BIN := test_suite$(BIN_EXT)

.PHONY: all test clean

all: $(TARGET)

third_party/lwip/%.o: third_party/lwip/%.c
	$(CC) -std=c11 -O2 -ffunction-sections -fdata-sections -w $(INCLUDES) -c $< -o $@

$(TARGET): $(APP_SRCS) $(LWIP_OBJS)
	$(CC) $(CFLAGS) $(INCLUDES) $^ -o $@ $(LDFLAGS) $(H3_LIBS) $(H2_LIBS) $(TLS_LIBS) $(SYS_LIBS)
ifneq ($(wildcard third_party/nghttp2/build/lib/libnghttp2.dll),)
	cmd /c copy /Y third_party\nghttp2\build\lib\libnghttp2.dll . >nul 2>nul || cp -f third_party/nghttp2/build/lib/libnghttp2.dll .
endif

$(TEST_BIN): $(TEST_SRCS) $(LWIP_OBJS)
	$(CC) $(CFLAGS) $(INCLUDES) $^ -o $@ $(LDFLAGS) $(H3_LIBS) $(H2_LIBS) $(TLS_LIBS) $(SYS_LIBS)

test: $(TEST_BIN)
	./$(TEST_BIN)

clean:
ifeq ($(OS),Windows_NT)
	-cmd /c del /Q /F $(TARGET) $(TEST_BIN) test_warpmux.toml $(subst /,\,$(LWIP_OBJS)) 2>nul
else
	rm -f $(TARGET) $(TEST_BIN) test_warpmux.toml $(LWIP_OBJS)
endif
