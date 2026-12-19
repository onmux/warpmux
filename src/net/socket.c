#include "warpmux/net.h"
#ifndef _WIN32
#include <netinet/tcp.h>
#endif
#include "warpmux/config.h"


#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <process.h>
#define WM_POLL WSAPoll
typedef WSAPOLLFD wm_pollfd_t;
static int last_sock_err(void) { return WSAGetLastError(); }
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <sys/types.h>
#include <unistd.h>
#if (defined(__linux__) || defined(__ANDROID__)) && !defined(SO_MARK)
#define SO_MARK 36
#endif
#define WM_POLL poll
typedef struct pollfd wm_pollfd_t;
static int last_sock_err(void) { return errno; }
#endif

static uint32_t g_egress_mark = 0;

wm_error_t wm_net_init(void) {
#ifdef _WIN32
    WSADATA wsa;
    int rc = WSAStartup(MAKEWORD(2, 2), &wsa);
    if (rc != 0) {
        return wm_errf(WM_ERR_IO, "WSAStartup failed (%d)", rc);
    }
#else
    signal(SIGPIPE, SIG_IGN);
#endif
    return wm_err_ok();
}

void wm_net_cleanup(void) {
#ifdef _WIN32
    WSACleanup();
#endif
}

static bool parse_mark_u32(const char *raw, uint32_t *out) {
    if (raw == NULL) return false;
    while (*raw == ' ' || *raw == '\t') raw++;
    if (*raw == '\0') return false;

    int base = 10;
    if (raw[0] == '0' && (raw[1] == 'x' || raw[1] == 'X')) {
        base = 16;
        raw += 2;
    }
    if (*raw == '\0') return false;

    char *end = NULL;
    unsigned long val = strtoul(raw, &end, base);
    while (end != NULL && (*end == ' ' || *end == '\t')) end++;
    if (end == NULL || *end != '\0' || val > 0xFFFFFFFFUL) {
        return false;
    }
    *out = (uint32_t)val;
    return true;
}

wm_error_t wm_egress_init(void) {
    char buf[64];
    if (wm_env_get("WARPMUX_MARK", buf, sizeof(buf)) != 0 || buf[0] == '\0') {
        g_egress_mark = 0;
        return wm_err_ok();
    }

    uint32_t mark = 0;
    if (!parse_mark_u32(buf, &mark)) {
        return wm_errf(WM_ERR_IO,
            "'%s' is not a socket mark; give a number such as 255 or 0xff", buf);
    }

    if (mark == 0) {
        g_egress_mark = 0;
        return wm_err_ok();
    }

#if defined(__linux__) || defined(__ANDROID__)
    int probe = socket(AF_INET, SOCK_DGRAM, 0);
    if (probe < 0) {
        return wm_errf(WM_ERR_IO, "probe socket failed: %s", strerror(errno));
    }
    if (setsockopt(probe, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) != 0) {
        int err = errno;
        close(probe);
        return wm_errf(WM_ERR_IO,
            "cannot mark sockets with 0x%x: %s; marking needs root or CAP_NET_ADMIN",
            mark, strerror(err));
    }
    close(probe);
    g_egress_mark = mark;
    WM_LOGI("core", "[+] outgoing sockets carry firewall mark 0x%x", mark);
#else
    WM_LOGW("core", "[-] --mark only works on Linux and Android; sockets stay unmarked here");
    g_egress_mark = 0;
#endif

    return wm_err_ok();
}

uint32_t wm_egress_mark(void) {
    return g_egress_mark;
}

int wm_egress_apply(wm_sock_t sock) {
#if defined(__linux__) || defined(__ANDROID__)
    if (g_egress_mark != 0) {
        return setsockopt(sock, SOL_SOCKET, SO_MARK, &g_egress_mark, sizeof(g_egress_mark));
    }
#else
    (void)sock;
#endif
    return 0;
}

bool wm_parse_host_port(const char *spec, char *host_out, size_t host_sz, uint16_t *port_out) {
    if (spec == NULL || host_out == NULL || host_sz == 0 || port_out == NULL) {
        return false;
    }

    const char *port_str = NULL;
    if (spec[0] == '[') {
        const char *close_br = strchr(spec, ']');
        if (close_br == NULL || close_br[1] != ':') return false;
        size_t hlen = (size_t)(close_br - (spec + 1));
        if (hlen == 0 || hlen >= host_sz) return false;
        memcpy(host_out, spec + 1, hlen);
        host_out[hlen] = '\0';
        port_str = close_br + 2;
    } else {
        const char *colon = strrchr(spec, ':');
        if (colon == NULL) return false;
        size_t hlen = (size_t)(colon - spec);
        if (hlen == 0 || hlen >= host_sz) return false;
        memcpy(host_out, spec, hlen);
        host_out[hlen] = '\0';
        port_str = colon + 1;
    }

    if (*port_str == '\0') return false;
    char *end = NULL;
    unsigned long p = strtoul(port_str, &end, 10);
    if (end == port_str || *end != '\0' || p > 65535UL) {
        return false;
    }
    *port_out = (uint16_t)p;
    return true;
}

wm_sock_t wm_tcp_listen(const char *bind_ip, uint16_t port, wm_error_t *err_out) {
    char port_buf[16];
    snprintf(port_buf, sizeof(port_buf), "%u", (unsigned)port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags    = AI_PASSIVE | AI_NUMERICHOST;

    struct addrinfo *res = NULL;
    int rc = getaddrinfo(bind_ip, port_buf, &hints, &res);
    if (rc != 0 || res == NULL) {
        if (err_out) {
            *err_out = wm_errf(WM_ERR_SOCKS, "invalid bind address %s:%u", bind_ip, port);
        }
        return WM_BAD_SOCK;
    }

    wm_sock_t sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (sock == WM_BAD_SOCK) {
        int err = last_sock_err();
        freeaddrinfo(res);
        if (err_out) *err_out = wm_errf(WM_ERR_SOCKS, "socket() failed (%d)", err);
        return WM_BAD_SOCK;
    }

    int opt = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));

    if (bind(sock, res->ai_addr, (int)res->ai_addrlen) != 0) {
        int err = last_sock_err();
        freeaddrinfo(res);
        wm_sock_close(sock);
        if (err_out) {
            *err_out = wm_errf(WM_ERR_SOCKS, "bind(%s:%u) failed (%d)", bind_ip, port, err);
        }
        return WM_BAD_SOCK;
    }
    freeaddrinfo(res);

    if (listen(sock, 128) != 0) {
        int err = last_sock_err();
        wm_sock_close(sock);
        if (err_out) *err_out = wm_errf(WM_ERR_SOCKS, "listen() failed (%d)", err);
        return WM_BAD_SOCK;
    }

    if (err_out) *err_out = wm_err_ok();
    return sock;
}

wm_sock_t wm_tcp_accept(wm_sock_t listener) {
    return accept(listener, NULL, NULL);
}

static int set_nonblocking(wm_sock_t sock, bool nb) {
#ifdef _WIN32
    u_long mode = nb ? 1UL : 0UL;
    return ioctlsocket(sock, FIONBIO, &mode);
#else
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0) return -1;
    if (nb) flags |= O_NONBLOCK;
    else    flags &= ~O_NONBLOCK;
    return fcntl(sock, F_SETFL, flags);
#endif
}

wm_sock_t wm_tcp_connect(const char *host, uint16_t port, int timeout_ms, wm_error_t *err_out) {
    char port_buf[16];
    snprintf(port_buf, sizeof(port_buf), "%u", (unsigned)port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    int rc = getaddrinfo(host, port_buf, &hints, &res);
    if (rc != 0 || res == NULL) {
        if (err_out) *err_out = wm_errf(WM_ERR_IO, "resolve failed for %s", host);
        return WM_BAD_SOCK;
    }

    wm_sock_t connected = WM_BAD_SOCK;
    int last_err = 0;

    for (struct addrinfo *it = res; it != NULL; it = it->ai_next) {
        wm_sock_t sock = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (sock == WM_BAD_SOCK) {
            last_err = last_sock_err();
            continue;
        }
        wm_egress_apply(sock);

        if (timeout_ms > 0) {
            set_nonblocking(sock, true);
        }

        int cr = connect(sock, it->ai_addr, (int)it->ai_addrlen);
        if (cr == 0) {
            if (timeout_ms > 0) set_nonblocking(sock, false);
            connected = sock;
            break;
        }

        if (timeout_ms > 0) {
#ifdef _WIN32
            int e = WSAGetLastError();
            bool in_prog = (e == WSAEWOULDBLOCK || e == WSAEINPROGRESS);
#else
            int e = errno;
            bool in_prog = (e == EINPROGRESS);
#endif
            if (in_prog) {
                wm_pollfd_t pfd;
                memset(&pfd, 0, sizeof(pfd));
                pfd.fd     = sock;
                pfd.events = POLLOUT;
                if (WM_POLL(&pfd, 1, timeout_ms) > 0 && (pfd.revents & POLLOUT)) {
                    int so_err = 0;
                    socklen_t slen = (socklen_t)sizeof(so_err);
                    if (getsockopt(sock, SOL_SOCKET, SO_ERROR, (char *)&so_err, &slen) == 0 && so_err == 0) {
                        set_nonblocking(sock, false);
                        connected = sock;
                        break;
                    }
                    last_err = so_err;
                } else {
                    last_err = ETIMEDOUT;
                }
            } else {
                last_err = e;
            }
        } else {
            last_err = last_sock_err();
        }
        wm_sock_close(sock);
    }

    freeaddrinfo(res);
    if (connected != WM_BAD_SOCK) {
        int nd = 1;
        (void)setsockopt(connected, IPPROTO_TCP, TCP_NODELAY, (const char *)&nd, (socklen_t)sizeof(nd));
    }
    if (connected == WM_BAD_SOCK && err_out != NULL) {
        *err_out = wm_errf(WM_ERR_IO, "connect to %s:%u failed (%d)", host, port, last_err);
    } else if (err_out != NULL) {
        *err_out = wm_err_ok();
    }
    return connected;
}

void wm_sock_close(wm_sock_t sock) {
    if (sock == WM_BAD_SOCK) return;
#ifdef _WIN32
    closesocket(sock);
#else
    close(sock);
#endif
}

int wm_sock_send_all(wm_sock_t sock, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n = send(sock, (const char *)(buf + sent), (int)(len - sent), 0);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

int wm_sock_recv(wm_sock_t sock, uint8_t *buf, size_t cap) {
    return recv(sock, (char *)buf, (int)cap, 0);
}

int wm_sock_recv_exact(wm_sock_t sock, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        int n = recv(sock, (char *)(buf + got), (int)(len - got), 0);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

int wm_sock_peek_timeout(wm_sock_t sock, uint8_t *buf, size_t cap, int timeout_ms) {
    wm_pollfd_t pfd;
    memset(&pfd, 0, sizeof(pfd));
    pfd.fd     = sock;
    pfd.events = POLLIN;
    int ready = WM_POLL(&pfd, 1, timeout_ms);
    if (ready <= 0) {
        return 0;
    }
    int n = recv(sock, (char *)buf, (int)cap, MSG_PEEK);
    return n > 0 ? n : 0;
}

void wm_relay_bidirectional(wm_sock_t a, wm_sock_t b) {
    uint8_t buf[16384];
    bool a_open = true;
    bool b_open = true;

    while (a_open && b_open) {
        wm_pollfd_t fds[2];
        memset(fds, 0, sizeof(fds));
        fds[0].fd     = a;
        fds[0].events = POLLIN;
        fds[1].fd     = b;
        fds[1].events = POLLIN;

        int rc = WM_POLL(fds, 2, 30000);
        if (rc < 0) break;
        if (rc == 0) continue;

        if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            int n = recv(a, (char *)buf, sizeof(buf), 0);
            if (n <= 0) {
                a_open = false;
            } else if (wm_sock_send_all(b, buf, (size_t)n) != 0) {
                break;
            }
        }
        if (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
            int n = recv(b, (char *)buf, sizeof(buf), 0);
            if (n <= 0) {
                b_open = false;
            } else if (wm_sock_send_all(a, buf, (size_t)n) != 0) {
                break;
            }
        }
    }
}


#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

static uint32_t next_rand_u32(void) {
    static uint32_t state = 0x9E3779B9u;
    if (state == 0x9E3779B9u) {
        state ^= (uint32_t)time(NULL);
    }
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
}

static void frag_sleep_ms(uint64_t ms) {
    if (ms == 0) return;
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec ts;
    ts.tv_sec  = (time_t)(ms / 1000ULL);
    ts.tv_nsec = (long)((ms % 1000ULL) * 1000000ULL);
    nanosleep(&ts, NULL);
#endif
}

wm_frag_cfg_t wm_frag_disabled(void) {
    wm_frag_cfg_t cfg = {
        .enabled      = false,
        .size_min     = 1,
        .size_max     = 1,
        .delay_min_ms = 0,
        .delay_max_ms = 0,
        .sni_split    = false
    };
    return cfg;
}

static void parse_range(const char *spec, uint64_t def_lo, uint64_t def_hi,
                        uint64_t *lo_out, uint64_t *hi_out) {
    if (spec == NULL) {
        *lo_out = def_lo;
        *hi_out = def_hi;
        return;
    }
    while (*spec == ' ' || *spec == '\t') spec++;
    if (*spec == '\0') {
        *lo_out = def_lo;
        *hi_out = def_hi;
        return;
    }

    const char *dash = strchr(spec, '-');
    if (dash != NULL) {
        char *e1 = NULL, *e2 = NULL;
        unsigned long long a = strtoull(spec, &e1, 10);
        unsigned long long b = strtoull(dash + 1, &e2, 10);
        uint64_t lo = (e1 != spec) ? (uint64_t)a : def_lo;
        uint64_t hi = (e2 != dash + 1) ? (uint64_t)b : def_hi;
        *lo_out = lo < hi ? lo : hi;
        *hi_out = lo < hi ? hi : lo;
    } else {
        char *e = NULL;
        unsigned long long v = strtoull(spec, &e, 10);
        uint64_t val = (e != spec) ? (uint64_t)v : def_lo;
        *lo_out = val;
        *hi_out = val;
    }
}

wm_frag_cfg_t wm_frag_from_env(void) {
    wm_frag_cfg_t cfg;
    cfg.enabled   = wm_env_flag("WARPMUX_MASQUE_H2_FRAGMENT");
    cfg.sni_split = wm_env_flag("WARPMUX_MASQUE_H2_FRAGMENT_SNI");

    char size_buf[64]  = {0};
    char delay_buf[64] = {0};
    wm_env_get("WARPMUX_MASQUE_H2_FRAGMENT_SIZE", size_buf, sizeof(size_buf));
    wm_env_get("WARPMUX_MASQUE_H2_FRAGMENT_DELAY", delay_buf, sizeof(delay_buf));

    uint64_t smin = 8, smax = 16;
    parse_range(size_buf, 8, 16, &smin, &smax);
    if (smin < 1) smin = 1;
    if (smax < smin) smax = smin;
    cfg.size_min = (size_t)smin;
    cfg.size_max = (size_t)smax;

    uint64_t dmin = 2, dmax = 10;
    parse_range(delay_buf, 2, 10, &dmin, &dmax);
    cfg.delay_min_ms = dmin;
    cfg.delay_max_ms = dmax < dmin ? dmin : dmax;

    return cfg;
}

static bool read_be_n(const uint8_t *buf, size_t len, size_t at, size_t n, size_t *out) {
    if (at + n > len) return false;
    size_t acc = 0;
    for (size_t i = 0; i < n; i++) {
        acc = (acc << 8) | buf[at + i];
    }
    *out = acc;
    return true;
}

bool wm_frag_sni_range(const uint8_t *buf, size_t len, size_t *start_out, size_t *end_out) {
    if (buf == NULL || len < 44 || buf[0] != 0x16 || buf[5] != 0x01) {
        return false;
    }

    size_t at = 43;
    size_t v = 0;
    if (!read_be_n(buf, len, at, 1, &v)) return false;
    at += 1 + v;
    if (!read_be_n(buf, len, at, 2, &v)) return false;
    at += 2 + v;
    if (!read_be_n(buf, len, at, 1, &v)) return false;
    at += 1 + v;

    size_t ext_len = 0;
    if (!read_be_n(buf, len, at, 2, &ext_len)) return false;
    at += 2;
    size_t ext_end = at + ext_len;
    if (ext_end > len) return false;

    while (at + 4 <= ext_end) {
        size_t kind = 0, elen = 0;
        if (!read_be_n(buf, ext_end, at, 2, &kind) ||
            !read_be_n(buf, ext_end, at + 2, 2, &elen)) {
            return false;
        }
        size_t body = at + 4;
        if (body + elen > ext_end) return false;

        if (kind == 0x0000) {
            size_t entry = body + 2;
            size_t ntype = 0, hlen = 0;
            if (!read_be_n(buf, ext_end, entry, 1, &ntype) || ntype != 0) return false;
            if (!read_be_n(buf, ext_end, entry + 1, 2, &hlen)) return false;
            size_t host = entry + 3;
            if (hlen == 0 || host + hlen > len) return false;
            if (start_out) *start_out = host;
            if (end_out)   *end_out   = host + hlen;
            return true;
        }
        at = body + elen;
    }
    return false;
}

static size_t pick_chunk_len(const wm_frag_cfg_t *cfg, size_t remaining) {
    size_t hi = cfg->size_max < 1 ? 1 : cfg->size_max;
    if (hi > remaining) hi = remaining;
    size_t lo = cfg->size_min < 1 ? 1 : cfg->size_min;
    if (lo > hi) lo = hi;
    if (lo >= hi) return hi;
    return lo + (next_rand_u32() % (uint32_t)(hi - lo + 1));
}

static uint64_t pick_delay_ms(const wm_frag_cfg_t *cfg) {
    if (cfg->delay_max_ms == 0) return 0;
    if (cfg->delay_max_ms <= cfg->delay_min_ms) return cfg->delay_min_ms;
    uint64_t span = cfg->delay_max_ms - cfg->delay_min_ms + 1;
    return cfg->delay_min_ms + (next_rand_u32() % (uint32_t)span);
}

int wm_frag_send(wm_sock_t sock, const uint8_t *buf, size_t len, const wm_frag_cfg_t *cfg) {
    if (cfg == NULL || !cfg->enabled || len == 0) {
        return wm_sock_send_all(sock, buf, len);
    }

    size_t sni_start = 0, sni_end = 0;
    if (cfg->sni_split && wm_frag_sni_range(buf, len, &sni_start, &sni_end)) {
        size_t split = sni_start + (sni_end - sni_start) / 2;
        if (split > 0 && split < len) {
            if (wm_sock_send_all(sock, buf, split) != 0) return -1;
            frag_sleep_ms(pick_delay_ms(cfg));
            return wm_sock_send_all(sock, buf + split, len - split);
        }
    }

    size_t offset = 0;
    while (offset < len) {
        size_t chunk = pick_chunk_len(cfg, len - offset);
        if (wm_sock_send_all(sock, buf + offset, chunk) != 0) return -1;
        offset += chunk;
        if (offset < len) {
            frag_sleep_ms(pick_delay_ms(cfg));
        }
    }
    return 0;
}


#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool ci_prefix(const char *s, const char *prefix) {
    while (*prefix) {
        if (tolower((unsigned char)*s) != tolower((unsigned char)*prefix)) return false;
        s++;
        prefix++;
    }
    return true;
}

wm_error_t wm_upstream_parse(const char *url, wm_upstream_t *out) {
    if (out == NULL) return wm_errf(WM_ERR_UPSTREAM, "null output");
    memset(out, 0, sizeof(*out));
    if (url == NULL || url[0] == '\0') {
        out->kind = WM_UPSTREAM_NONE;
        return wm_err_ok();
    }

    const char *rest = NULL;
    if (ci_prefix(url, "socks5://") || ci_prefix(url, "socks5h://")) {
        out->kind = WM_UPSTREAM_SOCKS5;
        rest = strstr(url, "://") + 3;
    } else if (ci_prefix(url, "http://")) {
        out->kind = WM_UPSTREAM_HTTP;
        rest = url + 7;
    } else {
        return wm_errf(WM_ERR_UPSTREAM,
            "unsupported upstream scheme in '%s' (use socks5:// or http://)", url);
    }

    /* Strip optional trailing / */
    char buf[512];
    snprintf(buf, sizeof(buf), "%s", rest);
    char *slash = strchr(buf, '/');
    if (slash != NULL) *slash = '\0';

    const char *host_port = buf;
    char *at = strrchr(buf, '@');
    if (at != NULL) {
        *at = '\0';
        host_port = at + 1;
        char *colon = strchr(buf, ':');
        if (colon == NULL) {
            return wm_errf(WM_ERR_UPSTREAM, "upstream auth must be user:pass");
        }
        *colon = '\0';
        snprintf(out->username, sizeof(out->username), "%.127s", buf);
        snprintf(out->password, sizeof(out->password), "%.127s", colon + 1);
        out->has_auth = true;
    }

    if (!wm_parse_host_port(host_port, out->host, sizeof(out->host), &out->port) || out->port == 0) {
        return wm_errf(WM_ERR_UPSTREAM, "invalid upstream host:port in '%s'", url);
    }
    return wm_err_ok();
}

wm_error_t wm_upstream_from_env(wm_upstream_t *out) {
    char buf[512] = {0};
    wm_env_get("WARPMUX_UPSTREAM", buf, sizeof(buf));
    return wm_upstream_parse(buf, out);
}

static wm_sock_t dial_socks5(const wm_upstream_t *up, const char *target_host,
                               uint16_t target_port, int timeout_ms, wm_error_t *err_out) {
    wm_sock_t s = wm_tcp_connect(up->host, up->port, timeout_ms, err_out);
    if (s == WM_BAD_SOCK) return WM_BAD_SOCK;

    uint8_t greet[4] = { 0x05, up->has_auth ? 2 : 1, 0x00, 0x02 };
    size_t glen = up->has_auth ? 4 : 3;
    if (wm_sock_send_all(s, greet, glen) != 0) goto fail;

    uint8_t resp[2];
    if (wm_sock_recv_exact(s, resp, 2) != 0 || resp[0] != 0x05) goto fail;

    if (resp[1] == 0x02) {
        if (!up->has_auth) goto fail;
        size_t ulen = strlen(up->username);
        size_t plen = strlen(up->password);
        if (ulen > 255 || plen > 255) goto fail;
        uint8_t auth[520];
        size_t pos = 0;
        auth[pos++] = 0x01;
        auth[pos++] = (uint8_t)ulen;
        memcpy(auth + pos, up->username, ulen); pos += ulen;
        auth[pos++] = (uint8_t)plen;
        memcpy(auth + pos, up->password, plen); pos += plen;
        if (wm_sock_send_all(s, auth, pos) != 0) goto fail;
        uint8_t aresp[2];
        if (wm_sock_recv_exact(s, aresp, 2) != 0 || aresp[1] != 0x00) goto fail;
    } else if (resp[1] != 0x00) {
        goto fail;
    }

    size_t hlen = strlen(target_host);
    if (hlen == 0 || hlen > 255) goto fail;
    uint8_t req[265];
    req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03; req[4] = (uint8_t)hlen;
    memcpy(req + 5, target_host, hlen);
    req[5 + hlen] = (uint8_t)(target_port >> 8);
    req[6 + hlen] = (uint8_t)(target_port & 0xFF);
    if (wm_sock_send_all(s, req, 7 + hlen) != 0) goto fail;

    uint8_t rhead[4];
    if (wm_sock_recv_exact(s, rhead, 4) != 0 || rhead[0] != 0x05 || rhead[1] != 0x00) goto fail;

    size_t skip = 0;
    if (rhead[3] == 0x01) skip = 4 + 2;
    else if (rhead[3] == 0x04) skip = 16 + 2;
    else if (rhead[3] == 0x03) {
        uint8_t dlen = 0;
        if (wm_sock_recv_exact(s, &dlen, 1) != 0) goto fail;
        skip = (size_t)dlen + 2;
    } else {
        goto fail;
    }
    uint8_t discard[260];
    if (skip > sizeof(discard) || wm_sock_recv_exact(s, discard, skip) != 0) goto fail;

    if (err_out) *err_out = wm_err_ok();
    return s;

fail:
    wm_sock_close(s);
    if (err_out) *err_out = wm_errf(WM_ERR_UPSTREAM, "socks5 upstream handshake failed");
    return WM_BAD_SOCK;
}

static wm_sock_t dial_http(const wm_upstream_t *up, const char *target_host,
                             uint16_t target_port, int timeout_ms, wm_error_t *err_out) {
    wm_sock_t s = wm_tcp_connect(up->host, up->port, timeout_ms, err_out);
    if (s == WM_BAD_SOCK) return WM_BAD_SOCK;

    char req[1024];
    if (up->has_auth) {
        char creds[260];
        char b64[400];
        snprintf(creds, sizeof(creds), "%s:%s", up->username, up->password);
        wm_b64_encode((const uint8_t *)creds, strlen(creds), b64, sizeof(b64));
        snprintf(req, sizeof(req),
                 "CONNECT %s:%u HTTP/1.1\r\nHost: %s:%u\r\nProxy-Authorization: Basic %s\r\n\r\n",
                 target_host, (unsigned)target_port, target_host, (unsigned)target_port, b64);
    } else {
        snprintf(req, sizeof(req),
                 "CONNECT %s:%u HTTP/1.1\r\nHost: %s:%u\r\n\r\n",
                 target_host, (unsigned)target_port, target_host, (unsigned)target_port);
    }

    if (wm_sock_send_all(s, (const uint8_t *)req, strlen(req)) != 0) {
        wm_sock_close(s);
        if (err_out) *err_out = wm_errf(WM_ERR_UPSTREAM, "http CONNECT write failed");
        return WM_BAD_SOCK;
    }

    char resp[1024];
    size_t pos = 0;
    bool done = false;
    while (pos + 1 < sizeof(resp)) {
        uint8_t ch = 0;
        if (wm_sock_recv_exact(s, &ch, 1) != 0) break;
        resp[pos++] = (char)ch;
        resp[pos]     = '\0';
        if (pos >= 4 && memcmp(resp + pos - 4, "\r\n\r\n", 4) == 0) {
            done = true;
            break;
        }
    }

    if (!done || (strncmp(resp, "HTTP/1.1 200", 12) != 0 && strncmp(resp, "HTTP/1.0 200", 12) != 0)) {
        wm_sock_close(s);
        if (err_out) *err_out = wm_errf(WM_ERR_UPSTREAM, "http CONNECT rejected");
        return WM_BAD_SOCK;
    }

    if (err_out) *err_out = wm_err_ok();
    return s;
}

wm_sock_t wm_upstream_dial(const wm_upstream_t *up, const char *target_host,
                                 uint16_t target_port, int timeout_ms, wm_error_t *err_out) {
    if (up == NULL || up->kind == WM_UPSTREAM_NONE) {
        return wm_tcp_connect(target_host, target_port, timeout_ms, err_out);
    }
    if (up->kind == WM_UPSTREAM_SOCKS5) {
        return dial_socks5(up, target_host, target_port, timeout_ms, err_out);
    }
    return dial_http(up, target_host, target_port, timeout_ms, err_out);
}


#include <ctype.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

static const wm_nat64_prefix_t PUBLIC_NAT64[] = {
    { { 0x2a,0x00, 0x10,0x98, 0x00,0x2b, 0,0, 0,0, 0x00,0x01, 0,0, 0,0 }, "NL" },
    { { 0x2a,0x00, 0x10,0x98, 0x00,0x2c, 0,0, 0,0, 0x00,0x05, 0,0, 0,0 }, "GB" },
    { { 0x2a,0x01, 0x04,0xf9, 0xc0,0x10, 0x3f,0x02, 0x00,0x64, 0,0, 0,0, 0,0 }, "FI" },
    { { 0x26,0x02, 0xfc,0x59, 0x00,0x11, 0x00,0x64, 0,0, 0,0, 0,0, 0,0 }, "US" },
    { { 0x26,0x02, 0xfc,0x59, 0x00,0xb0, 0x00,0x64, 0,0, 0,0, 0,0, 0,0 }, "US" },
};

static bool ci_eq(const char *a, const char *b) {
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return false;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

size_t wm_nat64_public_prefixes(wm_nat64_prefix_t *out, size_t max_count) {
    size_t total = sizeof(PUBLIC_NAT64) / sizeof(PUBLIC_NAT64[0]);
    size_t n = total < max_count ? total : max_count;
    for (size_t i = 0; i < n; i++) {
        out[i] = PUBLIC_NAT64[i];
    }
    return n;
}

static bool parse_prefix96(const char *raw, uint8_t out[16]) {
    char buf[128];
    size_t len = strlen(raw);
    if (len == 0 || len >= sizeof(buf)) return false;
    memcpy(buf, raw, len + 1);

    char *slash = strchr(buf, '/');
    if (slash != NULL) {
        *slash = '\0';
        const char *plen = slash + 1;
        while (*plen == ' ' || *plen == '\t') plen++;
        if (strcmp(plen, "96") != 0) return false;
    }

    char *p = buf;
    while (*p == ' ' || *p == '\t' || *p == '[') p++;
    size_t plen = strlen(p);
    while (plen > 0 && (p[plen - 1] == ' ' || p[plen - 1] == '\t' || p[plen - 1] == ']')) {
        p[--plen] = '\0';
    }

    struct in6_addr a6;
    if (inet_pton(AF_INET6, p, &a6) != 1) return false;
    memcpy(out, &a6, 16);
    memset(out + 12, 0, 4);
    return true;
}

static void add_unique_prefix(wm_nat64_t *out, const uint8_t net[16], const char *country) {
    for (size_t i = 0; i < out->count; i++) {
        if (memcmp(out->prefixes[i].net, net, 16) == 0) return;
    }
    if (out->count < 16) {
        memcpy(out->prefixes[out->count].net, net, 16);
        out->prefixes[out->count].country = country;
        out->count++;
    }
}

wm_error_t wm_nat64_parse(const char *raw, wm_nat64_t *out) {
    if (out == NULL) return wm_errf(WM_ERR_CONFIG, "null output");
    memset(out, 0, sizeof(*out));

    if (raw == NULL) {
        out->mode = WM_NAT64_AUTO;
        return wm_err_ok();
    }
    while (*raw == ' ' || *raw == '\t') raw++;
    size_t rlen = strlen(raw);
    while (rlen > 0 && (raw[rlen - 1] == ' ' || raw[rlen - 1] == '\t')) rlen--;

    if (rlen == 0 || (rlen == 4 && ci_eq(raw, "auto"))) {
        out->mode = WM_NAT64_AUTO;
        return wm_err_ok();
    }
    if (rlen == 3 && ci_eq(raw, "off")) {
        out->mode = WM_NAT64_OFF;
        return wm_err_ok();
    }

    out->mode = WM_NAT64_PREFIXES;
    const char *p = raw;
    const char *end = raw + rlen;

    while (p < end) {
        const char *comma = memchr(p, ',', (size_t)(end - p));
        const char *seg_end = comma ? comma : end;
        while (p < seg_end && (*p == ' ' || *p == '\t')) p++;
        while (seg_end > p && (seg_end[-1] == ' ' || seg_end[-1] == '\t')) seg_end--;

        size_t slen = (size_t)(seg_end - p);
        char item[128];
        if (slen == 0 || slen >= sizeof(item)) {
            return wm_errf(WM_ERR_CONFIG, "invalid NAT64 entry");
        }
        memcpy(item, p, slen);
        item[slen] = '\0';

        if (slen == 2 && isalpha((unsigned char)item[0]) && isalpha((unsigned char)item[1])) {
            size_t found = 0;
            size_t total = sizeof(PUBLIC_NAT64) / sizeof(PUBLIC_NAT64[0]);
            for (size_t i = 0; i < total; i++) {
                if (ci_eq(item, PUBLIC_NAT64[i].country)) {
                    add_unique_prefix(out, PUBLIC_NAT64[i].net, PUBLIC_NAT64[i].country);
                    found++;
                }
            }
            if (found == 0) {
                return wm_errf(WM_ERR_CONFIG,
                    "warpmux knows no NAT64 in %s, only in NL, GB, FI, US", item);
            }
        } else {
            uint8_t net[16];
            if (!parse_prefix96(item, net)) {
                return wm_errf(WM_ERR_CONFIG,
                    "'%s' is not a NAT64 setting; give auto, off, countries or /96 prefixes", item);
            }
            add_unique_prefix(out, net, NULL);
        }
        p = comma ? comma + 1 : end;
    }

    return wm_err_ok();
}

wm_error_t wm_nat64_from_env(wm_nat64_t *out) {
    char buf[256] = {0};
    wm_env_get("WARPMUX_NAT64", buf, sizeof(buf));
    return wm_nat64_parse(buf, out);
}

void wm_nat64_embed_v4(const wm_nat64_prefix_t *prefix, const uint8_t ipv4[4], uint8_t ipv6_out[16]) {
    memcpy(ipv6_out, prefix->net, 12);
    memcpy(ipv6_out + 12, ipv4, 4);
}

bool wm_nat64_fmt_v6(const uint8_t ipv6[16], char *out, size_t out_size) {
    return inet_ntop(AF_INET6, ipv6, out, (socklen_t)out_size) != NULL;
}

int wm_sock_set_nonblock(wm_sock_t s, bool nonblock) {
    if (s == WM_BAD_SOCK) return -1;
#ifdef _WIN32
    u_long mode = nonblock ? 1UL : 0UL;
    return ioctlsocket(s, FIONBIO, &mode) == 0 ? 0 : -1;
#else
    int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0) return -1;
    if (nonblock) flags |= O_NONBLOCK;
    else          flags &= ~O_NONBLOCK;
    return fcntl(s, F_SETFL, flags) == 0 ? 0 : -1;
#endif
}
