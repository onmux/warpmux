#include "warpmux/proxy.h"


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

#define TLS_HANDSHAKE    0x16
#define TLS_CLIENT_HELLO 0x01
#define EXT_SERVER_NAME  0x0000
#define SNI_HOST_NAME    0x00
#define MAX_HOST_LEN     253

static bool read_be16(const uint8_t *buf, size_t len, size_t at, size_t *out) {
    if (at + 2 > len) return false;
    *out = ((size_t)buf[at] << 8) | (size_t)buf[at + 1];
    return true;
}

static bool read_be24(const uint8_t *buf, size_t len, size_t at, size_t *out) {
    if (at + 3 > len) return false;
    *out = ((size_t)buf[at] << 16) | ((size_t)buf[at + 1] << 8) | (size_t)buf[at + 2];
    return true;
}

static bool is_ip_literal(const char *name) {
    struct in_addr a4;
    struct in6_addr a6;
    return inet_pton(AF_INET, name, &a4) == 1 || inet_pton(AF_INET6, name, &a6) == 1;
}

static bool plausible_host(const uint8_t *raw, size_t raw_len, char *out, size_t out_size) {
    if (raw == NULL || raw_len == 0 || raw_len > MAX_HOST_LEN || out == NULL || out_size == 0) {
        return false;
    }

    size_t start = 0;
    size_t end   = raw_len;
    while (start < end && isspace((unsigned char)raw[start])) start++;
    while (end > start && isspace((unsigned char)raw[end - 1])) end--;
    while (end > start && raw[end - 1] == '.') end--;

    size_t nlen = end - start;
    if (nlen == 0 || nlen > MAX_HOST_LEN || nlen + 1 > out_size) {
        return false;
    }

    bool has_dot = false;
    for (size_t i = 0; i < nlen; i++) {
        unsigned char c = raw[start + i];
        if (isalnum(c) || c == '-' || c == '.' || c == '_') {
            if (c == '.') has_dot = true;
            out[i] = (char)tolower(c);
        } else {
            return false;
        }
    }
    out[nlen] = '\0';

    if (!has_dot || is_ip_literal(out)) {
        out[0] = '\0';
        return false;
    }
    return true;
}

static bool first_server_name(const uint8_t *data, size_t data_len, char *out, size_t out_size) {
    size_t list_len = 0;
    if (!read_be16(data, data_len, 0, &list_len)) return false;

    size_t list_end = 2 + list_len;
    if (list_end > data_len) list_end = data_len;

    size_t at = 2;
    while (at + 3 <= list_end) {
        uint8_t kind = data[at];
        size_t len = 0;
        if (!read_be16(data, list_end, at + 1, &len)) return false;
        size_t start = at + 3;
        size_t end   = start + len;
        if (end > list_end) return false;

        if (kind == SNI_HOST_NAME) {
            return plausible_host(data + start, len, out, out_size);
        }
        at = end;
    }
    return false;
}

bool wm_sniff_tls_sni(const uint8_t *buf, size_t len, char *out, size_t out_size) {
    if (buf == NULL || len < 6 || buf[0] != TLS_HANDSHAKE) {
        return false;
    }

    size_t record_len = 0;
    if (!read_be16(buf, len, 3, &record_len)) return false;
    size_t record_end = 5 + record_len;
    if (record_end > len) record_end = len;
    if (record_end <= 5) return false;

    const uint8_t *body = buf + 5;
    size_t body_len     = record_end - 5;
    if (body_len < 4 || body[0] != TLS_CLIENT_HELLO) return false;

    size_t hello_len = 0;
    if (!read_be24(body, body_len, 1, &hello_len)) return false;
    size_t hello_end = 4 + hello_len;
    if (hello_end > body_len) hello_end = body_len;
    if (hello_end <= 4) return false;

    const uint8_t *hello = body + 4;
    size_t hlen          = hello_end - 4;

    size_t at = 2 + 32; /* version + random */
    if (at >= hlen) return false;

    size_t session_len = hello[at];
    at += 1 + session_len;
    if (at >= hlen) return false;

    size_t cipher_len = 0;
    if (!read_be16(hello, hlen, at, &cipher_len)) return false;
    at += 2 + cipher_len;
    if (at >= hlen) return false;

    size_t comp_len = hello[at];
    at += 1 + comp_len;
    if (at >= hlen) return false;

    size_t ext_len = 0;
    if (!read_be16(hello, hlen, at, &ext_len)) return false;
    at += 2;
    size_t ext_end = at + ext_len;
    if (ext_end > hlen) ext_end = hlen;

    while (at + 4 <= ext_end) {
        size_t kind = 0, elen = 0;
        if (!read_be16(hello, ext_end, at, &kind) ||
            !read_be16(hello, ext_end, at + 2, &elen)) {
            return false;
        }
        size_t data_start = at + 4;
        size_t data_end   = data_start + elen;
        if (data_end > ext_end) return false;

        if (kind == EXT_SERVER_NAME) {
            return first_server_name(hello + data_start, elen, out, out_size);
        }
        at = data_end;
    }

    return false;
}

static bool starts_with_http_method(const char *line, size_t len) {
    static const char *const METHODS[] = {
        "GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "TRACE ", "CONNECT "
    };
    for (size_t i = 0; i < sizeof(METHODS) / sizeof(METHODS[0]); i++) {
        size_t mlen = strlen(METHODS[i]);
        if (len >= mlen && memcmp(line, METHODS[i], mlen) == 0) {
            return true;
        }
    }
    return false;
}

static int ci_cmp_n(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int d = tolower((unsigned char)a[i]) - tolower((unsigned char)b[i]);
        if (d != 0) return d;
    }
    return 0;
}

bool wm_sniff_http_host(const uint8_t *buf, size_t len, char *out, size_t out_size) {
    if (buf == NULL || len == 0) return false;
    size_t head_len = len > WM_SNIFF_PEEK_BUDGET ? WM_SNIFF_PEEK_BUDGET : len;

    const char *text = (const char *)buf;
    const char *end  = text + head_len;
    const char *eol  = memchr(text, '\n', head_len);
    if (eol == NULL) eol = end;

    size_t req_len = (size_t)(eol - text);
    if (req_len > 0 && text[req_len - 1] == '\r') req_len--;
    if (!starts_with_http_method(text, req_len)) return false;

    bool has_http = false;
    for (size_t i = 0; i + 5 <= req_len; i++) {
        if (memcmp(text + i, "HTTP/", 5) == 0) {
            has_http = true;
            break;
        }
    }
    if (!has_http) return false;

    const char *cur = eol + 1;
    while (cur < end) {
        const char *next = memchr(cur, '\n', (size_t)(end - cur));
        if (next == NULL) next = end;
        size_t llen = (size_t)(next - cur);
        if (llen > 0 && cur[llen - 1] == '\r') llen--;
        if (llen == 0) break;

        const char *colon = memchr(cur, ':', llen);
        if (colon != NULL) {
            size_t name_len = (size_t)(colon - cur);
            if (name_len == 4 && ci_cmp_n(cur, "host", 4) == 0) {
                const char *val = colon + 1;
                size_t vlen = (size_t)((cur + llen) - val);
                while (vlen > 0 && (*val == ' ' || *val == '\t')) {
                    val++;
                    vlen--;
                }
                while (vlen > 0 && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t')) {
                    vlen--;
                }
                /* Strip optional :port */
                const char *last_colon = NULL;
                for (size_t i = vlen; i > 0; i--) {
                    if (val[i - 1] == ':') {
                        last_colon = val + (i - 1);
                        break;
                    }
                }
                if (last_colon != NULL) {
                    bool all_digits = true;
                    for (const char *p = last_colon + 1; p < val + vlen; p++) {
                        if (!isdigit((unsigned char)*p)) {
                            all_digits = false;
                            break;
                        }
                    }
                    if (all_digits && (last_colon + 1) < (val + vlen)) {
                        vlen = (size_t)(last_colon - val);
                    }
                }
                return plausible_host((const uint8_t *)val, vlen, out, out_size);
            }
        }
        cur = next + 1;
    }

    return false;
}

bool wm_sniff_host(const uint8_t *buf, size_t len, char *out, size_t out_size) {
    return wm_sniff_tls_sni(buf, len, out, out_size) ||
           wm_sniff_http_host(buf, len, out, out_size);
}


#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <arpa/inet.h>
#include <pthread.h>
#include <poll.h>
#include <stdatomic.h>
#endif

struct wm_socks_srv {
    wm_sock_t        listener;
    uint16_t           port;
    wm_socks_cfg_t  cfg;
    volatile int       stop;
#ifdef _WIN32
    HANDLE             accept_thread;
#else
    pthread_t          accept_thread;
#endif
};

typedef struct {
    wm_sock_t        client;
    wm_socks_srv_t *srv;
} client_ctx_t;

static void send_socks_reply(wm_sock_t client, uint8_t rep) {
    uint8_t reply[10] = { 0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
    wm_sock_send_all(client, reply, sizeof(reply));
}

static bool is_ip_host(const char *host) {
    struct in_addr a4;
    struct in6_addr a6;
    return inet_pton(AF_INET, host, &a4) == 1 || inet_pton(AF_INET6, host, &a6) == 1;
}

static void handle_client(wm_socks_srv_t *srv, wm_sock_t client) {
    uint8_t hdr[2];
    if (wm_sock_recv_exact(client, hdr, 2) != 0 || hdr[0] != 0x05) {
        wm_sock_close(client);
        return;
    }
    uint8_t nmethods = hdr[1];
    if (nmethods > 0) {
        uint8_t methods[255];
        if (wm_sock_recv_exact(client, methods, nmethods) != 0) {
            wm_sock_close(client);
            return;
        }
        bool has_noauth = false;
        for (uint8_t i = 0; i < nmethods; i++) {
            if (methods[i] == 0x00) {
                has_noauth = true;
                break;
            }
        }
        if (!has_noauth) {
            uint8_t deny[2] = { 0x05, 0xFF };
            wm_sock_send_all(client, deny, 2);
            wm_sock_close(client);
            return;
        }
    }

    uint8_t auth_ok[2] = { 0x05, 0x00 };
    if (wm_sock_send_all(client, auth_ok, 2) != 0) {
        wm_sock_close(client);
        return;
    }

    uint8_t req[4];
    if (wm_sock_recv_exact(client, req, 4) != 0 || req[0] != 0x05) {
        wm_sock_close(client);
        return;
    }
    if (req[1] != 0x01) { /* Only CONNECT (0x01) supported */
        send_socks_reply(client, 0x07);
        wm_sock_close(client);
        return;
    }

    char host[256] = {0};
    if (req[3] == 0x01) {
        uint8_t ip4[4];
        if (wm_sock_recv_exact(client, ip4, 4) != 0) {
            wm_sock_close(client);
            return;
        }
        inet_ntop(AF_INET, ip4, host, sizeof(host));
    } else if (req[3] == 0x03) {
        uint8_t dlen = 0;
        if (wm_sock_recv_exact(client, &dlen, 1) != 0 || dlen == 0) {
            wm_sock_close(client);
            return;
        }
        if (wm_sock_recv_exact(client, (uint8_t *)host, dlen) != 0) {
            wm_sock_close(client);
            return;
        }
        host[dlen] = '\0';
    } else if (req[3] == 0x04) {
        uint8_t ip6[16];
        if (wm_sock_recv_exact(client, ip6, 16) != 0) {
            wm_sock_close(client);
            return;
        }
        inet_ntop(AF_INET6, ip6, host, sizeof(host));
    } else {
        send_socks_reply(client, 0x08);
        wm_sock_close(client);
        return;
    }

    uint8_t pbytes[2];
    if (wm_sock_recv_exact(client, pbytes, 2) != 0) {
        wm_sock_close(client);
        return;
    }
    uint16_t port = (uint16_t)(((uint16_t)pbytes[0] << 8) | pbytes[1]);

    wm_route_action_t action = wm_routing_decide(srv->cfg.rules, host, port);
    if (action == WM_ROUTE_BLOCK) {
        send_socks_reply(client, 0x02);
        wm_sock_close(client);
        return;
    }

    if (send_socks_reply(client, 0x00), false) {
        wm_sock_close(client);
        return;
    }

    if (srv->cfg.sniff_sni && !wm_routing_is_empty(srv->cfg.rules) && is_ip_host(host)) {
        uint8_t peek_buf[WM_SNIFF_PEEK_BUDGET];
        int timeout = srv->cfg.sniff_ms > 0 ? srv->cfg.sniff_ms : 400;
        int n = wm_sock_peek_timeout(client, peek_buf, sizeof(peek_buf), timeout);
        if (n > 0) {
            char sniffed[256];
            if (wm_sniff_host(peek_buf, (size_t)n, sniffed, sizeof(sniffed))) {
                action = wm_routing_decide(srv->cfg.rules, sniffed, port);
                if (action == WM_ROUTE_BLOCK) {
                    wm_sock_close(client);
                    return;
                }
            }
        }
    }

    wm_sock_t remote = WM_BAD_SOCK;
    if (action == WM_ROUTE_PROXY && srv->cfg.proxy_dial != NULL) {
        remote = srv->cfg.proxy_dial(host, port, srv->cfg.proxy_ctx);
    } else {
        wm_error_t derr;
        remote = wm_tcp_connect(host, port, 15000, &derr);
    }

    if (remote == WM_BAD_SOCK) {
        wm_sock_close(client);
        return;
    }

    wm_relay_bidirectional(client, remote);
    wm_sock_close(remote);
    wm_sock_close(client);
}


static int recv_http_headers(wm_sock_t sock, char *buf, size_t cap, size_t *out_len) {
    size_t total = 0;
    while (total + 1 < cap) {
        int r = recv(sock, buf + total, (int)(cap - total - 1), 0);
        if (r <= 0) return -1;
        total += (size_t)r;
        buf[total] = '\0';
        if (strstr(buf, "\r\n\r\n") != NULL) {
            if (out_len) *out_len = total;
            return 0;
        }
    }
    return -1;
}

static void handle_http_client(wm_socks_srv_t *srv, wm_sock_t client) {
    char buf[8192];
    size_t total = 0;
    if (recv_http_headers(client, buf, sizeof(buf), &total) != 0) {
        wm_sock_close(client);
        return;
    }

    char *hdr_end = strstr(buf, "\r\n\r\n");
    if (hdr_end == NULL) {
        wm_sock_close(client);
        return;
    }
    size_t hdr_len = (size_t)(hdr_end - buf) + 4;
    size_t extra_len = total > hdr_len ? (total - hdr_len) : 0;

    char *line_end = strstr(buf, "\r\n");
    if (line_end == NULL) {
        wm_sock_close(client);
        return;
    }
    char req_line[1024];
    size_t rlen = (size_t)(line_end - buf);
    if (rlen >= sizeof(req_line)) rlen = sizeof(req_line) - 1;
    memcpy(req_line, buf, rlen);
    req_line[rlen] = '\0';

    char method[16] = {0}, target[512] = {0}, ver[16] = {0};
    if (sscanf(req_line, "%15s %511s %15s", method, target, ver) != 3) {
        const char *bad = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
        wm_sock_send_all(client, (const uint8_t *)bad, strlen(bad));
        wm_sock_close(client);
        return;
    }

    char host[256] = {0};
    uint16_t port = 80;
    bool is_connect = (strcmp(method, "CONNECT") == 0);
    const char *path_part = "/";

    if (is_connect) {
        port = 443;
        if (!wm_parse_host_port(target, host, sizeof(host), &port)) {
            const char *bad = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
            wm_sock_send_all(client, (const uint8_t *)bad, strlen(bad));
            wm_sock_close(client);
            return;
        }
    } else if (strncmp(target, "http://", 7) == 0) {
        const char *hp = target + 7;
        const char *slash = strchr(hp, '/');
        char hp_buf[256];
        size_t hplen = slash ? (size_t)(slash - hp) : strlen(hp);
        if (hplen >= sizeof(hp_buf)) hplen = sizeof(hp_buf) - 1;
        memcpy(hp_buf, hp, hplen);
        hp_buf[hplen] = '\0';
        path_part = slash ? slash : "/";
        if (strchr(hp_buf, ':') != NULL && hp_buf[0] != '[') {
            if (!wm_parse_host_port(hp_buf, host, sizeof(host), &port)) {
                const char *bad = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
                wm_sock_send_all(client, (const uint8_t *)bad, strlen(bad));
                wm_sock_close(client);
                return;
            }
        } else {
            snprintf(host, sizeof(host), "%s", hp_buf);
            port = 80;
        }
    } else {
        const char *bad = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
        wm_sock_send_all(client, (const uint8_t *)bad, strlen(bad));
        wm_sock_close(client);
        return;
    }

    wm_route_action_t action = wm_routing_decide(srv->cfg.rules, host, port);
    if (action == WM_ROUTE_BLOCK) {
        const char *deny = "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n";
        wm_sock_send_all(client, (const uint8_t *)deny, strlen(deny));
        wm_sock_close(client);
        return;
    }

    wm_sock_t remote = WM_BAD_SOCK;
    if (action == WM_ROUTE_PROXY && srv->cfg.proxy_dial != NULL) {
        remote = srv->cfg.proxy_dial(host, port, srv->cfg.proxy_ctx);
    } else {
        wm_error_t derr;
        remote = wm_tcp_connect(host, port, 15000, &derr);
    }
    if (remote == WM_BAD_SOCK) {
        const char *err = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
        wm_sock_send_all(client, (const uint8_t *)err, strlen(err));
        wm_sock_close(client);
        return;
    }

    if (is_connect) {
        const char *ok = "HTTP/1.1 200 Connection Established\r\n\r\n";
        if (wm_sock_send_all(client, (const uint8_t *)ok, strlen(ok)) != 0) {
            wm_sock_close(remote);
            wm_sock_close(client);
            return;
        }
        if (extra_len > 0) {
            (void)wm_sock_send_all(remote, (const uint8_t *)(buf + hdr_len), extra_len);
        }
    } else {
        char fwd_line[1024];
        int flen = snprintf(fwd_line, sizeof(fwd_line), "%s %s %s\r\n", method, path_part, ver);
        if (flen <= 0 || wm_sock_send_all(remote, (const uint8_t *)fwd_line, (size_t)flen) != 0) {
            wm_sock_close(remote);
            wm_sock_close(client);
            return;
        }
        size_t rest_len = total - (size_t)((line_end + 2) - buf);
        if (rest_len > 0) {
            (void)wm_sock_send_all(remote, (const uint8_t *)(line_end + 2), rest_len);
        }
    }

    wm_relay_bidirectional(client, remote);
    wm_sock_close(remote);
    wm_sock_close(client);
}

static void dispatch_client(wm_socks_srv_t *srv, wm_sock_t client) {
    if (srv->cfg.mixed_mode) {
        uint8_t first = 0;
        /* Wait briefly for first byte to distinguish SOCKS5 (0x05) vs HTTP */
#ifdef _WIN32
        WSAPOLLFD pfd = { .fd = client, .events = POLLIN, .revents = 0 };
        int pr = WSAPoll(&pfd, 1, 5000);
#else
        struct pollfd pfd = { .fd = client, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 5000);
#endif
        if (pr <= 0) {
            wm_sock_close(client);
            return;
        }
        int n = recv(client, (char *)&first, 1, MSG_PEEK);
        if (n <= 0) {
            wm_sock_close(client);
            return;
        }
        if (first == 0x05) {
            handle_client(srv, client);
        } else {
            handle_http_client(srv, client);
        }
    } else if (srv->cfg.http_mode) {
        handle_http_client(srv, client);
    } else {
        handle_client(srv, client);
    }
}

#ifdef _WIN32
static DWORD WINAPI client_thread_proc(LPVOID arg) {
    client_ctx_t *ctx = (client_ctx_t *)arg;
    dispatch_client(ctx->srv, ctx->client);
    free(ctx);
    return 0;
}
#else
static void *client_thread_proc(void *arg) {
    client_ctx_t *ctx = (client_ctx_t *)arg;
    dispatch_client(ctx->srv, ctx->client);
    free(ctx);
    return NULL;
}
#endif

static void accept_loop(wm_socks_srv_t *srv) {
    while (!srv->stop) {
#ifdef _WIN32
        WSAPOLLFD pfd = { .fd = srv->listener, .events = POLLIN, .revents = 0 };
        int pr = WSAPoll(&pfd, 1, 100);
#else
        struct pollfd pfd = { .fd = srv->listener, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 100);
#endif
        if (pr <= 0) continue;
        wm_sock_t client = wm_tcp_accept(srv->listener);
        if (client == WM_BAD_SOCK) {
            if (srv->stop) break;
            continue;
        }
        client_ctx_t *ctx = malloc(sizeof(*ctx));
        if (ctx == NULL) {
            wm_sock_close(client);
            continue;
        }
        ctx->client = client;
        ctx->srv    = srv;
#ifdef _WIN32
        HANDLE th = CreateThread(NULL, 0, client_thread_proc, ctx, 0, NULL);
        if (th != NULL) {
            CloseHandle(th);
        } else {
            wm_sock_close(client);
            free(ctx);
        }
#else
        pthread_t th;
        if (pthread_create(&th, NULL, client_thread_proc, ctx) == 0) {
            pthread_detach(th);
        } else {
            wm_sock_close(client);
            free(ctx);
        }
#endif
    }
}

#ifdef _WIN32
static DWORD WINAPI accept_thread_proc(LPVOID arg) {
    accept_loop((wm_socks_srv_t *)arg);
    return 0;
}
#else
static void *accept_thread_proc(void *arg) {
    accept_loop((wm_socks_srv_t *)arg);
    return NULL;
}
#endif

wm_socks_srv_t *wm_socks_start(const wm_socks_cfg_t *cfg, wm_error_t *err_out) {
    if (cfg == NULL || cfg->bind_addr == NULL) {
        if (err_out) *err_out = wm_errf(WM_ERR_SOCKS, "missing bind address");
        return NULL;
    }

    char ip[128];
    uint16_t port = 0;
    if (!wm_parse_host_port(cfg->bind_addr, ip, sizeof(ip), &port)) {
        if (err_out) *err_out = wm_errf(WM_ERR_SOCKS, "invalid bind address '%s'", cfg->bind_addr);
        return NULL;
    }

    wm_sock_t listener = wm_tcp_listen(ip, port, err_out);
    if (listener == WM_BAD_SOCK) {
        return NULL;
    }

    struct sockaddr_storage ss;
    socklen_t slen = (socklen_t)sizeof(ss);
    uint16_t bound_port = port;
    if (getsockname(listener, (struct sockaddr *)&ss, &slen) == 0) {
        if (ss.ss_family == AF_INET) {
            bound_port = ntohs(((struct sockaddr_in *)&ss)->sin_port);
        } else if (ss.ss_family == AF_INET6) {
            bound_port = ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
        }
    }

    wm_socks_srv_t *srv = calloc(1, sizeof(*srv));
    if (srv == NULL) {
        wm_sock_close(listener);
        if (err_out) *err_out = wm_errf(WM_ERR_SOCKS, "out of memory");
        return NULL;
    }
    srv->listener = listener;
    srv->port     = bound_port;
    srv->cfg      = *cfg;
    srv->stop     = 0;

#ifdef _WIN32
    srv->accept_thread = CreateThread(NULL, 0, accept_thread_proc, srv, 0, NULL);
    if (srv->accept_thread == NULL) {
#else
    if (pthread_create(&srv->accept_thread, NULL, accept_thread_proc, srv) != 0) {
#endif
        wm_sock_close(listener);
        free(srv);
        if (err_out) *err_out = wm_errf(WM_ERR_SOCKS, "failed to start accept thread");
        return NULL;
    }

    if (err_out) *err_out = wm_err_ok();
    return srv;
}

uint16_t wm_socks_port(const wm_socks_srv_t *srv) {
    return srv != NULL ? srv->port : 0;
}

void wm_socks_stop(wm_socks_srv_t *srv) {
    if (srv == NULL) return;
    srv->stop = 1;
#ifdef _WIN32
    shutdown(srv->listener, SD_BOTH);
#else
    shutdown(srv->listener, SHUT_RDWR);
#endif
    wm_sock_close(srv->listener);
#ifdef _WIN32
    WaitForSingleObject(srv->accept_thread, INFINITE);
    CloseHandle(srv->accept_thread);
#else
    pthread_join(srv->accept_thread, NULL);
#endif
    free(srv);
}
