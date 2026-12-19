#include "warpmux/masque.h"
#include "warpmux/crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
typedef CRITICAL_SECTION wm_h2_mutex_t;
#define wm_h2_mu_init(m)    InitializeCriticalSection(m)
#define wm_h2_mu_lock(m)    EnterCriticalSection(m)
#define wm_h2_mu_unlock(m)  LeaveCriticalSection(m)
#define wm_h2_mu_destroy(m) DeleteCriticalSection(m)
#else
#include <pthread.h>
typedef pthread_mutex_t wm_h2_mutex_t;
#define wm_h2_mu_init(m)    pthread_mutex_init(m, NULL)
#define wm_h2_mu_lock(m)    pthread_mutex_lock(m)
#define wm_h2_mu_unlock(m)  pthread_mutex_unlock(m)
#define wm_h2_mu_destroy(m) pthread_mutex_destroy(m)
#endif

#ifdef WARPMUX_HAS_NGHTTP2
static uint64_t h2_now_ms(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
#endif
}
#endif

size_t wm_varint_encode(uint64_t val, uint8_t *out, size_t cap) {
    if (out == NULL) return 0;
    if (val <= 63ULL) {
        if (cap < 1) return 0;
        out[0] = (uint8_t)val;
        return 1;
    }
    if (val <= 16383ULL) {
        if (cap < 2) return 0;
        out[0] = (uint8_t)(0x40U | ((val >> 8) & 0x3FU));
        out[1] = (uint8_t)(val & 0xFFU);
        return 2;
    }
    if (val <= 1073741823ULL) {
        if (cap < 4) return 0;
        out[0] = (uint8_t)(0x80U | ((val >> 24) & 0x3FU));
        out[1] = (uint8_t)((val >> 16) & 0xFFU);
        out[2] = (uint8_t)((val >> 8) & 0xFFU);
        out[3] = (uint8_t)(val & 0xFFU);
        return 4;
    }
    if (val <= 4611686018427387903ULL) {
        if (cap < 8) return 0;
        out[0] = (uint8_t)(0xC0U | ((val >> 56) & 0x3FU));
        out[1] = (uint8_t)((val >> 48) & 0xFFU);
        out[2] = (uint8_t)((val >> 40) & 0xFFU);
        out[3] = (uint8_t)((val >> 32) & 0xFFU);
        out[4] = (uint8_t)((val >> 24) & 0xFFU);
        out[5] = (uint8_t)((val >> 16) & 0xFFU);
        out[6] = (uint8_t)((val >> 8) & 0xFFU);
        out[7] = (uint8_t)(val & 0xFFU);
        return 8;
    }
    return 0;
}

size_t wm_varint_decode(const uint8_t *buf, size_t len, uint64_t *val_out) {
    if (buf == NULL || len == 0 || val_out == NULL) return 0;
    uint8_t prefix = buf[0] >> 6;
    size_t width = (size_t)1U << prefix;
    if (len < width) return 0;

    uint64_t v = (uint64_t)(buf[0] & 0x3FU);
    for (size_t i = 1; i < width; i++) {
        v = (v << 8) | (uint64_t)buf[i];
    }
    *val_out = v;
    return width;
}

size_t wm_capsule_encode_dgram(const uint8_t *pkt, size_t pkt_len, uint8_t *out, size_t cap) {
    if ((pkt == NULL && pkt_len > 0) || out == NULL) return 0;

    uint8_t len_buf[8];
    size_t len_sz = wm_varint_encode((uint64_t)pkt_len, len_buf, sizeof(len_buf));
    if (len_sz == 0) return 0;

    size_t total = 1 + len_sz + pkt_len;
    if (total > cap) return 0;

    size_t pos = 0;
    out[pos++] = 0x00; /* DATAGRAM capsule (cf-connect-ip: raw IP payload, no context byte) */
    memcpy(out + pos, len_buf, len_sz);
    pos += len_sz;
    if (pkt_len > 0) {
        memcpy(out + pos, pkt, pkt_len);
        pos += pkt_len;
    }
    return pos;
}

void wm_capsule_parser_init(wm_capsule_parser_t *p) {
    if (p == NULL) return;
    p->buf = NULL;
    p->len = 0;
    p->cap = 0;
}

void wm_capsule_parser_free(wm_capsule_parser_t *p) {
    if (p == NULL) return;
    free(p->buf);
    p->buf = NULL;
    p->len = 0;
    p->cap = 0;
}

bool wm_capsule_parser_feed(wm_capsule_parser_t *p, const uint8_t *data, size_t len,
                            wm_capsule_cb cb, void *ctx) {
    if (p == NULL) return false;
    if (data != NULL && len > 0) {
        if (p->len + len > p->cap) {
            size_t ncap = p->cap == 0 ? 4096 : p->cap * 2;
            while (ncap < p->len + len) ncap *= 2;
            if (ncap > 2 * 1024 * 1024) return false;
            uint8_t *nb = realloc(p->buf, ncap);
            if (nb == NULL) return false;
            p->buf = nb;
            p->cap = ncap;
        }
        memcpy(p->buf + p->len, data, len);
        p->len += len;
    }

    size_t off = 0;
    while (off < p->len) {
        uint64_t ctype = 0, clen = 0;
        size_t w1 = wm_varint_decode(p->buf + off, p->len - off, &ctype);
        if (w1 == 0) break;
        size_t w2 = wm_varint_decode(p->buf + off + w1, p->len - off - w1, &clen);
        if (w2 == 0) break;
        if (clen > 1024 * 1024) return false;
        size_t hdr = w1 + w2;
        if (p->len - off < hdr + (size_t)clen) break;

        if (cb != NULL) {
            cb(ctype, p->buf + off + hdr, (size_t)clen, ctx);
        }
        off += hdr + (size_t)clen;
    }

    if (off > 0) {
        size_t rem = p->len - off;
        if (rem > 0) memmove(p->buf, p->buf + off, rem);
        p->len = rem;
    }
    return true;
}

#ifdef WARPMUX_HAS_NGHTTP2
#include <nghttp2/nghttp2.h>

struct wm_masque_h2 {
    wm_tls_conn_t       *tls;
    nghttp2_session     *h2;
    int32_t              stream_id;
    int                  http_status;
    bool                 headers_done;
    bool                 stream_closed;
    wm_capsule_parser_t  parser;
    wm_masque_pkt_cb     on_packet;
    void                *on_packet_ctx;
    uint8_t              tx_buf[65536];
    size_t               tx_len;
    size_t               tx_off;
    wm_h2_mutex_t        mu;
    bool                 mu_init;
    uint64_t             last_rx_ms;
    uint64_t             last_ping_ms;
    uint64_t             pong_sent_ms;
    bool                 awaiting_pong;
    bool                 nonblocking;
    uint8_t             *rx_buf;
    size_t               rx_buf_len;
    size_t               rx_buf_cap;
    size_t              *rx_lens;
    size_t               rx_count;
    size_t               rx_cap;
};

static void h2_dispatch_rx_unlocked(wm_masque_h2_t *s) {
    if (s == NULL || s->rx_count == 0) return;
    size_t off = 0;
    for (size_t i = 0; i < s->rx_count; i++) {
        size_t plen = s->rx_lens[i];
        if (s->on_packet != NULL && plen > 0) {
            s->on_packet(s->rx_buf + off, plen, s->on_packet_ctx);
        }
        off += plen;
    }
    s->rx_buf_len = 0;
    s->rx_count = 0;
}

static nghttp2_ssize h2_send_cb(nghttp2_session *session, const uint8_t *data,
                                size_t length, int flags, void *user_data) {
    (void)session; (void)flags;
    wm_masque_h2_t *s = (wm_masque_h2_t *)user_data;
    int w = s->nonblocking
        ? wm_tls_write_nb(s->tls, data, length)
        : wm_tls_write(s->tls, data, length);
    if (w == -2) return NGHTTP2_ERR_WOULDBLOCK;
    if (w <= 0) return NGHTTP2_ERR_CALLBACK_FAILURE;
    return (nghttp2_ssize)w;
}

static int h2_on_header_cb(nghttp2_session *session, const nghttp2_frame *frame,
                           const uint8_t *name, size_t namelen,
                           const uint8_t *value, size_t valuelen,
                           uint8_t flags, void *user_data) {
    (void)session; (void)flags;
    wm_masque_h2_t *s = (wm_masque_h2_t *)user_data;
    if (frame->hd.type == NGHTTP2_HEADERS && frame->hd.stream_id == s->stream_id) {
        if (namelen == 7 && memcmp(name, ":status", 7) == 0) {
            char buf[16];
            size_t cpy = valuelen < sizeof(buf) - 1 ? valuelen : sizeof(buf) - 1;
            memcpy(buf, value, cpy);
            buf[cpy] = '\0';
            s->http_status = atoi(buf);
            s->headers_done = true;
        } else if (s->http_status >= 400) {
            WM_LOGW("masque_h2", "resp hdr: %.*s: %.*s",
                    (int)namelen, (const char *)name,
                    (int)valuelen, (const char *)value);
        }
    }
    return 0;
}

static void on_capsule_parsed(uint64_t type, const uint8_t *payload, size_t len, void *ctx) {
    wm_masque_h2_t *s = (wm_masque_h2_t *)ctx;
    WM_LOGD("masque_h2", "rx capsule type=%llu len=%zu", (unsigned long long)type, len);
    if (type == 0x1ECA6A00ULL) {
        WM_LOGI("masque_h2", "received ADDRESS_ASSIGN capsule (%zu bytes)", len);
    } else if (type == WM_CAPSULE_DATAGRAM && len > 0) {
        const uint8_t *ip = NULL;
        size_t ip_len = 0;
        if (len >= 20 && ((payload[0] >> 4) == 4 || (payload[0] >> 4) == 6)) {
            ip = payload;
            ip_len = len;
        } else if (len > 20 && payload[0] == 0x00 &&
                   ((payload[1] >> 4) == 4 || (payload[1] >> 4) == 6)) {
            ip = payload + 1;
            ip_len = len - 1;
        }
        if (ip != NULL && s->on_packet != NULL) {
            if (s->rx_count == s->rx_cap) {
                size_t ncap = s->rx_cap == 0 ? 32 : s->rx_cap * 2;
                size_t *nl = realloc(s->rx_lens, ncap * sizeof(size_t));
                if (nl == NULL) return;
                s->rx_lens = nl;
                s->rx_cap = ncap;
            }
            if (s->rx_buf_len + ip_len > s->rx_buf_cap) {
                size_t ncap = s->rx_buf_cap == 0 ? 16384 : s->rx_buf_cap * 2;
                while (ncap < s->rx_buf_len + ip_len) ncap *= 2;
                uint8_t *nb = realloc(s->rx_buf, ncap);
                if (nb == NULL) return;
                s->rx_buf = nb;
                s->rx_buf_cap = ncap;
            }
            memcpy(s->rx_buf + s->rx_buf_len, ip, ip_len);
            s->rx_buf_len += ip_len;
            s->rx_lens[s->rx_count++] = ip_len;
        }
    }
}

static int h2_on_data_cb(nghttp2_session *session, uint8_t flags, int32_t stream_id,
                         const uint8_t *data, size_t len, void *user_data) {
    (void)session; (void)flags;
    wm_masque_h2_t *s = (wm_masque_h2_t *)user_data;
    if (stream_id == s->stream_id && len > 0) {
        if (s->http_status >= 400) {
            WM_LOGW("masque_h2", "resp body: %.*s", (int)(len < 256 ? len : 256), (const char *)data);
        } else {
            wm_capsule_parser_feed(&s->parser, data, len, on_capsule_parsed, s);
        }
    }
    return 0;
}

static int h2_on_stream_close_cb(nghttp2_session *session, int32_t stream_id,
                                 uint32_t error_code, void *user_data) {
    (void)session;
    wm_masque_h2_t *s = (wm_masque_h2_t *)user_data;
    if (stream_id == s->stream_id) {
        if (error_code != 0) {
            WM_LOGW("masque_h2", "stream %d closed with error_code=%u", (int)stream_id, (unsigned)error_code);
        }
        s->stream_closed = true;
    }
    return 0;
}

static int h2_on_frame_recv_cb(nghttp2_session *session, const nghttp2_frame *frame, void *user_data) {
    (void)session;
    wm_masque_h2_t *s = (wm_masque_h2_t *)user_data;
    if (frame->hd.type == NGHTTP2_PING && (frame->hd.flags & NGHTTP2_FLAG_ACK)) {
        if (s != NULL) s->awaiting_pong = false;
    } else if (frame->hd.type == NGHTTP2_GOAWAY) {
        WM_LOGW("masque_h2", "received GOAWAY last_stream=%d error_code=%u",
                (int)frame->goaway.last_stream_id, (unsigned)frame->goaway.error_code);
        if (s != NULL && frame->goaway.last_stream_id < s->stream_id) {
            s->stream_closed = true;
        }
    } else if (frame->hd.type == NGHTTP2_RST_STREAM) {
        WM_LOGW("masque_h2", "received RST_STREAM stream=%d error_code=%u",
                (int)frame->hd.stream_id, (unsigned)frame->rst_stream.error_code);
    }
    return 0;
}

static nghttp2_ssize h2_data_read_cb(nghttp2_session *session, int32_t stream_id,
                                     uint8_t *buf, size_t length,
                                     uint32_t *data_flags, nghttp2_data_source *source,
                                     void *user_data) {
    (void)session; (void)stream_id; (void)source; (void)data_flags;
    wm_masque_h2_t *s = (wm_masque_h2_t *)user_data;
    if (s->tx_off >= s->tx_len) {
        s->tx_off = 0;
        s->tx_len = 0;
        return NGHTTP2_ERR_DEFERRED;
    }
    size_t avail = s->tx_len - s->tx_off;
    size_t cpy = avail < length ? avail : length;
    memcpy(buf, s->tx_buf + s->tx_off, cpy);
    s->tx_off += cpy;
    if (s->tx_off >= s->tx_len) {
        s->tx_off = 0;
        s->tx_len = 0;
    }
    return (nghttp2_ssize)cpy;
}

bool wm_masque_h2_supported(void) { return true; }

static wm_masque_h2_t *masque_h2_connect_once(const wm_masque_h2_cfg_t *cfg, wm_error_t *err_out) {
    if (cfg == NULL || cfg->peer_ip == NULL || cfg->peer_ip[0] == '\0') {
        if (err_out) *err_out = wm_errf(WM_ERR_MASQUE, "missing peer_ip");
        return NULL;
    }
    uint16_t port = cfg->port != 0 ? cfg->port : 443;
    int timeout_ms = cfg->timeout_ms > 0 ? cfg->timeout_ms : 8000;
    const char *sni = (cfg->sni && cfg->sni[0]) ? cfg->sni : WM_MASQUE_CONNECT_SNI;
    const char *auth = (cfg->authority && cfg->authority[0]) ? cfg->authority : "cloudflareaccess.com";
    const char *path = (cfg->path && cfg->path[0]) ? cfg->path : "/";

    wm_error_t err;
    wm_sock_t sock;
    if (cfg->upstream != NULL && cfg->upstream->kind != WM_UPSTREAM_NONE) {
        sock = wm_upstream_dial(cfg->upstream, cfg->peer_ip, port, timeout_ms, &err);
    } else {
        sock = wm_tcp_connect(cfg->peer_ip, port, timeout_ms, &err);
    }
    if (sock == WM_BAD_SOCK) {
        if (err_out) *err_out = err;
        return NULL;
    }

    wm_tls_cfg_t tcfg = {
        .sni             = sni,
        .alpn            = "h2",
        .ca_file         = NULL,
        .client_cert_pem = cfg->client_cert_pem,
        .client_key_pem  = cfg->client_key_pem,
        .insecure        = cfg->insecure,
        .timeout_ms      = timeout_ms,
        .frag            = cfg->frag
    };
    wm_tls_conn_t *tls = wm_tls_wrap(sock, &tcfg, true, &err);
    if (tls == NULL) {
        if (err_out) *err_out = err;
        return NULL;
    }

    wm_masque_h2_t *s = calloc(1, sizeof(wm_masque_h2_t));
    if (s == NULL) {
        wm_tls_close(tls);
        return NULL;
    }
    wm_h2_mu_init(&s->mu);
    s->mu_init       = true;
    s->tls           = tls;
    s->on_packet     = cfg->on_packet;
    s->on_packet_ctx = cfg->on_packet_ctx;
    s->last_rx_ms    = h2_now_ms();
    s->last_ping_ms  = s->last_rx_ms;
    wm_capsule_parser_init(&s->parser);

    nghttp2_session_callbacks *cbs = NULL;
    nghttp2_session_callbacks_new(&cbs);
    nghttp2_session_callbacks_set_send_callback(cbs, h2_send_cb);
    nghttp2_session_callbacks_set_on_header_callback(cbs, h2_on_header_cb);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, h2_on_data_cb);
    nghttp2_session_callbacks_set_on_stream_close_callback(cbs, h2_on_stream_close_cb);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, h2_on_frame_recv_cb);

    int rc = nghttp2_session_client_new(&s->h2, cbs, s);
    nghttp2_session_callbacks_del(cbs);
    if (rc != 0) {
        wm_masque_h2_close(s);
        if (err_out) *err_out = wm_errf(WM_ERR_MASQUE, "nghttp2_session_client_new failed");
        return NULL;
    }

    nghttp2_settings_entry iv[2] = {
        { NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 8 * 1024 * 1024 },
        { NGHTTP2_SETTINGS_MAX_FRAME_SIZE, 65536 }
    };
    nghttp2_submit_settings(s->h2, NGHTTP2_FLAG_NONE, iv, 2);
    nghttp2_submit_window_update(s->h2, NGHTTP2_FLAG_NONE, 0, 16 * 1024 * 1024);

    char auth_port[280];
    if (strchr(auth, ':') != NULL) {
        snprintf(auth_port, sizeof(auth_port), "%s", auth);
    } else {
        snprintf(auth_port, sizeof(auth_port), "%s:443", auth);
    }
    (void)path;

    nghttp2_nv hdrs[] = {
        { (uint8_t *)":method",          (uint8_t *)"CONNECT",        7,  7,                    NGHTTP2_NV_FLAG_NONE },
        { (uint8_t *)":authority",       (uint8_t *)auth_port,        10, strlen(auth_port),    NGHTTP2_NV_FLAG_NONE },
        { (uint8_t *)"cf-connect-proto", (uint8_t *)"cf-connect-ip",  16, 13,                   NGHTTP2_NV_FLAG_NONE },
        { (uint8_t *)"pq-enabled",       (uint8_t *)"false",          10, 5,                    NGHTTP2_NV_FLAG_NONE },
        { (uint8_t *)"user-agent",       (uint8_t *)"",               10, 0,                    NGHTTP2_NV_FLAG_NONE }
    };

    nghttp2_data_provider prd;
    prd.source.ptr    = s;
    prd.read_callback = h2_data_read_cb;

    s->stream_id = nghttp2_submit_request(s->h2, NULL, hdrs, sizeof(hdrs) / sizeof(hdrs[0]), &prd, NULL);
    if (s->stream_id < 0 || nghttp2_session_send(s->h2) != 0) {
        wm_masque_h2_close(s);
        if (err_out) *err_out = wm_errf(WM_ERR_MASQUE, "HTTP/2 CONNECT-IP submit failed");
        return NULL;
    }

    for (int iter = 0; iter < 32 && !s->headers_done && !s->stream_closed; iter++) {
        if (wm_masque_h2_pump(s) != 0) break;
    }

    if (s->headers_done && !s->stream_closed && s->http_status == 200) {
        if (wm_tls_set_nonblocking(s->tls, true) == 0) {
            s->nonblocking = true;
        }
        s->last_rx_ms = h2_now_ms();
        s->last_ping_ms = s->last_rx_ms;
        s->awaiting_pong = false;
    }

    if (err_out) *err_out = wm_err_ok();
    return s;
}


wm_masque_h2_t *wm_masque_h2_connect(const wm_masque_h2_cfg_t *cfg, wm_error_t *err_out) {
    const int max_tries = 4;
    wm_masque_h2_t *last = NULL;
    wm_error_t last_err = wm_err_ok();
    for (int attempt = 1; attempt <= max_tries; attempt++) {
        wm_error_t err = wm_err_ok();
        wm_masque_h2_t *s = masque_h2_connect_once(cfg, &err);
        int st = wm_masque_h2_status(s);
        if (s != NULL && st != 400 && st != 0) {
            if (last) wm_masque_h2_close(last);
            if (err_out) *err_out = wm_err_ok();
            return s;
        }
        if (s != NULL) {
            WM_LOGI("masque_h2", "attempt %d/%d got HTTP %d; retrying...",
                    attempt, max_tries, st);
            if (last) wm_masque_h2_close(last);
            last = s;
        } else {
            last_err = err;
            WM_LOGI("masque_h2", "attempt %d/%d failed (%s); retrying...",
                    attempt, max_tries, err.message[0] ? err.message : "error");
        }
    }
    if (err_out) *err_out = last_err;
    return last;
}

wm_error_t wm_masque_h2_send_ip(wm_masque_h2_t *s, const uint8_t *pkt, size_t len) {
    if (s == NULL || s->h2 == NULL || s->stream_closed) {
        return wm_errf(WM_ERR_MASQUE, "MASQUE H2 session closed");
    }
    wm_h2_mu_lock(&s->mu);
    if (s->tx_off > 0 && s->tx_off < s->tx_len) {
        memmove(s->tx_buf, s->tx_buf + s->tx_off, s->tx_len - s->tx_off);
        s->tx_len -= s->tx_off;
        s->tx_off = 0;
    } else if (s->tx_off >= s->tx_len) {
        s->tx_len = 0;
        s->tx_off = 0;
    }
    size_t cap_len = wm_capsule_encode_dgram(pkt, len, s->tx_buf + s->tx_len, sizeof(s->tx_buf) - s->tx_len);
    if (cap_len == 0) {
        wm_h2_mu_unlock(&s->mu);
        return wm_errf(WM_ERR_MASQUE, "packet too large or tx buffer full");
    }
    s->tx_len += cap_len;
    WM_LOGD("masque_h2", "tx ip len=%zu cap_len=%zu", len, cap_len);
    nghttp2_session_resume_data(s->h2, s->stream_id);
    int rc = nghttp2_session_send(s->h2);
    wm_h2_mu_unlock(&s->mu);
    if (rc != 0) {
        return wm_errf(WM_ERR_MASQUE, "nghttp2_session_send failed");
    }
    return wm_err_ok();
}

int wm_masque_h2_pump(wm_masque_h2_t *s) {
    if (s == NULL || s->h2 == NULL) return -1;

    if (!s->headers_done) {
        if (s->stream_closed) return -1;
        uint8_t buf[16384];
        int r = wm_tls_read(s->tls, buf, sizeof(buf));
        if (r <= 0) {
            WM_LOGW("masque_h2", "tls_read returned %d", r);
            return -1;
        }
        s->last_rx_ms = h2_now_ms();
        nghttp2_ssize rv = nghttp2_session_mem_recv(s->h2, buf, (size_t)r);
        int snd_rc = (rv >= 0) ? nghttp2_session_send(s->h2) : -1;
        bool closed = s->stream_closed;
        h2_dispatch_rx_unlocked(s);
        if (rv < 0 || snd_rc != 0 || closed) return -1;
        return 0;
    }

    wm_h2_mu_lock(&s->mu);
    if (s->stream_closed) {
        wm_h2_mu_unlock(&s->mu);
        return -1;
    }

    uint64_t now = h2_now_ms();
    if (s->awaiting_pong && (now - s->pong_sent_ms >= 20000ULL)) {
        WM_LOGW("masque_h2", "no HTTP/2 PING ack within 20s; reconnecting");
        wm_h2_mu_unlock(&s->mu);
        return -1;
    }
    if (!s->awaiting_pong && (now - s->last_ping_ms >= 15000ULL)) {
        s->last_ping_ms = now;
        s->pong_sent_ms = now;
        s->awaiting_pong = true;
        nghttp2_submit_ping(s->h2, NGHTTP2_FLAG_NONE, NULL);
        if (nghttp2_session_send(s->h2) != 0) {
            wm_h2_mu_unlock(&s->mu);
            return -1;
        }
    }

    int pending = wm_tls_pending(s->tls);
    if (pending <= 0) {
        wm_h2_mu_unlock(&s->mu);
        int wrc = wm_tls_wait_read(s->tls, 10);
        if (wrc < 0) {
            WM_LOGW("masque_h2", "tls_wait_read failed");
            return -1;
        }
        wm_h2_mu_lock(&s->mu);
        if (s->stream_closed) {
            wm_h2_mu_unlock(&s->mu);
            return -1;
        }
        if (wrc == 0) {
            int snd_rc = (nghttp2_session_want_write(s->h2) || s->tx_off < s->tx_len)
                ? nghttp2_session_send(s->h2) : 0;
            bool closed = s->stream_closed;
            wm_h2_mu_unlock(&s->mu);
            return (snd_rc != 0 || closed) ? -1 : 0;
        }
    }

    for (int it = 0; it < 32; it++) {
        uint8_t buf[16384];
        int r = s->nonblocking
            ? wm_tls_read_nb(s->tls, buf, sizeof(buf))
            : wm_tls_read(s->tls, buf, sizeof(buf));
        if (r == -2) break;
        if (r <= 0) {
            WM_LOGW("masque_h2", "tls_read returned %d", r);
            wm_h2_mu_unlock(&s->mu);
            return -1;
        }
        s->last_rx_ms = h2_now_ms();
        nghttp2_ssize rv = nghttp2_session_mem_recv(s->h2, buf, (size_t)r);
        if (rv < 0) {
            WM_LOGW("masque_h2", "nghttp2_session_mem_recv failed (%ld)", (long)rv);
            wm_h2_mu_unlock(&s->mu);
            return -1;
        }
        if (s->stream_closed) {
            wm_h2_mu_unlock(&s->mu);
            return -1;
        }
        if (!s->nonblocking || (wm_tls_pending(s->tls) <= 0 && wm_tls_wait_read(s->tls, 0) <= 0)) {
            break;
        }
    }

    int snd_rc = nghttp2_session_send(s->h2);
    bool closed = s->stream_closed;
    wm_h2_mu_unlock(&s->mu);
    h2_dispatch_rx_unlocked(s);
    if (snd_rc != 0 || closed) return -1;
    return 0;
}

int wm_masque_h2_status(const wm_masque_h2_t *s) {
    return s ? s->http_status : 0;
}

void wm_masque_h2_close(wm_masque_h2_t *s) {
    if (s == NULL) return;
    if (s->h2 != NULL) nghttp2_session_del(s->h2);
    if (s->tls != NULL) wm_tls_close(s->tls);
    wm_capsule_parser_free(&s->parser);
    free(s->rx_buf);
    free(s->rx_lens);
    if (s->mu_init) wm_h2_mu_destroy(&s->mu);
    free(s);
}

#else

bool wm_masque_h2_supported(void) { return false; }

wm_masque_h2_t *wm_masque_h2_connect(const wm_masque_h2_cfg_t *cfg, wm_error_t *err_out) {
    (void)cfg;
    if (err_out) {
        *err_out = wm_errf(WM_ERR_MASQUE, "nghttp2 is not linked");
    }
    return NULL;
}

wm_error_t wm_masque_h2_send_ip(wm_masque_h2_t *s, const uint8_t *pkt, size_t len) {
    (void)s; (void)pkt; (void)len;
    return wm_errf(WM_ERR_MASQUE, "nghttp2 is not linked");
}

int  wm_masque_h2_pump(wm_masque_h2_t *s) { (void)s; return -1; }
int  wm_masque_h2_status(const wm_masque_h2_t *s) { (void)s; return 0; }
void wm_masque_h2_close(wm_masque_h2_t *s) { (void)s; }

#endif /* WARPMUX_HAS_NGHTTP2 */
