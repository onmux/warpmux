#include "warpmux/masque.h"
#include "warpmux/crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef CRITICAL_SECTION wm_h3_mutex_t;
#define wm_h3_mu_init(m)    InitializeCriticalSection(m)
#define wm_h3_mu_lock(m)    EnterCriticalSection(m)
#define wm_h3_mu_unlock(m)  LeaveCriticalSection(m)
#define wm_h3_mu_destroy(m) DeleteCriticalSection(m)
typedef SOCKET wm_h3_udp_t;
#define WM_H3_BAD_UDP INVALID_SOCKET
#else
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <pthread.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
typedef pthread_mutex_t wm_h3_mutex_t;
#define wm_h3_mu_init(m)    pthread_mutex_init(m, NULL)
#define wm_h3_mu_lock(m)    pthread_mutex_lock(m)
#define wm_h3_mu_unlock(m)  pthread_mutex_unlock(m)
#define wm_h3_mu_destroy(m) pthread_mutex_destroy(m)
typedef int wm_h3_udp_t;
#define WM_H3_BAD_UDP (-1)
#endif

#ifdef WARPMUX_HAS_NGHTTP3

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_boringssl.h>
#include <nghttp3/nghttp3.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#define H3_MAX_UDP_PKT 1500

struct wm_masque_h3 {
    wm_h3_udp_t            fd;
    struct sockaddr_storage local_addr;
    socklen_t              local_len;
    struct sockaddr_storage remote_addr;
    socklen_t              remote_len;

    SSL_CTX               *ssl_ctx;
    SSL                   *ssl;
    ngtcp2_crypto_conn_ref conn_ref;
    ngtcp2_conn           *qconn;
    nghttp3_conn          *h3;

    int64_t                stream_id;
    int                    http_status;
    bool                   headers_done;
    bool                   h3_ready;
    bool                   server_settings_rx;
    bool                   req_sent;
    bool                   stream_closed;
    bool                   conn_error;

    wm_capsule_parser_t    parser;
    wm_masque_pkt_cb       on_packet;
    void                  *on_packet_ctx;

    wm_h3_mutex_t          mu;
    bool                   mu_init;

    uint64_t               last_rx_ns;
    uint32_t               tx_pkts;
    uint32_t               rx_pkts;
    uint32_t               dgram_rx_cnt;
    uint32_t               dgram_drop_cnt;
    uint8_t               *rx_buf;
    size_t                 rx_buf_len;
    size_t                 rx_buf_cap;
    size_t                *rx_lens;
    size_t                 rx_count;
    size_t                 rx_cap;
};

static ngtcp2_tstamp h3_now_ns(void) {
#ifdef _WIN32
    return (ngtcp2_tstamp)GetTickCount64() * 1000000ULL;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (ngtcp2_tstamp)ts.tv_sec * 1000000000ULL + (ngtcp2_tstamp)ts.tv_nsec;
#endif
}

static void h3_udp_close(wm_h3_udp_t fd) {
    if (fd == WM_H3_BAD_UDP) return;
#ifdef _WIN32
    closesocket(fd);
#else
    close(fd);
#endif
}

static int h3_udp_send(wm_masque_h3_t *s, const uint8_t *buf, size_t len) {
#ifdef _WIN32
    int r = send(s->fd, (const char *)buf, (int)len, 0);
    if (r < 0) {
        int e = WSAGetLastError();
        if (e == WSAEWOULDBLOCK) return -2;
        return -1;
    }
    s->tx_pkts++;
    return r;
#else
    ssize_t r = send(s->fd, buf, len, 0);
    if (r < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return -2;
        return -1;
    }
    s->tx_pkts++;
    return (int)r;
#endif
}

static int h3_udp_recv(wm_masque_h3_t *s, uint8_t *buf, size_t cap) {
#ifdef _WIN32
    int r = recv(s->fd, (char *)buf, (int)cap, 0);
    if (r < 0) {
        int e = WSAGetLastError();
        if (e == WSAEWOULDBLOCK) return -2;
        return -1;
    }
    return r;
#else
    ssize_t r = recv(s->fd, buf, cap, 0);
    if (r < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return -2;
        return -1;
    }
    return (int)r;
#endif
}

/* Clamp TCP MSS option inside IPv4/IPv6 SYN packets so tunneled segments
 * always fit comfortably inside a 1200-byte QUIC DATAGRAM (zero changes to
 * lwIP, WireGuard, or HTTP/2). */
static void h3_clamp_tcp_mss(uint8_t *ip, size_t len, uint16_t max_mss_v4, uint16_t max_mss_v6) {
    if (ip == NULL || len < 40) return;
    uint8_t ver = (uint8_t)(ip[0] >> 4);
    size_t l4_off = 0;
    if (ver == 4) {
        size_t ihl = (size_t)(ip[0] & 0x0F) * 4;
        if (ihl < 20 || len < ihl + 20) return;
        if (ip[9] != 6) return; /* TCP only */
        l4_off = ihl;
    } else if (ver == 6) {
        if (len < 60) return;
        if (ip[6] != 6) return; /* TCP next header */
        l4_off = 40;
    } else {
        return;
    }

    uint8_t *tcp = ip + l4_off;
    size_t tcp_len = len - l4_off;
    if (tcp_len < 20) return;
    if ((tcp[13] & 0x02) == 0) return; /* SYN flag not set */

    size_t doff = (size_t)((tcp[12] >> 4) & 0x0F) * 4;
    if (doff < 24 || doff > tcp_len) return;

    uint16_t cap = (ver == 4) ? max_mss_v4 : max_mss_v6;
    size_t opt = 20;
    while (opt < doff) {
        uint8_t kind = tcp[opt];
        if (kind == 0) break;       /* End of Options */
        if (kind == 1) { opt++; continue; } /* NOP */
        if (opt + 1 >= doff) break;
        uint8_t olen = tcp[opt + 1];
        if (olen < 2 || opt + olen > doff) break;
        if (kind == 2 && olen == 4) {
            uint16_t old_mss = (uint16_t)(((uint16_t)tcp[opt + 2] << 8) | tcp[opt + 3]);
            if (old_mss > cap) {
                tcp[opt + 2] = (uint8_t)(cap >> 8);
                tcp[opt + 3] = (uint8_t)(cap & 0xFF);
                /* Incremental RFC 1624 TCP checksum update */
                uint16_t old_csum = (uint16_t)(((uint16_t)tcp[16] << 8) | tcp[17]);
                uint32_t sum = (uint32_t)(~old_csum & 0xFFFF) + (uint32_t)(~old_mss & 0xFFFF) + (uint32_t)cap;
                while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
                uint16_t new_csum = (uint16_t)(~sum & 0xFFFF);
                tcp[16] = (uint8_t)(new_csum >> 8);
                tcp[17] = (uint8_t)(new_csum & 0xFF);
            }
            return;
        }
        opt += olen;
    }
}

static void h3_queue_rx_pkt(wm_masque_h3_t *s, const uint8_t *ip, size_t ip_len) {
    if (s == NULL || ip == NULL || ip_len < 20 || s->on_packet == NULL) return;
    if ((ip[0] >> 4) != 4 && (ip[0] >> 4) != 6) return;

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
    h3_clamp_tcp_mss(s->rx_buf + s->rx_buf_len, ip_len, 1020, 1000);
    s->rx_buf_len += ip_len;
    s->rx_lens[s->rx_count++] = ip_len;
}

static void h3_dispatch_rx_unlocked(wm_masque_h3_t *s) {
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

static ngtcp2_conn *h3_get_conn_cb(ngtcp2_crypto_conn_ref *conn_ref) {
    wm_masque_h3_t *s = (wm_masque_h3_t *)conn_ref->user_data;
    return s ? s->qconn : NULL;
}

static void h3_rand_cb(uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *rand_ctx) {
    (void)rand_ctx;
    if (destlen > 0) {
        (void)RAND_bytes(dest, (int)destlen);
    }
}

static int h3_get_new_connection_id2_cb(ngtcp2_conn *conn, ngtcp2_cid *cid,
                                        ngtcp2_stateless_reset_token *token,
                                        size_t cidlen, void *user_data) {
    (void)conn;
    (void)user_data;
    if (RAND_bytes(cid->data, (int)cidlen) != 1) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    cid->datalen = cidlen;
    if (RAND_bytes((uint8_t *)token, (int)sizeof(*token)) != 1) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

static void h3_on_capsule(uint64_t type, const uint8_t *payload, size_t len, void *ctx) {
    wm_masque_h3_t *s = (wm_masque_h3_t *)ctx;
    if (type == 0x1ECA6A00ULL || type == WM_CAPSULE_ADDRESS_ASSIGN) {
        WM_LOGD("masque_h3", "received ADDRESS_ASSIGN capsule (%zu bytes)", len);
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
        if (ip != NULL) {
            h3_queue_rx_pkt(s, ip, ip_len);
        }
    }
}

/* nghttp3 callbacks */
static int h3_ng_acked_stream_data_cb(nghttp3_conn *conn, int64_t stream_id,
                                      uint64_t datalen, void *conn_user_data,
                                      void *stream_user_data) {
    (void)conn; (void)stream_id; (void)datalen;
    (void)conn_user_data; (void)stream_user_data;
    return 0;
}

static int h3_ng_stream_close2_cb(nghttp3_conn *conn, uint32_t flags,
                                  int64_t stream_id, uint64_t rx_app_error_code,
                                  uint64_t tx_app_error_code,
                                  void *stream_user_data, void *conn_user_data) {
    (void)conn; (void)flags; (void)rx_app_error_code; (void)tx_app_error_code;
    (void)stream_user_data;
    wm_masque_h3_t *s = (wm_masque_h3_t *)conn_user_data;
    if (s != NULL && stream_id == s->stream_id) {
        s->stream_closed = true;
    }
    return 0;
}

static int h3_ng_recv_data_cb(nghttp3_conn *conn, int64_t stream_id,
                              const uint8_t *data, size_t datalen,
                              void *conn_user_data, void *stream_user_data) {
    (void)conn; (void)stream_user_data;
    wm_masque_h3_t *s = (wm_masque_h3_t *)conn_user_data;
    if (s != NULL && stream_id == s->stream_id && datalen > 0) {
        s->last_rx_ns = h3_now_ns();
        (void)wm_capsule_parser_feed(&s->parser, data, datalen, h3_on_capsule, s);
    }
    return 0;
}

static int h3_ng_deferred_consume_cb(nghttp3_conn *conn, int64_t stream_id,
                                     size_t consumed, void *conn_user_data,
                                     void *stream_user_data) {
    (void)conn; (void)stream_user_data;
    wm_masque_h3_t *s = (wm_masque_h3_t *)conn_user_data;
    if (s != NULL && s->qconn != NULL) {
        ngtcp2_conn_extend_max_stream_offset(s->qconn, stream_id, consumed);
        ngtcp2_conn_extend_max_offset(s->qconn, consumed);
    }
    return 0;
}

static int h3_ng_recv_header_cb(nghttp3_conn *conn, int64_t stream_id,
                                int32_t token, nghttp3_rcbuf *name,
                                nghttp3_rcbuf *value, uint8_t flags,
                                void *conn_user_data, void *stream_user_data) {
    (void)conn; (void)token; (void)flags; (void)stream_user_data;
    wm_masque_h3_t *s = (wm_masque_h3_t *)conn_user_data;
    if (s == NULL || stream_id != s->stream_id) return 0;

    nghttp3_vec nv_name = nghttp3_rcbuf_get_buf(name);
    nghttp3_vec nv_val  = nghttp3_rcbuf_get_buf(value);
    if (nv_name.len == 7 && memcmp(nv_name.base, ":status", 7) == 0) {
        char buf[16];
        size_t cpy = nv_val.len < sizeof(buf) - 1 ? nv_val.len : sizeof(buf) - 1;
        memcpy(buf, nv_val.base, cpy);
        buf[cpy] = '\0';
        s->http_status = atoi(buf);
        s->headers_done = true;
    } else if (s->http_status >= 400) {
        WM_LOGW("masque_h3", "resp hdr: %.*s: %.*s",
                (int)nv_name.len, (const char *)nv_name.base,
                (int)nv_val.len, (const char *)nv_val.base);
    }
    return 0;
}

static int h3_ng_stop_sending_cb(nghttp3_conn *conn, int64_t stream_id,
                                 uint64_t app_error_code, void *conn_user_data,
                                 void *stream_user_data) {
    (void)conn; (void)stream_user_data;
    wm_masque_h3_t *s = (wm_masque_h3_t *)conn_user_data;
    if (s != NULL && s->qconn != NULL) {
        int rv = ngtcp2_conn_shutdown_stream_read(s->qconn, 0, stream_id, app_error_code);
        if (rv != 0) return NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

static int h3_ng_reset_stream_cb(nghttp3_conn *conn, int64_t stream_id,
                                 uint64_t app_error_code, void *conn_user_data,
                                 void *stream_user_data) {
    (void)conn; (void)stream_user_data;
    wm_masque_h3_t *s = (wm_masque_h3_t *)conn_user_data;
    if (s != NULL && s->qconn != NULL) {
        int rv = ngtcp2_conn_shutdown_stream_write(s->qconn, 0, stream_id, app_error_code);
        if (rv != 0) return NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

static void h3_ng_rand_cb(uint8_t *dest, size_t destlen) {
    if (destlen > 0) {
        (void)RAND_bytes(dest, (int)destlen);
    }
}

static int h3_ng_recv_settings2_cb(nghttp3_conn *conn,
                                   const nghttp3_proto_settings *settings,
                                   void *conn_user_data) {
    (void)conn; (void)settings;
    wm_masque_h3_t *s = (wm_masque_h3_t *)conn_user_data;
    if (s != NULL) {
        s->server_settings_rx = true;
    }
    return 0;
}

static nghttp3_ssize h3_ng_read_data_cb(nghttp3_conn *conn, int64_t stream_id,
                                        nghttp3_vec *vec, size_t veccnt,
                                        uint32_t *pflags, void *conn_user_data,
                                        void *stream_user_data) {
    (void)conn; (void)stream_id; (void)vec; (void)veccnt;
    (void)pflags; (void)conn_user_data; (void)stream_user_data;
    return NGHTTP3_ERR_WOULDBLOCK;
}

/* ngtcp2 callbacks */
static int h3_recv_stream_data_cb(ngtcp2_conn *conn, uint32_t flags,
                                  int64_t stream_id, uint64_t offset,
                                  const uint8_t *data, size_t datalen,
                                  void *user_data, void *stream_user_data) {
    (void)offset; (void)stream_user_data;
    wm_masque_h3_t *s = (wm_masque_h3_t *)user_data;
    if (s == NULL || s->h3 == NULL) return 0;

    int fin = (flags & NGTCP2_STREAM_DATA_FLAG_FIN) ? 1 : 0;
    nghttp3_ssize nconsumed = nghttp3_conn_read_stream2(
        s->h3, stream_id, data, datalen, fin, h3_now_ns());
    if (nconsumed < 0) {
        WM_LOGW("masque_h3", "nghttp3_conn_read_stream2 err: %s", nghttp3_strerror((int)nconsumed));
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    ngtcp2_conn_extend_max_stream_offset(conn, stream_id, (size_t)nconsumed);
    ngtcp2_conn_extend_max_offset(conn, (size_t)nconsumed);
    return 0;
}

static int h3_acked_stream_data_offset_cb(ngtcp2_conn *conn, int64_t stream_id,
                                          uint64_t offset, uint64_t datalen,
                                          void *user_data, void *stream_user_data) {
    (void)conn; (void)offset; (void)stream_user_data;
    wm_masque_h3_t *s = (wm_masque_h3_t *)user_data;
    if (s == NULL || s->h3 == NULL) return 0;
    int rv = nghttp3_conn_add_ack_offset(s->h3, stream_id, datalen);
    if (rv != 0) return NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

static int h3_stream_close2_cb(ngtcp2_conn *conn, uint32_t flags,
                               int64_t stream_id, uint64_t rx_app_error_code,
                               uint64_t tx_app_error_code,
                               void *user_data, void *stream_user_data) {
    (void)conn; (void)stream_user_data;
    wm_masque_h3_t *s = (wm_masque_h3_t *)user_data;
    if (s == NULL) return 0;
    if (s->h3 != NULL) {
        uint32_t h3_flags = 0;
        if (flags & NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET) {
            h3_flags |= NGHTTP3_STREAM_CLOSE_FLAG_RX_APP_ERROR_CODE_SET;
            h3_flags |= NGHTTP3_STREAM_CLOSE_FLAG_TX_APP_ERROR_CODE_SET;
        }
        int rv = nghttp3_conn_close_stream2(s->h3, h3_flags, stream_id,
                                            rx_app_error_code, tx_app_error_code);
        if (rv != 0 && rv != NGHTTP3_ERR_STREAM_NOT_FOUND) {
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    if (stream_id == s->stream_id) {
        s->stream_closed = true;
    }
    return 0;
}

static int h3_recv_datagram_cb(ngtcp2_conn *conn, uint32_t flags,
                               const uint8_t *data, size_t datalen,
                               void *user_data) {
    (void)conn; (void)flags;
    wm_masque_h3_t *s = (wm_masque_h3_t *)user_data;
    if (s == NULL || data == NULL || datalen == 0 || s->stream_id < 0) return 0;

    s->last_rx_ns = h3_now_ns();

    uint64_t qsid = 0;
    size_t w1 = wm_varint_decode(data, datalen, &qsid);
    if (w1 == 0) return 0;
    if (qsid != (uint64_t)s->stream_id / 4ULL) return 0;

    uint64_t ctx_id = 0;
    size_t w2 = wm_varint_decode(data + w1, datalen - w1, &ctx_id);
    if (w2 == 0 || ctx_id != 0ULL) return 0;

    size_t hdr = w1 + w2;
    if (datalen <= hdr) return 0;
    if (s->dgram_rx_cnt == 0) {
        WM_LOGI("masque_h3", "first QUIC DATAGRAM received (%zu bytes IP payload)", datalen - hdr);
    }
    s->dgram_rx_cnt++;
    h3_queue_rx_pkt(s, data + hdr, datalen - hdr);
    return 0;
}

static int h3_setup_http3(wm_masque_h3_t *s) {
    if (s->h3_ready) return 0;

    nghttp3_callbacks cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.acked_stream_data = h3_ng_acked_stream_data_cb;
    cbs.stream_close2     = h3_ng_stream_close2_cb;
    cbs.recv_data         = h3_ng_recv_data_cb;
    cbs.deferred_consume  = h3_ng_deferred_consume_cb;
    cbs.recv_header       = h3_ng_recv_header_cb;
    cbs.stop_sending      = h3_ng_stop_sending_cb;
    cbs.reset_stream      = h3_ng_reset_stream_cb;
    cbs.rand              = h3_ng_rand_cb;
    cbs.recv_settings2    = h3_ng_recv_settings2_cb;

    nghttp3_settings settings;
    nghttp3_settings_default(&settings);
    settings.qpack_max_dtable_capacity = 4096;
    settings.qpack_blocked_streams     = 100;
    settings.h3_datagram               = 1;

    if (nghttp3_conn_client_new(&s->h3, &cbs, &settings, NULL, s) != 0) {
        return -1;
    }

    int64_t ctrl_sid = -1, qenc_sid = -1, qdec_sid = -1;
    if (ngtcp2_conn_open_uni_stream(s->qconn, &ctrl_sid, NULL) != 0 ||
        ngtcp2_conn_open_uni_stream(s->qconn, &qenc_sid, NULL) != 0 ||
        ngtcp2_conn_open_uni_stream(s->qconn, &qdec_sid, NULL) != 0) {
        return -1;
    }
    if (nghttp3_conn_bind_control_stream(s->h3, ctrl_sid) != 0 ||
        nghttp3_conn_bind_qpack_streams(s->h3, qenc_sid, qdec_sid) != 0) {
        return -1;
    }

    s->h3_ready = true;
    return 0;
}

static int h3_submit_connect_ip(wm_masque_h3_t *s, const char *auth, const char *path) {
    if (s->req_sent) return 0;

    if (ngtcp2_conn_open_bidi_stream(s->qconn, &s->stream_id, NULL) != 0) {
        return -1;
    }

    nghttp3_nv hdrs[] = {
        { (uint8_t *)":method",          (uint8_t *)"CONNECT",        7,  7,            NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)":protocol",        (uint8_t *)"cf-connect-ip",  9,  13,           NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)":scheme",          (uint8_t *)"https",          7,  5,            NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)":authority",       (uint8_t *)auth,             10, strlen(auth), NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)":path",            (uint8_t *)path,             5,  strlen(path), NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)"user-agent",       (uint8_t *)"",               10, 0,            NGHTTP3_NV_FLAG_NONE },
        { (uint8_t *)"capsule-protocol", (uint8_t *)"?1",             16, 2,            NGHTTP3_NV_FLAG_NONE }
    };

    nghttp3_data_reader dr;
    dr.read_data = h3_ng_read_data_cb;

    if (nghttp3_conn_submit_request(s->h3, s->stream_id, hdrs,
                                    sizeof(hdrs) / sizeof(hdrs[0]),
                                    &dr, s) != 0) {
        return -1;
    }

    s->req_sent = true;
    return 0;
}

static int h3_flush_tx_locked(wm_masque_h3_t *s) {
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi;
    memset(&pi, 0, sizeof(pi));
    uint8_t pktbuf[H3_MAX_UDP_PKT];
    ngtcp2_tstamp ts = h3_now_ns();

    if (s->h3 != NULL) {
        for (int iter = 0; iter < 64; iter++) {
            int64_t stream_id = -1;
            int fin = 0;
            nghttp3_vec vec[16];
            nghttp3_ssize nvec = nghttp3_conn_writev_stream(
                s->h3, &stream_id, &fin, vec, 16);
            if (nvec < 0) {
                WM_LOGW("masque_h3", "nghttp3_conn_writev_stream err: %s", nghttp3_strerror((int)nvec));
                s->conn_error = true;
                return -1;
            }
            if (stream_id < 0 && nvec == 0) break;

            uint32_t wflags = NGTCP2_WRITE_STREAM_FLAG_MORE;
            if (fin) wflags |= NGTCP2_WRITE_STREAM_FLAG_FIN;

            ngtcp2_ssize ndatalen = -1;
            ngtcp2_ssize nwrite = ngtcp2_conn_writev_stream(
                s->qconn, &ps.path, &pi, pktbuf, sizeof(pktbuf),
                &ndatalen, wflags, stream_id,
                (const ngtcp2_vec *)vec, (size_t)nvec, ts);
            if (nwrite < 0) {
                if (nwrite == NGTCP2_ERR_STREAM_DATA_BLOCKED ||
                    nwrite == NGTCP2_ERR_STREAM_SHUT_WR) {
                    nghttp3_conn_block_stream(s->h3, stream_id);
                    continue;
                }
                if (nwrite == NGTCP2_ERR_WRITE_MORE) {
                    if (ndatalen >= 0) {
                        (void)nghttp3_conn_add_write_offset(s->h3, stream_id, (size_t)ndatalen);
                    }
                    continue;
                }
                WM_LOGW("masque_h3", "ngtcp2_conn_writev_stream err: %s", ngtcp2_strerror((int)nwrite));
                s->conn_error = true;
                return -1;
            }
            if (ndatalen >= 0) {
                int aerr = nghttp3_conn_add_write_offset(s->h3, stream_id, (size_t)ndatalen);
                if (aerr != 0) {
                    WM_LOGW("masque_h3", "nghttp3_conn_add_write_offset err: %s", nghttp3_strerror(aerr));
                    s->conn_error = true;
                    return -1;
                }
            }
            if (nwrite > 0) {
                int sr = h3_udp_send(s, pktbuf, (size_t)nwrite);
                if (sr == -1) {
                    s->conn_error = true;
                    return -1;
                }
                if (sr == -2) break;
            }
        }
    }

    for (int iter = 0; iter < 64; iter++) {
        ngtcp2_ssize nwrite = ngtcp2_conn_write_pkt(
            s->qconn, &ps.path, &pi, pktbuf, sizeof(pktbuf), ts);
        if (nwrite < 0) {
            if (nwrite == NGTCP2_ERR_WRITE_MORE) continue;
            WM_LOGW("masque_h3", "ngtcp2_conn_write_pkt err: %s", ngtcp2_strerror((int)nwrite));
            s->conn_error = true;
            return -1;
        }
        if (nwrite == 0) break;
        int sr = h3_udp_send(s, pktbuf, (size_t)nwrite);
        if (sr == -1) {
            s->conn_error = true;
            return -1;
        }
        if (sr == -2) break;
    }
    return 0;
}

static int h3_drain_rx_locked(wm_masque_h3_t *s) {
    uint8_t buf[2048];
    ngtcp2_pkt_info pi;
    memset(&pi, 0, sizeof(pi));
    ngtcp2_path path;
    path.local.addr     = (struct sockaddr *)&s->local_addr;
    path.local.addrlen  = s->local_len;
    path.remote.addr    = (struct sockaddr *)&s->remote_addr;
    path.remote.addrlen = s->remote_len;
    path.user_data      = NULL;

    for (int i = 0; i < 64; i++) {
        int r = h3_udp_recv(s, buf, sizeof(buf));
        if (r == -2) break;
        if (r <= 0) {
            s->conn_error = true;
            return -1;
        }
        s->rx_pkts++;
        int rv = ngtcp2_conn_read_pkt(s->qconn, &path, &pi, buf, (size_t)r, h3_now_ns());
        if (rv != 0) {
            if (rv == NGTCP2_ERR_DRAINING || rv == NGTCP2_ERR_CLOSING) {
                const ngtcp2_ccerr *cc = ngtcp2_conn_get_ccerr(s->qconn);
                WM_LOGW("masque_h3", "ngtcp2_conn_read_pkt: %s (ccerr type=%d code=%llu reason=%.*s)",
                        ngtcp2_strerror(rv), cc ? (int)cc->type : -1,
                        cc ? (unsigned long long)cc->error_code : 0ULL,
                        cc ? (int)cc->reasonlen : 0, cc && cc->reason ? (const char *)cc->reason : "");
                s->conn_error = true;
                return -1;
            }
            if (rv != NGTCP2_ERR_RETRY) {
                WM_LOGW("masque_h3", "ngtcp2_conn_read_pkt: %s", ngtcp2_strerror(rv));
            }
            if (ngtcp2_err_is_fatal(rv)) {
                s->conn_error = true;
                return -1;
            }
        }
    }
    return 0;
}

static void h3_send_stun_opener(wm_masque_h3_t *s) {
    /* RFC 5389 STUN Binding Request opener */
    uint8_t pkt[96];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x00; pkt[1] = 0x01; /* Binding Request */
    pkt[2] = 0x00; pkt[3] = (uint8_t)(sizeof(pkt) - 20);
    pkt[4] = 0x21; pkt[5] = 0x12; pkt[6] = 0xA4; pkt[7] = 0x42; /* Magic Cookie */
    (void)RAND_bytes(pkt + 8, 12); /* Transaction ID */
    pkt[20] = 0x00; pkt[21] = 0x06; /* USERNAME attr */
    pkt[22] = 0x00; pkt[23] = 0x09;
    static const char k_chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    uint8_t r[9];
    (void)RAND_bytes(r, sizeof(r));
    for (int i = 0; i < 4; i++) pkt[24 + i] = (uint8_t)k_chars[r[i] & 63];
    pkt[28] = ':';
    for (int i = 0; i < 4; i++) pkt[29 + i] = (uint8_t)k_chars[r[4 + i] & 63];
    (void)h3_udp_send(s, pkt, sizeof(pkt));
    (void)RAND_bytes(pkt + 8, 12);
    (void)h3_udp_send(s, pkt, sizeof(pkt));

    /* Small random-length firewall-profile UDP decoys (60-180 bytes) */
    uint8_t noise[180];
    uint8_t lens[4];
    (void)RAND_bytes(lens, sizeof(lens));
    for (int i = 0; i < 4; i++) {
        size_t nlen = 60 + (size_t)(lens[i] % 120);
        (void)RAND_bytes(noise, (int)nlen);
        noise[0] &= 0x3f; /* short-header / non-Initial look */
        (void)h3_udp_send(s, noise, nlen);
    }
    s->tx_pkts = 0; /* don't count opener in QUIC tx_pkts */
}

static int h3_wait_readable(wm_h3_udp_t fd, int timeout_ms) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    struct timeval tv;
    tv.tv_sec  = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
#ifdef _WIN32
    return select(0, &rfds, NULL, NULL, &tv);
#else
    return select(fd + 1, &rfds, NULL, NULL, &tv);
#endif
}

bool wm_masque_h3_supported(void) { return true; }

wm_masque_h3_t *wm_masque_h3_connect(const wm_masque_h3_cfg_t *cfg, wm_error_t *err_out) {
    if (cfg == NULL || cfg->peer_ip == NULL || cfg->peer_ip[0] == '\0') {
        if (err_out) *err_out = wm_errf(WM_ERR_MASQUE, "missing peer_ip");
        return NULL;
    }

    uint16_t port = cfg->port != 0 ? cfg->port : 443;
    int timeout_ms = cfg->timeout_ms > 0 ? cfg->timeout_ms : 8000;
    const char *sni  = (cfg->sni && cfg->sni[0]) ? cfg->sni : WM_MASQUE_DEFAULT_SNI;
    const char *auth = (cfg->authority && cfg->authority[0]) ? cfg->authority : "cloudflareaccess.com";
    const char *path = (cfg->path && cfg->path[0]) ? cfg->path : "/";

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    if (getaddrinfo(cfg->peer_ip, port_str, &hints, &res) != 0 || res == NULL) {
        if (err_out) *err_out = wm_errf(WM_ERR_MASQUE, "invalid peer_ip %s", cfg->peer_ip);
        return NULL;
    }

    wm_h3_udp_t fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd == WM_H3_BAD_UDP) {
        freeaddrinfo(res);
        if (err_out) *err_out = wm_errf(WM_ERR_MASQUE, "UDP socket creation failed");
        return NULL;
    }

    int buf_sz = 2 * 1024 * 1024;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, (const char *)&buf_sz, sizeof(buf_sz));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, (const char *)&buf_sz, sizeof(buf_sz));

    if (connect(fd, res->ai_addr, (int)res->ai_addrlen) != 0) {
        h3_udp_close(fd);
        freeaddrinfo(res);
        if (err_out) *err_out = wm_errf(WM_ERR_MASQUE, "UDP connect to %s:%u failed", cfg->peer_ip, (unsigned)port);
        return NULL;
    }

#ifdef _WIN32
    u_long nb = 1;
    ioctlsocket(fd, FIONBIO, &nb);
#else
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
#endif

    wm_masque_h3_t *s = calloc(1, sizeof(wm_masque_h3_t));
    if (s == NULL) {
        h3_udp_close(fd);
        freeaddrinfo(res);
        return NULL;
    }
    s->fd = fd;
    s->stream_id = -1;
    s->on_packet = cfg->on_packet;
    s->on_packet_ctx = cfg->on_packet_ctx;
    wm_h3_mu_init(&s->mu);
    s->mu_init = true;
    wm_capsule_parser_init(&s->parser);

    memcpy(&s->remote_addr, res->ai_addr, res->ai_addrlen);
    s->remote_len = (socklen_t)res->ai_addrlen;
    freeaddrinfo(res);

    s->local_len = sizeof(s->local_addr);
    if (getsockname(fd, (struct sockaddr *)&s->local_addr, &s->local_len) != 0) {
        wm_masque_h3_close(s);
        if (err_out) *err_out = wm_errf(WM_ERR_MASQUE, "getsockname failed");
        return NULL;
    }

    s->ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (s->ssl_ctx == NULL || ngtcp2_crypto_boringssl_configure_client_context(s->ssl_ctx) != 0) {
        wm_masque_h3_close(s);
        if (err_out) *err_out = wm_errf(WM_ERR_MASQUE, "BoringSSL QUIC context setup failed");
        return NULL;
    }

    (void)SSL_CTX_set_alpn_protos(s->ssl_ctx, (const uint8_t *)"\x02h3", 3);
    (void)SSL_CTX_set1_groups_list(s->ssl_ctx, "X25519:P-256:P-384");
    if (cfg->insecure) {
        SSL_CTX_set_verify(s->ssl_ctx, SSL_VERIFY_NONE, NULL);
    } else {
        SSL_CTX_set_default_verify_paths(s->ssl_ctx);
        SSL_CTX_set_verify(s->ssl_ctx, SSL_VERIFY_PEER, NULL);
    }

    if (cfg->client_cert_pem && cfg->client_cert_pem[0] &&
        cfg->client_key_pem && cfg->client_key_pem[0]) {
        BIO *cbio = BIO_new_mem_buf(cfg->client_cert_pem, -1);
        X509 *cert = cbio ? PEM_read_bio_X509(cbio, NULL, NULL, NULL) : NULL;
        if (cert != NULL) {
            SSL_CTX_use_certificate(s->ssl_ctx, cert);
            X509_free(cert);
        }
        if (cbio) BIO_free(cbio);

        BIO *kbio = BIO_new_mem_buf(cfg->client_key_pem, -1);
        EVP_PKEY *pkey = kbio ? PEM_read_bio_PrivateKey(kbio, NULL, NULL, NULL) : NULL;
        if (pkey != NULL) {
            SSL_CTX_use_PrivateKey(s->ssl_ctx, pkey);
            EVP_PKEY_free(pkey);
        }
        if (kbio) BIO_free(kbio);
    }

    s->ssl = SSL_new(s->ssl_ctx);
    if (s->ssl == NULL) {
        wm_masque_h3_close(s);
        if (err_out) *err_out = wm_errf(WM_ERR_MASQUE, "SSL_new failed");
        return NULL;
    }
    SSL_set_tlsext_host_name(s->ssl, sni);
    SSL_set_connect_state(s->ssl);
    s->conn_ref.get_conn  = h3_get_conn_cb;
    s->conn_ref.user_data = s;
    SSL_set_app_data(s->ssl, &s->conn_ref);

    ngtcp2_cid dcid, scid;
    dcid.datalen = 8;
    scid.datalen = 8;
    (void)RAND_bytes(dcid.data, (int)dcid.datalen);
    (void)RAND_bytes(scid.data, (int)scid.datalen);

    ngtcp2_path qpath;
    qpath.local.addr     = (struct sockaddr *)&s->local_addr;
    qpath.local.addrlen  = s->local_len;
    qpath.remote.addr    = (struct sockaddr *)&s->remote_addr;
    qpath.remote.addrlen = s->remote_len;
    qpath.user_data      = NULL;

    ngtcp2_callbacks qcbs;
    memset(&qcbs, 0, sizeof(qcbs));
    qcbs.client_initial           = ngtcp2_crypto_client_initial_cb;
    qcbs.recv_crypto_data         = ngtcp2_crypto_recv_crypto_data_cb;
    qcbs.encrypt                  = ngtcp2_crypto_encrypt_cb;
    qcbs.decrypt                  = ngtcp2_crypto_decrypt_cb;
    qcbs.hp_mask                  = ngtcp2_crypto_hp_mask_cb;
    qcbs.recv_retry               = ngtcp2_crypto_recv_retry_cb;
    qcbs.update_key               = ngtcp2_crypto_update_key_cb;
    qcbs.delete_crypto_aead_ctx   = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    qcbs.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    qcbs.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
    qcbs.version_negotiation      = ngtcp2_crypto_version_negotiation_cb;
    qcbs.recv_stream_data         = h3_recv_stream_data_cb;
    qcbs.acked_stream_data_offset = h3_acked_stream_data_offset_cb;
    qcbs.stream_close2            = h3_stream_close2_cb;
    qcbs.recv_datagram            = h3_recv_datagram_cb;
    qcbs.rand                     = h3_rand_cb;
    qcbs.get_new_connection_id2   = h3_get_new_connection_id2_cb;

    ngtcp2_settings qsettings;
    ngtcp2_settings_default(&qsettings);
    qsettings.initial_ts = h3_now_ns();
    qsettings.max_tx_udp_payload_size = 1200;

    ngtcp2_transport_params qparams;
    ngtcp2_transport_params_default(&qparams);
    qparams.initial_max_streams_bidi         = 16;
    qparams.initial_max_streams_uni          = 16;
    qparams.initial_max_stream_data_bidi_local  = 2 * 1024 * 1024;
    qparams.initial_max_stream_data_bidi_remote = 2 * 1024 * 1024;
    qparams.initial_max_stream_data_uni         = 256 * 1024;
    qparams.initial_max_data                    = 8 * 1024 * 1024;
    qparams.max_idle_timeout                    = 30ULL * NGTCP2_SECONDS;
    qparams.max_datagram_frame_size             = 65536;

    char qv2_env[16] = {0};
    uint32_t quic_ver = NGTCP2_PROTO_VER_V1;
    if (wm_env_get("WARPMUX_QUIC_V2", qv2_env, sizeof(qv2_env)) == 0 && strcmp(qv2_env, "1") == 0) {
        quic_ver = NGTCP2_PROTO_VER_V2;
    }

    if (ngtcp2_conn_client_new(&s->qconn, &dcid, &scid, &qpath,
                               quic_ver, &qcbs, &qsettings,
                               &qparams, NULL, s) != 0) {
        wm_masque_h3_close(s);
        if (err_out) *err_out = wm_errf(WM_ERR_MASQUE, "ngtcp2_conn_client_new failed");
        return NULL;
    }
    ngtcp2_conn_set_tls_native_handle(s->qconn, s->ssl);

    h3_send_stun_opener(s);
    ngtcp2_tstamp start_ns = h3_now_ns();
    ngtcp2_tstamp no_rx_deadline = start_ns + 3500ULL * 1000000ULL;
    ngtcp2_tstamp deadline = start_ns + (ngtcp2_tstamp)timeout_ms * 1000000ULL;
    while (!s->headers_done && !s->stream_closed && !s->conn_error && h3_now_ns() < deadline) {
        if (s->rx_pkts == 0 && h3_now_ns() >= no_rx_deadline) {
            break;
        }
        if (ngtcp2_conn_get_handshake_completed(s->qconn) && !s->h3_ready) {
            if (h3_setup_http3(s) != 0) {
                s->conn_error = true;
                break;
            }
        }
        if (s->h3_ready && s->server_settings_rx && !s->req_sent) {
            if (h3_submit_connect_ip(s, auth, path) != 0) {
                s->conn_error = true;
                break;
            }
        }
        if (h3_flush_tx_locked(s) != 0) break;

        ngtcp2_tstamp now = h3_now_ns();
        ngtcp2_tstamp exp = ngtcp2_conn_get_expiry(s->qconn);
        int wait_ms = 20;
        if (exp > now) {
            ngtcp2_tstamp diff_ms = (exp - now) / 1000000ULL;
            if (diff_ms < (ngtcp2_tstamp)wait_ms) wait_ms = (int)diff_ms;
            if (wait_ms < 1) wait_ms = 1;
        }
        int sr = h3_wait_readable(s->fd, wait_ms);
        if (sr > 0) {
            (void)h3_drain_rx_locked(s);
        }
        now = h3_now_ns();
        if (now >= ngtcp2_conn_get_expiry(s->qconn)) {
            int hexp = ngtcp2_conn_handle_expiry(s->qconn, now);
            if (hexp != 0) {
                WM_LOGW("masque_h3", "ngtcp2_conn_handle_expiry err: %s", ngtcp2_strerror(hexp));
                s->conn_error = true;
                break;
            }
        }
    }

    if (!s->headers_done || s->conn_error) {
        int quic_hs = s->qconn ? ngtcp2_conn_get_handshake_completed(s->qconn) : 0;
        WM_LOGW("masque_h3", "connect failed peer=%s:%u sni=%s tx=%u rx=%u quic_hs=%d h3_ready=%d srv_set=%d req=%d status=%d closed=%d err=%d",
                cfg->peer_ip, (unsigned)port, sni,
                (unsigned)s->tx_pkts, (unsigned)s->rx_pkts,
                quic_hs, s->h3_ready ? 1 : 0, s->server_settings_rx ? 1 : 0,
                s->req_sent ? 1 : 0, s->http_status,
                s->stream_closed ? 1 : 0, s->conn_error ? 1 : 0);
        wm_masque_h3_close(s);
        if (err_out) {
            *err_out = wm_errf(WM_ERR_MASQUE, "HTTP/3 CONNECT-IP handshake timed out");
        }
        return NULL;
    }

    s->last_rx_ns = h3_now_ns();
    h3_dispatch_rx_unlocked(s);
    if (err_out) *err_out = wm_err_ok();
    return s;
}

wm_error_t wm_masque_h3_send_ip(wm_masque_h3_t *s, const uint8_t *pkt, size_t len) {
    if (s == NULL || pkt == NULL || len == 0 || s->stream_id < 0) {
        return wm_errf(WM_ERR_MASQUE, "invalid masque_h3 packet");
    }
    if (len > 1400) {
        return wm_errf(WM_ERR_MASQUE, "IP packet too large for QUIC datagram (%zu)", len);
    }

    uint8_t dgram[1500];
    uint64_t qsid = (uint64_t)s->stream_id / 4ULL;
    size_t w1 = wm_varint_encode(qsid, dgram, sizeof(dgram));
    size_t w2 = wm_varint_encode(0ULL, dgram + w1, sizeof(dgram) - w1);
    if (w1 == 0 || w2 == 0 || w1 + w2 + len > sizeof(dgram)) {
        return wm_errf(WM_ERR_MASQUE, "datagram encode overflow");
    }
    memcpy(dgram + w1 + w2, pkt, len);
    h3_clamp_tcp_mss(dgram + w1 + w2, len, 1020, 1000);
    size_t dgram_len = w1 + w2 + len;

    wm_h3_mu_lock(&s->mu);
    if (s->stream_closed || s->conn_error || s->qconn == NULL) {
        wm_h3_mu_unlock(&s->mu);
        return wm_errf(WM_ERR_MASQUE, "HTTP/3 session closed");
    }

    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi;
    memset(&pi, 0, sizeof(pi));
    uint8_t out_pkt[H3_MAX_UDP_PKT];
    ngtcp2_vec vec = { dgram, dgram_len };
    int accepted = 0;

    ngtcp2_ssize nwrite = 0;
    for (int attempt = 0; attempt < 2; attempt++) {
        accepted = 0;
        nwrite = ngtcp2_conn_writev_datagram(
            s->qconn, &ps.path, &pi, out_pkt, sizeof(out_pkt),
            &accepted, 0, 0, &vec, 1, h3_now_ns());
        if (nwrite < 0) {
            if (nwrite == NGTCP2_ERR_WRITE_MORE) {
                wm_h3_mu_unlock(&s->mu);
                return wm_err_ok();
            }
            wm_h3_mu_unlock(&s->mu);
            return wm_errf(WM_ERR_MASQUE, "ngtcp2_conn_writev_datagram: %s", ngtcp2_strerror((int)nwrite));
        }
        if (nwrite > 0) {
            int sr = h3_udp_send(s, out_pkt, (size_t)nwrite);
            if (sr == -1) {
                s->conn_error = true;
                wm_h3_mu_unlock(&s->mu);
                return wm_errf(WM_ERR_MASQUE, "UDP send failed");
            }
        }
        if (accepted != 0) {
            wm_h3_mu_unlock(&s->mu);
            return wm_err_ok();
        }
        if (nwrite == 0) break;
    }

    s->dgram_drop_cnt++;
    if (s->dgram_drop_cnt == 1 || (s->dgram_drop_cnt % 64) == 0) {
        WM_LOGW("masque_h3", "QUIC DATAGRAM not accepted (ip_len=%zu, dgram_len=%zu, nwrite=%lld, drops=%u)",
                len, dgram_len, (long long)nwrite, (unsigned)s->dgram_drop_cnt);
    }
    wm_h3_mu_unlock(&s->mu);
    return wm_errf(WM_ERR_MASQUE, "QUIC datagram not accepted (len=%zu)", len);
}

int wm_masque_h3_pump(wm_masque_h3_t *s) {
    if (s == NULL || s->qconn == NULL) return -1;

    int sr = h3_wait_readable(s->fd, 5);
    wm_h3_mu_lock(&s->mu);

    if (sr > 0) {
        (void)h3_drain_rx_locked(s);
    }

    ngtcp2_tstamp now = h3_now_ns();
    if (!s->conn_error && now >= ngtcp2_conn_get_expiry(s->qconn)) {
        if (ngtcp2_conn_handle_expiry(s->qconn, now) != 0) {
            s->conn_error = true;
        }
    }

    if (!s->conn_error) {
        (void)h3_flush_tx_locked(s);
    }

    bool dead = s->stream_closed || s->conn_error;
    wm_h3_mu_unlock(&s->mu);

    h3_dispatch_rx_unlocked(s);
    return dead ? -1 : 0;
}

int wm_masque_h3_status(const wm_masque_h3_t *s) {
    return s ? s->http_status : 0;
}

void wm_masque_h3_close(wm_masque_h3_t *s) {
    if (s == NULL) return;
    if (s->h3 != NULL) nghttp3_conn_del(s->h3);
    if (s->qconn != NULL) ngtcp2_conn_del(s->qconn);
    if (s->ssl != NULL) SSL_free(s->ssl);
    if (s->ssl_ctx != NULL) SSL_CTX_free(s->ssl_ctx);
    h3_udp_close(s->fd);
    wm_capsule_parser_free(&s->parser);
    free(s->rx_buf);
    free(s->rx_lens);
    if (s->mu_init) wm_h3_mu_destroy(&s->mu);
    free(s);
}

#else

bool wm_masque_h3_supported(void) { return false; }

wm_masque_h3_t *wm_masque_h3_connect(const wm_masque_h3_cfg_t *cfg, wm_error_t *err_out) {
    (void)cfg;
    if (err_out) {
        *err_out = wm_errf(WM_ERR_MASQUE, "nghttp3/ngtcp2 is not linked");
    }
    return NULL;
}

wm_error_t wm_masque_h3_send_ip(wm_masque_h3_t *s, const uint8_t *pkt, size_t len) {
    (void)s; (void)pkt; (void)len;
    return wm_errf(WM_ERR_MASQUE, "nghttp3/ngtcp2 is not linked");
}

int  wm_masque_h3_pump(wm_masque_h3_t *s) { (void)s; return -1; }
int  wm_masque_h3_status(const wm_masque_h3_t *s) { (void)s; return 0; }
void wm_masque_h3_close(wm_masque_h3_t *s) { (void)s; }

#endif /* WARPMUX_HAS_NGHTTP3 */
