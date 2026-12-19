#include "warpmux/netstack.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef WARPMUX_HAS_LWIP

#include "lwip/init.h"
#include "lwip/ip_addr.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/tcp.h"
#include "lwip/udp.h"
#include "lwip/timeouts.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef CRITICAL_SECTION wm_mutex_t;
#define wm_mutex_init(m)    InitializeCriticalSection(m)
#define wm_mutex_lock(m)    EnterCriticalSection(m)
#define wm_mutex_unlock(m)  LeaveCriticalSection(m)
#define wm_mutex_destroy(m) DeleteCriticalSection(m)
#else
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
typedef pthread_mutex_t wm_mutex_t;
#define wm_mutex_init(m)    pthread_mutex_init(m, NULL)
#define wm_mutex_lock(m)    pthread_mutex_lock(m)
#define wm_mutex_unlock(m)  pthread_mutex_unlock(m)
#define wm_mutex_destroy(m) pthread_mutex_destroy(m)
#endif

u32_t sys_now(void) {
#ifdef _WIN32
    return (u32_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u32_t)((uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL);
#endif
}

#define MAX_CONNS 128

typedef struct {
    bool            active;
    struct tcp_pcb *pcb;
    wm_sock_t       bridge_sock; /* lwIP side of loopback pair */
    bool            connected;
    bool            closed;
} ns_conn_t;

struct wm_netstack {
    struct netif  netif;
    wm_tun_tx_fn  tx_ip;
    void         *tx_ctx;
    wm_mutex_t    mu;
    ns_conn_t     conns[MAX_CONNS];
};

static err_t netif_output_v4(struct netif *netif, struct pbuf *p, const ip4_addr_t *ipaddr) {
    (void)ipaddr;
    wm_netstack_t *ns = (wm_netstack_t *)netif->state;
    if (ns->tx_ip == NULL || p->tot_len == 0) return ERR_OK;
    uint8_t flat[65536];
    u16_t copied = pbuf_copy_partial(p, flat, p->tot_len, 0);
    if (copied > 0) {
        ns->tx_ip(flat, copied, ns->tx_ctx);
    }
    return ERR_OK;
}

static err_t netif_output_v6(struct netif *netif, struct pbuf *p, const ip6_addr_t *ipaddr) {
    (void)ipaddr;
    wm_netstack_t *ns = (wm_netstack_t *)netif->state;
    if (ns->tx_ip == NULL || p->tot_len == 0) return ERR_OK;
    uint8_t flat[65536];
    u16_t copied = pbuf_copy_partial(p, flat, p->tot_len, 0);
    if (copied > 0) {
        ns->tx_ip(flat, copied, ns->tx_ctx);
    }
    return ERR_OK;
}

static err_t netif_init_cb(struct netif *netif) {
    netif->name[0]    = 'w';
    netif->name[1]    = 'm';
    netif->output     = netif_output_v4;
    netif->output_ip6 = netif_output_v6;
    netif->mtu        = 1280;
    netif->flags      = NETIF_FLAG_UP | NETIF_FLAG_LINK_UP;
    return ERR_OK;
}

static void conn_close_locked(ns_conn_t *c) {
    if (c->pcb != NULL) {
        tcp_arg(c->pcb, NULL);
        tcp_recv(c->pcb, NULL);
        tcp_err(c->pcb, NULL);
        tcp_close(c->pcb);
        c->pcb = NULL;
    }
    if (c->bridge_sock != WM_BAD_SOCK) {
        wm_sock_close(c->bridge_sock);
        c->bridge_sock = WM_BAD_SOCK;
    }
    c->active = false;
    c->closed = true;
}

static err_t on_tcp_recv(void *arg, struct tcp_pcb *tpcb, struct pbuf *p, err_t err) {
    ns_conn_t *c = (ns_conn_t *)arg;
    (void)err;
    if (c == NULL || !c->active) {
        if (p) pbuf_free(p);
        return ERR_OK;
    }
    if (p == NULL) {
        conn_close_locked(c);
        return ERR_OK;
    }
    uint8_t tmp[16384];
    u16_t off = 0;
    while (off < p->tot_len) {
        u16_t chunk = p->tot_len - off;
        if (chunk > sizeof(tmp)) chunk = sizeof(tmp);
        pbuf_copy_partial(p, tmp, chunk, off);
        if (wm_sock_send_all(c->bridge_sock, tmp, chunk) != 0) {
            WM_LOGD("netstack", "bridge_sock closed by client");
            pbuf_free(p);
            conn_close_locked(c);
            return ERR_ABRT;
        }
        off += chunk;
    }
    tcp_recved(tpcb, p->tot_len);
    pbuf_free(p);
    return ERR_OK;
}

static void on_tcp_err(void *arg, err_t err) {
    WM_LOGW("netstack", "tcp_err err=%d", (int)err);
    ns_conn_t *c = (ns_conn_t *)arg;
    if (c == NULL) return;
    c->pcb = NULL;
    conn_close_locked(c);
}

static err_t on_tcp_connected(void *arg, struct tcp_pcb *tpcb, err_t err) {
    (void)tpcb;
    ns_conn_t *c = (ns_conn_t *)arg;
    if (c == NULL) return ERR_OK;
    if (err != ERR_OK) {
        WM_LOGW("netstack", "tcp_connected err=%d", (int)err);
        conn_close_locked(c);
        return ERR_OK;
    }
    WM_LOGI("netstack", "tcp_connected ok");
    c->connected = true;
    return ERR_OK;
}

static int make_loopback_pair(wm_sock_t *out_a, wm_sock_t *out_b) {
    wm_error_t err;
    wm_sock_t srv = wm_tcp_listen("127.0.0.1", 0, &err);
    if (srv == WM_BAD_SOCK) return -1;

    struct sockaddr_in sin;
    socklen_t slen = sizeof(sin);
    if (getsockname(srv, (struct sockaddr *)&sin, &slen) != 0) {
        wm_sock_close(srv);
        return -1;
    }
    uint16_t port = ntohs(sin.sin_port);
    wm_sock_t cli = wm_tcp_connect("127.0.0.1", port, 2000, &err);
    if (cli == WM_BAD_SOCK) {
        wm_sock_close(srv);
        return -1;
    }
    wm_sock_t acc = accept(srv, NULL, NULL);
    wm_sock_close(srv);
    if (acc == WM_BAD_SOCK) {
        wm_sock_close(cli);
        return -1;
    }
    *out_a = acc;
    *out_b = cli;
    return 0;
}

bool wm_netstack_supported(void) { return true; }

wm_netstack_t *wm_netstack_start(const wm_netstack_cfg_t *cfg, wm_error_t *err_out) {
    if (cfg == NULL || cfg->tx_ip == NULL) {
        if (err_out) *err_out = wm_errf(WM_ERR_OTHER, "netstack requires tx_ip callback");
        return NULL;
    }
    wm_netstack_t *ns = calloc(1, sizeof(wm_netstack_t));
    if (ns == NULL) return NULL;
    ns->tx_ip  = cfg->tx_ip;
    ns->tx_ctx = cfg->tx_ctx;
    wm_mutex_init(&ns->mu);

    lwip_init();

    ip4_addr_t ip4, mask4, gw4;
    ip4addr_aton(cfg->local_ipv4 ? cfg->local_ipv4 : "172.16.0.2", &ip4);
    IP4_ADDR(&mask4, 255, 255, 255, 255);
    IP4_ADDR(&gw4, 172, 16, 0, 1);

    netif_add(&ns->netif, &ip4, &mask4, &gw4, ns, netif_init_cb, ip_input);
    if (cfg->mtu > 0) ns->netif.mtu = cfg->mtu;
    if (cfg->local_ipv6 && cfg->local_ipv6[0]) {
        ip6_addr_t ip6;
        if (ip6addr_aton(cfg->local_ipv6, &ip6)) {
            netif_ip6_addr_set(&ns->netif, 0, &ip6);
            netif_ip6_addr_set_state(&ns->netif, 0, IP6_ADDR_VALID);
        }
    }
    netif_set_default(&ns->netif);
    netif_set_up(&ns->netif);

    if (err_out) *err_out = wm_err_ok();
    return ns;
}

void wm_netstack_inject_ip(wm_netstack_t *ns, const uint8_t *ip_pkt, size_t len) {
    if (ns == NULL || ip_pkt == NULL || len == 0) return;
    wm_mutex_lock(&ns->mu);
    struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)len, PBUF_POOL);
    if (p != NULL) {
        pbuf_take(p, ip_pkt, (u16_t)len);
        if (ns->netif.input(p, &ns->netif) != ERR_OK) {
            pbuf_free(p);
        }
    }
    wm_mutex_unlock(&ns->mu);
}

void wm_netstack_poll(wm_netstack_t *ns, int timeout_ms) {
    (void)timeout_ms;
    if (ns == NULL) return;
    wm_mutex_lock(&ns->mu);
    sys_check_timeouts();

    uint8_t buf[8192];
    for (int i = 0; i < MAX_CONNS; i++) {
        ns_conn_t *c = &ns->conns[i];
        if (!c->active || !c->connected || c->pcb == NULL) continue;
        u16_t snd = tcp_sndbuf(c->pcb);
        if (snd == 0) continue;

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(c->bridge_sock, &rfds);
        struct timeval tv = { 0, 0 };
#ifdef _WIN32
        int sel = select(0, &rfds, NULL, NULL, &tv);
#else
        int sel = select(c->bridge_sock + 1, &rfds, NULL, NULL, &tv);
#endif
        if (sel <= 0) continue;

        size_t want = snd < sizeof(buf) ? snd : sizeof(buf);
        int r = recv(c->bridge_sock, (char *)buf, (int)want, 0);
        if (r == 0) {
            conn_close_locked(c);
        } else if (r > 0) {
            if (tcp_write(c->pcb, buf, (u16_t)r, TCP_WRITE_FLAG_COPY) == ERR_OK) {
                tcp_output(c->pcb);
            }
        }
    }
    wm_mutex_unlock(&ns->mu);
}

wm_sock_t wm_netstack_dial_tcp(wm_netstack_t *ns, const char *host, uint16_t port,
                               int timeout_ms, wm_error_t *err_out) {
    (void)timeout_ms;
    if (ns == NULL || host == NULL) {
        if (err_out) *err_out = wm_errf(WM_ERR_SOCKS, "invalid netstack dial args");
        return WM_BAD_SOCK;
    }

    ip_addr_t target;
    if (!ipaddr_aton(host, &target)) {
        if (err_out) *err_out = wm_errf(WM_ERR_SOCKS, "netstack requires resolved IP: %s", host);
        return WM_BAD_SOCK;
    }

    wm_sock_t lwip_side = WM_BAD_SOCK, user_side = WM_BAD_SOCK;
    if (make_loopback_pair(&lwip_side, &user_side) != 0) {
        if (err_out) *err_out = wm_errf(WM_ERR_IO, "loopback socket pair failed");
        return WM_BAD_SOCK;
    }

    wm_mutex_lock(&ns->mu);
    ns_conn_t *slot = NULL;
    for (int i = 0; i < MAX_CONNS; i++) {
        if (!ns->conns[i].active) {
            slot = &ns->conns[i];
            break;
        }
    }
    if (slot == NULL) {
        wm_mutex_unlock(&ns->mu);
        wm_sock_close(lwip_side);
        wm_sock_close(user_side);
        if (err_out) *err_out = wm_errf(WM_ERR_SOCKS, "netstack connection table full");
        return WM_BAD_SOCK;
    }

    struct tcp_pcb *pcb = tcp_new_ip_type(IP_GET_TYPE(&target));
    if (pcb == NULL) {
        wm_mutex_unlock(&ns->mu);
        wm_sock_close(lwip_side);
        wm_sock_close(user_side);
        if (err_out) *err_out = wm_errf(WM_ERR_SOCKS, "tcp_new failed");
        return WM_BAD_SOCK;
    }

    memset(slot, 0, sizeof(*slot));
    slot->active      = true;
    slot->pcb         = pcb;
    slot->bridge_sock = lwip_side;

    tcp_arg(pcb, slot);
    tcp_recv(pcb, on_tcp_recv);
    tcp_err(pcb, on_tcp_err);
    if (tcp_connect(pcb, &target, port, on_tcp_connected) != ERR_OK) {
        conn_close_locked(slot);
        wm_mutex_unlock(&ns->mu);
        wm_sock_close(user_side);
        if (err_out) *err_out = wm_errf(WM_ERR_SOCKS, "lwip tcp_connect failed");
        return WM_BAD_SOCK;
    }

    wm_mutex_unlock(&ns->mu);
    if (err_out) *err_out = wm_err_ok();
    return user_side;
}

typedef struct {
    uint16_t tx_id;
    bool     done;
    char     ips[4][64];
    size_t   count;
} ns_dns_wait_t;

static void on_ns_dns_recv(void *arg, struct udp_pcb *pcb, struct pbuf *p,
                           const ip_addr_t *addr, u16_t port) {
    (void)pcb; (void)addr; (void)port;
    ns_dns_wait_t *w = (ns_dns_wait_t *)arg;
    if (p == NULL) return;
    if (w != NULL && !w->done && p->tot_len <= 1500) {
        uint8_t buf[1500];
        u16_t n = pbuf_copy_partial(p, buf, p->tot_len, 0);
        if (n >= 12 && ((uint16_t)(((uint16_t)buf[0] << 8) | buf[1]) == w->tx_id) && (buf[2] & 0x80) != 0) {
            w->count = wm_dns_parse_ips(buf, n, w->tx_id, w->ips, 4);
            w->done  = true;
        }
    }
    pbuf_free(p);
}

wm_error_t wm_netstack_dns_query(wm_netstack_t *ns, const char *dns_server,
                                 const char *qname, uint16_t qtype, int timeout_ms,
                                 char out_ips[][64], size_t max_ips, size_t *out_count) {
    if (out_count) *out_count = 0;
    if (ns == NULL || qname == NULL || out_ips == NULL || max_ips == 0) {
        return wm_errf(WM_ERR_CONFIG, "invalid netstack DNS arguments");
    }
    const char *srv_ip = (dns_server && dns_server[0]) ? dns_server : "1.1.1.1";
    ip_addr_t dst;
    if (!ipaddr_aton(srv_ip, &dst)) {
        return wm_errf(WM_ERR_CONFIG, "invalid DNS server IP");
    }

    static uint16_t next_tx_id = 0x4200;
    uint8_t qbuf[512];
    uint16_t tx_id = 0;

    ns_dns_wait_t *w = calloc(1, sizeof(*w));
    if (!w) return wm_errf(WM_ERR_OTHER, "out of memory");

    wm_mutex_lock(&ns->mu);
    tx_id = ++next_tx_id;
    w->tx_id = tx_id;
    size_t qlen = wm_dns_encode_query(tx_id, qname, qtype, qbuf, sizeof(qbuf));
    if (qlen == 0) {
        wm_mutex_unlock(&ns->mu);
        free(w);
        return wm_errf(WM_ERR_OTHER, "DNS encode failed");
    }
    struct udp_pcb *pcb = udp_new_ip_type(IP_GET_TYPE(&dst));
    if (pcb == NULL) {
        wm_mutex_unlock(&ns->mu);
        free(w);
        return wm_errf(WM_ERR_OTHER, "udp_new failed");
    }
    udp_bind(pcb, IP_ANY_TYPE, 0);
    udp_recv(pcb, on_ns_dns_recv, w);

    struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, (u16_t)qlen, PBUF_RAM);
    if (p == NULL) {
        udp_remove(pcb);
        wm_mutex_unlock(&ns->mu);
        free(w);
        return wm_errf(WM_ERR_OTHER, "pbuf_alloc failed");
    }
    pbuf_take(p, qbuf, (u16_t)qlen);
    err_t serr = udp_sendto(pcb, p, &dst, 53);
    pbuf_free(p);
    wm_mutex_unlock(&ns->mu);

    if (serr != ERR_OK) {
        wm_mutex_lock(&ns->mu);
        udp_remove(pcb);
        wm_mutex_unlock(&ns->mu);
        free(w);
        return wm_errf(WM_ERR_IO, "udp_sendto DNS failed");
    }

    int wait_ms = timeout_ms > 0 ? timeout_ms : 4000;
    int elapsed = 0;
    bool done = false;
    bool retried = false;
    while (elapsed < wait_ms) {
#ifdef _WIN32
        Sleep(10);
#else
        struct timespec ts = { 0, 10000000L };
        nanosleep(&ts, NULL);
#endif
        elapsed += 10;
        wm_mutex_lock(&ns->mu);
        done = w->done;
        if (!done && !retried && elapsed >= 1200) {
            retried = true;
            struct pbuf *rp = pbuf_alloc(PBUF_TRANSPORT, (u16_t)qlen, PBUF_RAM);
            if (rp != NULL) {
                pbuf_take(rp, qbuf, (u16_t)qlen);
                (void)udp_sendto(pcb, rp, &dst, 53);
                pbuf_free(rp);
            }
        }
        wm_mutex_unlock(&ns->mu);
        if (done) break;
    }

    wm_mutex_lock(&ns->mu);
    udp_recv(pcb, NULL, NULL);
    udp_remove(pcb);
    size_t n = w->count;
    if (done && n > 0) {
        size_t copy_n = n < max_ips ? n : max_ips;
        for (size_t i = 0; i < copy_n; i++) {
            snprintf(out_ips[i], 64, "%s", w->ips[i]);
        }
        if (out_count) *out_count = copy_n;
    }
    wm_mutex_unlock(&ns->mu);
    free(w);

    if (!done) {
        return wm_errf(WM_ERR_IO, "in-tunnel DNS query timeout for %s", qname);
    }
    return wm_err_ok();
}

void wm_netstack_stop(wm_netstack_t *ns) {
    if (ns == NULL) return;
    wm_mutex_lock(&ns->mu);
    for (int i = 0; i < MAX_CONNS; i++) {
        if (ns->conns[i].active) conn_close_locked(&ns->conns[i]);
    }
    netif_remove(&ns->netif);
    wm_mutex_unlock(&ns->mu);
    wm_mutex_destroy(&ns->mu);
    free(ns);
}

#else

bool wm_netstack_supported(void) { return false; }

wm_netstack_t *wm_netstack_start(const wm_netstack_cfg_t *cfg, wm_error_t *err_out) {
    (void)cfg;
    if (err_out) *err_out = wm_errf(WM_ERR_OTHER, "lwIP is not linked; add third_party/lwip");
    return NULL;
}

void wm_netstack_inject_ip(wm_netstack_t *ns, const uint8_t *ip_pkt, size_t len) {
    (void)ns; (void)ip_pkt; (void)len;
}

void wm_netstack_poll(wm_netstack_t *ns, int timeout_ms) {
    (void)ns; (void)timeout_ms;
}

wm_sock_t wm_netstack_dial_tcp(wm_netstack_t *ns, const char *host, uint16_t port,
                               int timeout_ms, wm_error_t *err_out) {
    (void)ns; (void)host; (void)port; (void)timeout_ms;
    if (err_out) *err_out = wm_errf(WM_ERR_OTHER, "lwIP is not linked");
    return WM_BAD_SOCK;
}

wm_error_t wm_netstack_dns_query(wm_netstack_t *ns, const char *dns_server,
                                 const char *qname, uint16_t qtype, int timeout_ms,
                                 char out_ips[][64], size_t max_ips, size_t *out_count) {
    (void)ns; (void)dns_server; (void)qname; (void)qtype; (void)timeout_ms; (void)out_ips; (void)max_ips;
    if (out_count) *out_count = 0;
    return wm_errf(WM_ERR_OTHER, "lwIP is not linked");
}

void wm_netstack_stop(wm_netstack_t *ns) { (void)ns; }

#endif /* WARPMUX_HAS_LWIP */
