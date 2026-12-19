#ifndef WARPMUX_NETSTACK_H
#define WARPMUX_NETSTACK_H

#include "warpmux/core.h"
#include "warpmux/net.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Userspace TCP/IP stack (lwIP NO_SYS=1) bridging raw IPv4/IPv6 tunnel packets
 * with local socket pairs used by the SOCKS5 proxy.
 */
typedef wm_error_t (*wm_tun_tx_fn)(const uint8_t *ip_pkt, size_t len, void *ctx);

typedef struct wm_netstack wm_netstack_t;

typedef struct {
    const char   *local_ipv4; /* e.g. "172.16.0.2" */
    const char   *local_ipv6; /* optional */
    uint16_t      mtu;        /* default 1280 */
    wm_tun_tx_fn  tx_ip;      /* outbound IP packet callback into tunnel */
    void         *tx_ctx;
} wm_netstack_cfg_t;

bool           wm_netstack_supported(void);
wm_netstack_t *wm_netstack_start(const wm_netstack_cfg_t *cfg, wm_error_t *err_out);
void           wm_netstack_inject_ip(wm_netstack_t *ns, const uint8_t *ip_pkt, size_t len);
void           wm_netstack_poll(wm_netstack_t *ns, int timeout_ms);
wm_sock_t      wm_netstack_dial_tcp(wm_netstack_t *ns, const char *host, uint16_t port,
                                    int timeout_ms, wm_error_t *err_out);
wm_error_t     wm_netstack_dns_query(wm_netstack_t *ns, const char *dns_server,
                                     const char *qname, uint16_t qtype, int timeout_ms,
                                     char out_ips[][64], size_t max_ips, size_t *out_count);
void           wm_netstack_stop(wm_netstack_t *ns);

#endif /* WARPMUX_NETSTACK_H */
