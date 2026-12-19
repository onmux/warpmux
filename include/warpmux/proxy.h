#ifndef WARPMUX_PROXY_H
#define WARPMUX_PROXY_H

#include "warpmux/core.h"
#include "warpmux/net.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* TLS SNI & HTTP Host inspection */
#define WM_SNIFF_PEEK_BUDGET 2048
bool wm_sniff_tls_sni(const uint8_t *buf, size_t len, char *out, size_t cap);
bool wm_sniff_http_host(const uint8_t *buf, size_t len, char *out, size_t cap);
bool wm_sniff_host(const uint8_t *buf, size_t len, char *out, size_t cap);

/* Domain / IP / CIDR / Port routing */
typedef enum {
    WM_ROUTE_PROXY = 0,
    WM_ROUTE_DIRECT,
    WM_ROUTE_BLOCK
} wm_route_action_t;

typedef struct wm_ruleset wm_ruleset_t;

wm_ruleset_t     *wm_routing_parse(const char *block_spec, const char *direct_spec);
wm_ruleset_t     *wm_routing_from_env(void);
void              wm_routing_free(wm_ruleset_t *rs);
wm_route_action_t wm_routing_decide(const wm_ruleset_t *rs, const char *host, uint16_t port);
bool              wm_routing_is_empty(const wm_ruleset_t *rs);

/* Multi-threaded SOCKS5 server */
typedef wm_sock_t (*wm_socks_dial_fn)(const char *host, uint16_t port, void *ctx);

typedef struct {
    const char         *bind_addr;
    const wm_ruleset_t *rules;
    bool                sniff_sni;
    int                 sniff_ms;
    wm_socks_dial_fn    proxy_dial;
    void               *proxy_ctx;
    bool                http_mode;
    bool                mixed_mode;
} wm_socks_cfg_t;

typedef struct wm_socks_srv wm_socks_srv_t;

wm_socks_srv_t *wm_socks_start(const wm_socks_cfg_t *cfg, wm_error_t *err_out);
uint16_t        wm_socks_port(const wm_socks_srv_t *srv);
void            wm_socks_stop(wm_socks_srv_t *srv);

#endif /* WARPMUX_PROXY_H */
