#ifndef WARPMUX_NET_H
#define WARPMUX_NET_H

#include "warpmux/core.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET wm_sock_t;
#define WM_BAD_SOCK INVALID_SOCKET
#else
typedef int wm_sock_t;
#define WM_BAD_SOCK (-1)
#endif

/* Socket lifecycle and TCP helpers */
wm_error_t wm_net_init(void);
void       wm_net_cleanup(void);
wm_error_t wm_egress_init(void);
uint32_t   wm_egress_mark(void);
int        wm_egress_apply(wm_sock_t sock);
void       wm_sock_close(wm_sock_t s);
int        wm_sock_set_nonblock(wm_sock_t s, bool nonblock);
int        wm_sock_send_all(wm_sock_t s, const uint8_t *buf, size_t len);
int        wm_sock_recv_exact(wm_sock_t sock, uint8_t *buf, size_t len);
int        wm_sock_peek_timeout(wm_sock_t s, uint8_t *buf, size_t cap, int timeout_ms);
bool       wm_parse_host_port(const char *spec, char *host, size_t host_cap, uint16_t *port);
wm_sock_t  wm_tcp_listen(const char *bind_ip, uint16_t port, wm_error_t *err_out);
wm_sock_t  wm_tcp_accept(wm_sock_t listener);
wm_sock_t  wm_tcp_connect(const char *host, uint16_t port, int timeout_ms, wm_error_t *err_out);
void       wm_relay_bidirectional(wm_sock_t a, wm_sock_t b);

/* TLS ClientHello fragmentation */
typedef struct {
    bool     enabled;
    size_t   size_min;
    size_t   size_max;
    uint64_t delay_min_ms;
    uint64_t delay_max_ms;
    bool     sni_split;
} wm_frag_cfg_t;

wm_frag_cfg_t wm_frag_disabled(void);
wm_frag_cfg_t wm_frag_from_env(void);
bool          wm_frag_sni_range(const uint8_t *buf, size_t len, size_t *start, size_t *end);
int           wm_frag_send(wm_sock_t s, const uint8_t *buf, size_t len, const wm_frag_cfg_t *cfg);

/* Upstream proxy chaining (socks5:// and http://) */
typedef enum {
    WM_UPSTREAM_NONE = 0,
    WM_UPSTREAM_SOCKS5,
    WM_UPSTREAM_HTTP
} wm_upstream_kind_t;

typedef struct {
    wm_upstream_kind_t kind;
    char               host[256];
    uint16_t           port;
    char               username[128];
    char               password[128];
    bool               has_auth;
} wm_upstream_t;

wm_error_t wm_upstream_parse(const char *url, wm_upstream_t *out);
wm_error_t wm_upstream_from_env(wm_upstream_t *out);
wm_sock_t  wm_upstream_dial(const wm_upstream_t *up, const char *host, uint16_t port,
                            int timeout_ms, wm_error_t *err_out);

/* NAT64 /96 synthesis */
typedef enum {
    WM_NAT64_AUTO = 0,
    WM_NAT64_OFF,
    WM_NAT64_PREFIXES
} wm_nat64_mode_t;

typedef struct {
    uint8_t     net[16];
    const char *country;
} wm_nat64_prefix_t;

typedef struct {
    wm_nat64_mode_t   mode;
    wm_nat64_prefix_t prefixes[16];
    size_t            count;
} wm_nat64_t;

wm_error_t wm_nat64_parse(const char *raw, wm_nat64_t *out);
wm_error_t wm_nat64_from_env(wm_nat64_t *out);
void       wm_nat64_embed_v4(const wm_nat64_prefix_t *p, const uint8_t v4[4], uint8_t v6_out[16]);
bool       wm_nat64_fmt_v6(const uint8_t v6[16], char *out, size_t cap);
size_t     wm_nat64_public_prefixes(wm_nat64_prefix_t *out, size_t max_count);

/* Wire-format DNS & DoH */
#define WM_DNS_A    1
#define WM_DNS_AAAA 28

size_t     wm_dns_encode_query(uint16_t tx_id, const char *qname, uint16_t qtype,
                               uint8_t *out, size_t cap);
size_t     wm_dns_parse_ips(const uint8_t *pkt, size_t len, uint16_t tx_id,
                            char out_ips[][64], size_t max_ips);
wm_error_t wm_dns_query_udp(const char *server_ip, uint16_t port, const char *qname,
                            uint16_t qtype, int timeout_ms,
                            char out_ips[][64], size_t max_ips, size_t *out_count);
wm_error_t wm_doh_query(const char *connect_host, uint16_t port,
                        const char *host_header, const char *path,
                        const char *qname, uint16_t qtype,
                        bool insecure, int timeout_ms,
                        const wm_upstream_t *up, const wm_frag_cfg_t *frag,
                        char out_ips[][64], size_t max_ips, size_t *out_count);

/* Endpoint RTT & SPKI pin prober */
typedef struct {
    char     ip[64];
    char     sni[128];
    uint16_t port;
    uint32_t rtt_ms;
    bool     ok;
    bool     pin_matched;
} wm_probe_res_t;

size_t         wm_prober_seeds(const char **out_ips, size_t max_count);
size_t         wm_prober_ports(uint16_t *out_ports, size_t max_count);
wm_probe_res_t wm_prober_one(const char *ip, uint16_t port, const char *sni,
                             bool check_pins, bool insecure, int timeout_ms,
                             const wm_frag_cfg_t *frag);
wm_error_t     wm_prober_fastest(const char *const *ips, size_t ip_count, uint16_t port,
                                 const char *sni, bool check_pins, bool insecure,
                                 int timeout_ms, const wm_frag_cfg_t *frag,
                                 wm_probe_res_t *best_out);
size_t         wm_prober_scan_masque(uint16_t port, const char *sni,
                                     bool check_pins, bool insecure,
                                     int timeout_ms, const wm_frag_cfg_t *frag,
                                     wm_probe_res_t *out_list, size_t max_out);

#endif /* WARPMUX_NET_H */
