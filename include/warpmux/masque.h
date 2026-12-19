#ifndef WARPMUX_MASQUE_H
#define WARPMUX_MASQUE_H

#include "warpmux/core.h"
#include "warpmux/net.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* RFC 9297 / RFC 9484 HTTP Capsule types */
#define WM_CAPSULE_DATAGRAM       0x00ULL
#define WM_CAPSULE_ADDRESS_ASSIGN 0x01ULL
#define WM_CAPSULE_ADDRESS_REQ    0x02ULL
#define WM_CAPSULE_ROUTE_ADVERT   0x03ULL

size_t wm_varint_encode(uint64_t val, uint8_t *out, size_t cap);
size_t wm_varint_decode(const uint8_t *buf, size_t len, uint64_t *val_out);
size_t wm_capsule_encode_dgram(const uint8_t *pkt, size_t pkt_len, uint8_t *out, size_t cap);

typedef void (*wm_capsule_cb)(uint64_t type, const uint8_t *payload, size_t len, void *ctx);

typedef struct {
    uint8_t *buf;
    size_t   len;
    size_t   cap;
} wm_capsule_parser_t;

void wm_capsule_parser_init(wm_capsule_parser_t *p);
void wm_capsule_parser_free(wm_capsule_parser_t *p);
bool wm_capsule_parser_feed(wm_capsule_parser_t *p, const uint8_t *data, size_t len,
                            wm_capsule_cb cb, void *ctx);

/* MASQUE HTTP/2 CONNECT-IP session */
typedef void (*wm_masque_pkt_cb)(const uint8_t *ip_pkt, size_t len, void *ctx);

typedef struct {
    const char          *peer_ip;
    uint16_t             port;
    const char          *sni;
    const char          *authority;
    const char          *path;
    const char          *client_cert_pem;
    const char          *client_key_pem;
    bool                 insecure;
    int                  timeout_ms;
    const wm_upstream_t *upstream;
    wm_frag_cfg_t        frag;
    wm_masque_pkt_cb     on_packet;
    void                *on_packet_ctx;
} wm_masque_h2_cfg_t;

typedef struct wm_masque_h2 wm_masque_h2_t;

bool            wm_masque_h2_supported(void);
wm_masque_h2_t *wm_masque_h2_connect(const wm_masque_h2_cfg_t *cfg, wm_error_t *err_out);
wm_error_t      wm_masque_h2_send_ip(wm_masque_h2_t *s, const uint8_t *pkt, size_t len);
int             wm_masque_h2_pump(wm_masque_h2_t *s);
int             wm_masque_h2_status(const wm_masque_h2_t *s);
void            wm_masque_h2_close(wm_masque_h2_t *s);

/* MASQUE HTTP/3 CONNECT-IP session (QUIC + HTTP/3 Datagrams) */
typedef struct {
    const char          *peer_ip;
    uint16_t             port;
    const char          *sni;
    const char          *authority;
    const char          *path;
    const char          *client_cert_pem;
    const char          *client_key_pem;
    bool                 insecure;
    int                  timeout_ms;
    wm_masque_pkt_cb     on_packet;
    void                *on_packet_ctx;
} wm_masque_h3_cfg_t;

typedef struct wm_masque_h3 wm_masque_h3_t;

bool            wm_masque_h3_supported(void);
wm_masque_h3_t *wm_masque_h3_connect(const wm_masque_h3_cfg_t *cfg, wm_error_t *err_out);
wm_error_t      wm_masque_h3_send_ip(wm_masque_h3_t *s, const uint8_t *pkt, size_t len);
int             wm_masque_h3_pump(wm_masque_h3_t *s);
int             wm_masque_h3_status(const wm_masque_h3_t *s);
void            wm_masque_h3_close(wm_masque_h3_t *s);

#endif /* WARPMUX_MASQUE_H */
