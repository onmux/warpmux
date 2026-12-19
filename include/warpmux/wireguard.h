#ifndef WARPMUX_WIREGUARD_H
#define WARPMUX_WIREGUARD_H

#include "warpmux/core.h"
#include "warpmux/net.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Pure C11 BLAKE2s (RFC 7693) */
void wm_blake2s(uint8_t *out, size_t outlen,
                const void *in, size_t inlen,
                const void *key, size_t keylen);

/* Packet obfuscation (noize) profiles for WireGuard DPI bypass */
typedef struct {
    const char *name;
    const char *i1;
    const char *i2;
    const char *i3;
    const char *i4;
    const char *i5;
    size_t      jc_before_hs;
    size_t      jc_after_i1;
    size_t      jc_after_hs;
    size_t      jmin;
    size_t      jmax;
    int         junk_interval_ms;
    int         handshake_delay_ms;
    bool        enabled;
} wm_noize_cfg_t;

wm_noize_cfg_t wm_noize_from_profile(const char *name);

typedef struct wm_wg wm_wg_t;

typedef struct {
    const char    *peer_ip;
    uint16_t       port;
    const char    *local_ipv4;
    uint8_t        local_private_key[32];
    uint8_t        peer_public_key[32];
    uint8_t        client_id[3];
    bool           use_client_id;
    uint16_t       persistent_keepalive; /* seconds; 0 => default 25s */
    int            timeout_ms;           /* handshake timeout; 0 => 5000ms */
    wm_noize_cfg_t noize;
    void         (*on_packet)(const uint8_t *ip_pkt, size_t len, void *ctx);
    void          *on_packet_ctx;
} wm_wg_cfg_t;

/* Connect and complete Noise_IKpsk2 handshake over UDP */
wm_wg_t   *wm_wg_connect(const wm_wg_cfg_t *cfg, wm_error_t *err_out);
wm_error_t wm_wg_send_ip(wm_wg_t *wg, const uint8_t *ip_pkt, size_t len);
int        wm_wg_pump(wm_wg_t *wg);
void       wm_wg_close(wm_wg_t *wg);

/* Probe Cloudflare WARP WireGuard UDP endpoints using real Noise initiation */
wm_error_t wm_wg_probe_endpoint(const char *ip, uint16_t port,
                                const uint8_t priv[32], const uint8_t peer_pub[32],
                                const uint8_t client_id[3], bool use_client_id,
                                const wm_noize_cfg_t *noize,
                                int timeout_ms, uint32_t *rtt_ms_out);
wm_error_t wm_wg_probe_fastest(const uint8_t priv[32], const uint8_t peer_pub[32],
                               const uint8_t client_id[3], bool use_client_id,
                               const wm_noize_cfg_t *noize,
                               int timeout_ms, wm_probe_res_t *best_out);
wm_error_t wm_wg_probe_fastest_ex(const uint8_t priv[32], const uint8_t peer_pub[32],
                                  const uint8_t client_id[3], bool use_client_id,
                                  const wm_noize_cfg_t *noize,
                                  int timeout_ms, const char *exclude_ip,
                                  uint16_t exclude_port, wm_probe_res_t *best_out);

void wm_wg_peer_cooldown_add(const char *ip, uint16_t port, uint32_t ttl_sec);

/* Low-level Noise_IKpsk2 handshake & transport helpers (exposed for unit tests) */
typedef struct {
    uint8_t  local_priv[32];
    uint8_t  local_pub[32];
    uint8_t  peer_pub[32];
    uint8_t  eph_priv[32];
    uint8_t  eph_pub[32];
    uint8_t  chaining_key[32];
    uint8_t  hash[32];
    uint8_t  send_key[32];
    uint8_t  recv_key[32];
    uint32_t local_index;
    uint32_t remote_index;
    uint64_t send_counter;
    uint64_t recv_counter;
    bool     established;
} wm_wg_noise_t;

wm_error_t wm_wg_noise_init_create(wm_wg_noise_t *st,
                                   const uint8_t local_priv[32],
                                   const uint8_t peer_pub[32],
                                   uint32_t sender_index,
                                   uint8_t out_pkt[148]);

wm_error_t wm_wg_noise_resp_accept(wm_wg_noise_t *resp,
                                   const uint8_t resp_priv[32],
                                   const uint8_t expected_init_pub[32],
                                   uint32_t resp_index,
                                   const uint8_t init_pkt[148],
                                   uint8_t out_pkt[92]);

wm_error_t wm_wg_noise_init_consume(wm_wg_noise_t *st, const uint8_t resp_pkt[92]);

#endif /* WARPMUX_WIREGUARD_H */
