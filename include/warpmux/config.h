#ifndef WARPMUX_CONFIG_H
#define WARPMUX_CONFIG_H

#include "warpmux/core.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Base64 codec */
size_t wm_b64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap);
int    wm_b64_decode(const char *in, uint8_t *out, size_t out_cap, size_t *out_len);

/* Persisted WARP / MASQUE device identity (warpmux.toml) */
typedef struct {
    char    *device_id;
    char    *access_token;
    char    *cert_pem;
    char    *key_pem;
    uint64_t cert_issued_at;
    char    *ipv4;
    char    *ipv6;
    uint8_t  wg_private_key[32];
    uint8_t  wg_peer_public_key[32];
    uint8_t  client_id[3];
    char    *organization;
    char    *gateway_proxy;
    char    *assigned_endpoint;
    bool     refused;
} wm_identity_t;

void       wm_identity_init(wm_identity_t *id);
void       wm_identity_free(wm_identity_t *id);
wm_error_t wm_config_load(const char *path, wm_identity_t *out_id, bool *out_found);
wm_error_t wm_config_save(const char *path, const wm_identity_t *id);

/* Last known working peer ring cache (cap = 8) */
#define WM_LASTCONN_CAP 8
#define WM_CARRIER_H3   "masque-h3"
#define WM_CARRIER_H2   "masque-h2"
#define WM_CARRIER_WG   "wireguard"

typedef struct {
    char   peer[128];
    char   profile[64];
    char   carrier[32];
    char   recent[WM_LASTCONN_CAP][128];
    size_t recent_count;
    char   sni[256];
    char   opener[32];
} wm_lastconn_t;

bool   wm_lastconn_load(const char *path, wm_lastconn_t *out);
bool   wm_lastconn_save(const char *path, const char *peer, const char *profile,
                        const char *carrier, const char *sni, const char *opener);
size_t wm_lastconn_peers(const wm_lastconn_t *lc, const char *carrier,
                         char out_peers[][128], size_t max_peers);

#endif /* WARPMUX_CONFIG_H */
