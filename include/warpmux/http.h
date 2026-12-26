#ifndef WARPMUX_HTTP_H
#define WARPMUX_HTTP_H

#include "warpmux/config.h"
#include "warpmux/core.h"
#include "warpmux/net.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char          *method;
    const char          *connect_host;
    uint16_t             port;
    const char          *host_header;
    const char          *sni;
    const char          *path;
    const char          *extra_headers;
    const uint8_t       *body;
    size_t               body_len;
    bool                 insecure;
    int                  timeout_ms;
    const wm_upstream_t *upstream;
    wm_frag_cfg_t        frag;
} wm_http_req_t;

typedef struct {
    int      status;
    char    *location;
    uint8_t *body;
    size_t   body_len;
} wm_http_resp_t;

wm_error_t wm_http_request(const wm_http_req_t *req, wm_http_resp_t *resp_out);
void       wm_http_resp_free(wm_http_resp_t *resp);

/* Cloudflare WARP device registration */
wm_error_t wm_api_register_warp(bool masque, const char *connect_ip, bool insecure,
                                const wm_upstream_t *up, const wm_frag_cfg_t *frag,
                                wm_identity_t *out_id);
wm_error_t wm_api_register_warp_jwt(bool masque, const char *connect_ip, bool insecure,
                                    const char *cf_access_jwt,
                                    const wm_upstream_t *up, const wm_frag_cfg_t *frag,
                                    wm_identity_t *out_id);
bool       wm_zt_extract_token(const char *input, char *out, size_t cap);
wm_error_t wm_zt_fetch_jwt_service_token(const char *team,
                                         const char *client_id,
                                         const char *client_secret,
                                         bool insecure,
                                         const wm_upstream_t *up,
                                         const wm_frag_cfg_t *frag,
                                         char *jwt_out, size_t jwt_cap);
wm_error_t wm_api_ensure_masque_cert(wm_identity_t *id, const char *cfg_path,
                                     const char *connect_ip, bool insecure,
                                     const wm_upstream_t *up, const wm_frag_cfg_t *frag);
wm_error_t wm_api_parse_reg_json(const char *json, bool masque,
                                 const char *wg_priv_b64,
                                 const uint8_t *masque_priv_der, size_t masque_priv_len,
                                 wm_identity_t *out_id);

/* Exit location trace check via /cdn-cgi/trace */
typedef struct {
    char ip[64];
    char loc[16];
    char colo[16];
    char warp[16];
} wm_trace_t;

wm_error_t wm_exitloc_fetch(const char *connect_ip, uint16_t port, bool insecure,
                            const wm_upstream_t *up, const wm_frag_cfg_t *frag,
                            wm_trace_t *out);
bool       wm_exitloc_matches(const char *spec, const char *loc);

#endif /* WARPMUX_HTTP_H */
