#ifndef WARPMUX_CRYPTO_H
#define WARPMUX_CRYPTO_H

#include "warpmux/core.h"
#include "warpmux/net.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

wm_error_t wm_rand_bytes(uint8_t *out, size_t len);
wm_error_t wm_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
wm_error_t wm_x25519_keygen(uint8_t priv[32], uint8_t pub[32], char priv_b64[48], char pub_b64[48]);
wm_error_t wm_x25519_pub_from_priv(const uint8_t priv[32], uint8_t pub[32]);
wm_error_t wm_x25519_dh(const uint8_t priv[32], const uint8_t pub[32], uint8_t out[32]);
wm_error_t wm_chacha20_poly1305_seal(const uint8_t key[32], uint64_t counter,
                                     const uint8_t *ad, size_t ad_len,
                                     const uint8_t *pt, size_t pt_len,
                                     uint8_t *ct_out, size_t *ct_len_out);
wm_error_t wm_chacha20_poly1305_open(const uint8_t key[32], uint64_t counter,
                                     const uint8_t *ad, size_t ad_len,
                                     const uint8_t *ct, size_t ct_len,
                                     uint8_t *pt_out, size_t *pt_len_out);
wm_error_t wm_p256_keygen(uint8_t *der_priv, size_t *der_len, size_t der_cap,
                          char *spki_b64, size_t spki_cap);
wm_error_t wm_p256_self_signed_cert(const char *key_in, char **cert_pem_out, char **key_pem_out);

typedef struct wm_tls_conn wm_tls_conn_t;
typedef struct wm_tls_srv_ctx wm_tls_srv_ctx_t;

typedef struct {
    const char   *sni;
    const char   *alpn;
    const char   *ca_file;
    const char   *client_cert_pem; /* optional PEM certificate for mTLS */
    const char   *client_key_pem;  /* optional PEM/Base64-DER private key for mTLS */
    bool          insecure;
    int           timeout_ms;
    wm_frag_cfg_t frag;
} wm_tls_cfg_t;

wm_tls_conn_t *wm_tls_wrap(wm_sock_t sock, const wm_tls_cfg_t *cfg, bool own_sock, wm_error_t *err_out);
wm_tls_conn_t *wm_tls_dial(const char *host, uint16_t port, const wm_tls_cfg_t *cfg, wm_error_t *err_out);
int            wm_tls_read(wm_tls_conn_t *c, void *buf, size_t len);
int            wm_tls_read_timeout(wm_tls_conn_t *c, void *buf, size_t len, int timeout_ms);
int            wm_tls_write(wm_tls_conn_t *c, const void *buf, size_t len);
int            wm_tls_set_nonblocking(wm_tls_conn_t *c, bool nonblock);
int            wm_tls_wait_read(wm_tls_conn_t *c, int timeout_ms);
int            wm_tls_pending(wm_tls_conn_t *c);
int            wm_tls_read_nb(wm_tls_conn_t *c, void *buf, size_t len);
int            wm_tls_write_nb(wm_tls_conn_t *c, const void *buf, size_t len);
bool           wm_tls_peer_spki(const wm_tls_conn_t *c, uint8_t out[32]);
void           wm_tls_close(wm_tls_conn_t *c);

/* Ephemeral self-signed TLS server context for tests */
wm_tls_srv_ctx_t *wm_tls_srv_ephemeral(const char *cn, wm_error_t *err_out);
wm_tls_conn_t    *wm_tls_srv_accept(wm_tls_srv_ctx_t *sctx, wm_sock_t sock, bool own_sock, wm_error_t *err_out);
void              wm_tls_srv_free(wm_tls_srv_ctx_t *sctx);

#endif /* WARPMUX_CRYPTO_H */
