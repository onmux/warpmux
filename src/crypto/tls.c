#include "warpmux/crypto.h"
#include "warpmux/config.h"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#ifdef X509_NAME
#undef X509_NAME
#endif
#include <openssl/x509.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <fcntl.h>
#include <poll.h>
#endif

#ifdef _WIN32
#include <winsock2.h>
#else
#include <errno.h>
#include <sys/socket.h>
#include <sys/time.h>
#endif

struct wm_tls_conn {
    SSL_CTX   *ctx;
    SSL       *ssl;
    wm_sock_t  sock;
    bool       own_sock;
};

struct wm_tls_srv_ctx {
    SSL_CTX *ctx;
};

typedef struct {
    wm_sock_t     sock;
    wm_frag_cfg_t frag;
    bool          first_write_done;
} wm_bio_state_t;

static int bio_create(BIO *b) {
    BIO_set_init(b, 1);
    return 1;
}

static int bio_destroy(BIO *b) {
    wm_bio_state_t *st = (wm_bio_state_t *)BIO_get_data(b);
    if (st != NULL) {
        free(st);
        BIO_set_data(b, NULL);
    }
    return 1;
}

static int bio_read(BIO *b, char *out, int outl) {
    if (out == NULL || outl <= 0) return 0;
    wm_bio_state_t *st = (wm_bio_state_t *)BIO_get_data(b);
    if (st == NULL || st->sock == WM_BAD_SOCK) return -1;

    BIO_clear_retry_flags(b);
    int n = recv(st->sock, out, outl, 0);
    if (n > 0) return n;
    if (n == 0) return 0;
#ifdef _WIN32
    int e = WSAGetLastError();
    if (e == WSAEWOULDBLOCK || e == WSAEINTR) BIO_set_retry_read(b);
#else
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) BIO_set_retry_read(b);
#endif
    return -1;
}

static int bio_write(BIO *b, const char *in, int inl) {
    if (in == NULL || inl <= 0) return 0;
    wm_bio_state_t *st = (wm_bio_state_t *)BIO_get_data(b);
    if (st == NULL || st->sock == WM_BAD_SOCK) return -1;

    BIO_clear_retry_flags(b);
    if (!st->first_write_done && st->frag.enabled) {
        st->first_write_done = true;
        if (wm_frag_send(st->sock, (const uint8_t *)in, (size_t)inl, &st->frag) == 0) {
            return inl;
        }
        return -1;
    }
    st->first_write_done = true;

    int n = send(st->sock, in, inl, 0);
    if (n > 0) return n;
#ifdef _WIN32
    int e = WSAGetLastError();
    if (e == WSAEWOULDBLOCK || e == WSAEINTR) BIO_set_retry_write(b);
#else
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) BIO_set_retry_write(b);
#endif
    return -1;
}

static long bio_ctrl(BIO *b, int cmd, long num, void *ptr) {
    (void)b; (void)num; (void)ptr;
    if (cmd == BIO_CTRL_FLUSH) return 1;
    return 0;
}

static BIO_METHOD *bio_method(void) {
    static BIO_METHOD *meth = NULL;
    if (meth == NULL) {
        meth = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "wm_frag_sock");
        if (meth != NULL) {
            BIO_meth_set_write(meth, bio_write);
            BIO_meth_set_read(meth, bio_read);
            BIO_meth_set_ctrl(meth, bio_ctrl);
            BIO_meth_set_create(meth, bio_create);
            BIO_meth_set_destroy(meth, bio_destroy);
        }
    }
    return meth;
}

static void fmt_ssl_err(char *buf, size_t cap) {
    unsigned long e = ERR_get_error();
    if (e == 0) snprintf(buf, cap, "TLS error");
    else ERR_error_string_n(e, buf, cap);
}

static void set_sock_timeout(wm_sock_t sock, int timeout_ms) {
    if (timeout_ms <= 0) return;
#ifdef _WIN32
    DWORD tv = (DWORD)timeout_ms;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
#else
    struct timeval tv;
    tv.tv_sec  = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

static bool load_mtls_credentials(SSL_CTX *ctx, const char *cert_str, const char *key_str) {
    if (cert_str == NULL || cert_str[0] == '\0' || key_str == NULL || key_str[0] == '\0') {
        return true;
    }

    X509 *cert = NULL;
    if (strstr(cert_str, "-----BEGIN") != NULL) {
        BIO *cbio = BIO_new_mem_buf(cert_str, (int)strlen(cert_str));
        if (cbio != NULL) {
            cert = PEM_read_bio_X509(cbio, NULL, NULL, NULL);
            BIO_free(cbio);
        }
    } else {
        uint8_t der[4096];
        size_t dlen = 0;
        if (wm_b64_decode(cert_str, der, sizeof(der), &dlen) == 0 && dlen > 0) {
            const uint8_t *p = der;
            cert = d2i_X509(NULL, &p, (long)dlen);
        }
    }
    if (cert == NULL) return false;

    EVP_PKEY *pkey = NULL;
    if (strstr(key_str, "-----BEGIN") != NULL) {
        BIO *kbio = BIO_new_mem_buf(key_str, (int)strlen(key_str));
        if (kbio != NULL) {
            pkey = PEM_read_bio_PrivateKey(kbio, NULL, NULL, NULL);
            BIO_free(kbio);
        }
    } else {
        uint8_t der[1024];
        size_t dlen = 0;
        if (wm_b64_decode(key_str, der, sizeof(der), &dlen) == 0 && dlen > 0) {
            const uint8_t *p = der;
            pkey = d2i_AutoPrivateKey(NULL, &p, (long)dlen);
        }
    }
    if (pkey == NULL) {
        X509_free(cert);
        return false;
    }

    bool ok = (SSL_CTX_use_certificate(ctx, cert) == 1) && (SSL_CTX_use_PrivateKey(ctx, pkey) == 1);
    X509_free(cert);
    EVP_PKEY_free(pkey);
    return ok;
}

wm_tls_conn_t *wm_tls_wrap(wm_sock_t sock, const wm_tls_cfg_t *cfg, bool own_sock, wm_error_t *err_out) {
    if (sock == WM_BAD_SOCK) {
        if (err_out) *err_out = wm_errf(WM_ERR_TLS, "invalid socket");
        return NULL;
    }
    wm_tls_cfg_t def_cfg = { .timeout_ms = 10000 };
    if (cfg == NULL) cfg = &def_cfg;

    set_sock_timeout(sock, cfg->timeout_ms > 0 ? cfg->timeout_ms : 10000);

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) {
        if (err_out) *err_out = wm_errf(WM_ERR_TLS, "SSL_CTX_new failed");
        if (own_sock) wm_sock_close(sock);
        return NULL;
    }

    SSL_CTX_set_mode(ctx, SSL_MODE_AUTO_RETRY);
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    /* Keep ClientHello single-packet (~380-400B) without hybrid PQ key shares */
    SSL_CTX_set1_groups_list(ctx, "P-256:X25519:P-384");
#ifdef OPENSSL_IS_BORINGSSL
    SSL_CTX_set_strict_cipher_list(ctx, "ALL:!aPSK:!ECDSA+SHA1:!3DES");
    SSL_CTX_set_grease_enabled(ctx, 1);
    SSL_CTX_set_permute_extensions(ctx, 1);
    SSL_CTX_enable_signed_cert_timestamps(ctx);
    SSL_CTX_enable_ocsp_stapling(ctx);
#endif

    if (cfg->insecure) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        if (cfg->ca_file && cfg->ca_file[0]) SSL_CTX_load_verify_locations(ctx, cfg->ca_file, NULL);
        else SSL_CTX_set_default_verify_paths(ctx);
    }

    if (!load_mtls_credentials(ctx, cfg->client_cert_pem, cfg->client_key_pem)) {
        SSL_CTX_free(ctx);
        if (err_out) *err_out = wm_errf(WM_ERR_TLS, "failed loading client mTLS cert/key");
        if (own_sock) wm_sock_close(sock);
        return NULL;
    }

    SSL *ssl = SSL_new(ctx);
    if (ssl == NULL) {
        SSL_CTX_free(ctx);
        if (err_out) *err_out = wm_errf(WM_ERR_TLS, "SSL_new failed");
        if (own_sock) wm_sock_close(sock);
        return NULL;
    }

    if (cfg->sni && cfg->sni[0]) SSL_set_tlsext_host_name(ssl, cfg->sni);
    if (cfg->alpn && cfg->alpn[0]) {
        if (strcmp(cfg->alpn, "h2") == 0) {
            static const uint8_t alpn_h2[] = "\x02h2\x08http/1.1";
            SSL_set_alpn_protos(ssl, alpn_h2, (unsigned int)(sizeof(alpn_h2) - 1));
        } else {
            size_t alen = strlen(cfg->alpn);
            if (alen < 255) {
                uint8_t wire[256];
                wire[0] = (uint8_t)alen;
                memcpy(wire + 1, cfg->alpn, alen);
                SSL_set_alpn_protos(ssl, wire, (unsigned int)(alen + 1));
            }
        }
    }

    BIO *bio = BIO_new(bio_method());
    wm_bio_state_t *bst = calloc(1, sizeof(wm_bio_state_t));
    if (!bio || !bst) {
        if (bio) BIO_free(bio);
        free(bst);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        if (own_sock) wm_sock_close(sock);
        return NULL;
    }
    bst->sock = sock;
    bst->frag = cfg->frag;
    BIO_set_data(bio, bst);
    SSL_set_bio(ssl, bio, bio);

    if (SSL_connect(ssl) != 1) {
        char msg[256];
        fmt_ssl_err(msg, sizeof(msg));
        if (err_out) *err_out = wm_errf(WM_ERR_TLS, "TLS handshake failed: %s", msg);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        if (own_sock) wm_sock_close(sock);
        return NULL;
    }

    wm_tls_conn_t *c = calloc(1, sizeof(wm_tls_conn_t));
    if (c == NULL) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        if (own_sock) wm_sock_close(sock);
        return NULL;
    }
    c->ctx      = ctx;
    c->ssl      = ssl;
    c->sock     = sock;
    c->own_sock = own_sock;
    if (err_out) *err_out = wm_err_ok();
    return c;
}

wm_tls_conn_t *wm_tls_dial(const char *host, uint16_t port, const wm_tls_cfg_t *cfg, wm_error_t *err_out) {
    int timeout_ms = (cfg && cfg->timeout_ms > 0) ? cfg->timeout_ms : 10000;
    wm_sock_t sock = wm_tcp_connect(host, port, timeout_ms, err_out);
    if (sock == WM_BAD_SOCK) return NULL;
    wm_tls_cfg_t local = cfg ? *cfg : (wm_tls_cfg_t){ .timeout_ms = timeout_ms };
    if (local.sni == NULL) local.sni = host;
    return wm_tls_wrap(sock, &local, true, err_out);
}

int wm_tls_read(wm_tls_conn_t *c, void *buf, size_t len) {
    return (c && c->ssl) ? SSL_read(c->ssl, buf, (int)len) : -1;
}

int wm_tls_read_timeout(wm_tls_conn_t *c, void *buf, size_t len, int timeout_ms) {
    if (!c || !c->ssl) return -1;
    if (SSL_pending(c->ssl) > 0 || timeout_ms < 0) {
        return SSL_read(c->ssl, buf, (int)len);
    }
#ifdef _WIN32
    WSAPOLLFD pfd = { .fd = c->sock, .events = POLLIN, .revents = 0 };
    int rc = WSAPoll(&pfd, 1, timeout_ms);
#else
    struct pollfd pfd = { .fd = c->sock, .events = POLLIN, .revents = 0 };
    int rc = poll(&pfd, 1, timeout_ms);
#endif
    if (rc == 0) return -2;
    if (rc < 0) return -1;
    return SSL_read(c->ssl, buf, (int)len);
}

int wm_tls_write(wm_tls_conn_t *c, const void *buf, size_t len) {
    return (c && c->ssl) ? SSL_write(c->ssl, buf, (int)len) : -1;
}

int wm_tls_set_nonblocking(wm_tls_conn_t *c, bool nonblock) {
    if (!c || c->sock == WM_BAD_SOCK) return -1;
    if (nonblock && c->ssl) {
        SSL_set_mode(c->ssl, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    }
#ifdef _WIN32
    u_long mode = nonblock ? 1UL : 0UL;
    return ioctlsocket(c->sock, FIONBIO, &mode) == 0 ? 0 : -1;
#else
    int flags = fcntl(c->sock, F_GETFL, 0);
    if (flags < 0) return -1;
    if (nonblock) flags |= O_NONBLOCK;
    else flags &= ~O_NONBLOCK;
    return fcntl(c->sock, F_SETFL, flags) == 0 ? 0 : -1;
#endif
}

int wm_tls_wait_read(wm_tls_conn_t *c, int timeout_ms) {
    if (!c || c->sock == WM_BAD_SOCK) return -1;
#ifdef _WIN32
    WSAPOLLFD pfd = { .fd = c->sock, .events = POLLIN, .revents = 0 };
    int rc = WSAPoll(&pfd, 1, timeout_ms);
#else
    struct pollfd pfd = { .fd = c->sock, .events = POLLIN, .revents = 0 };
    int rc = poll(&pfd, 1, timeout_ms);
#endif
    if (rc == 0) return 0;
    if (rc < 0) return -1;
    return 1;
}

int wm_tls_pending(wm_tls_conn_t *c) {
    return (c && c->ssl) ? SSL_pending(c->ssl) : 0;
}

int wm_tls_read_nb(wm_tls_conn_t *c, void *buf, size_t len) {
    if (!c || !c->ssl) return -1;
    int r = SSL_read(c->ssl, buf, (int)len);
    if (r > 0) return r;
    int ssl_err = SSL_get_error(c->ssl, r);
    if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
        return -2;
    }
    char msg[256] = {0};
    if (ssl_err == SSL_ERROR_SSL) {
        fmt_ssl_err(msg, sizeof(msg));
    }
    WM_LOGW("tls", "SSL_read failed r=%d ssl_err=%d %s", r, ssl_err, msg);
    return -1;
}

int wm_tls_write_nb(wm_tls_conn_t *c, const void *buf, size_t len) {
    if (!c || !c->ssl) return -1;
    int w = SSL_write(c->ssl, buf, (int)len);
    if (w > 0) return w;
    int ssl_err = SSL_get_error(c->ssl, w);
    if (ssl_err == SSL_ERROR_WANT_WRITE || ssl_err == SSL_ERROR_WANT_READ) {
        return -2;
    }
    return -1;
}

bool wm_tls_peer_spki(const wm_tls_conn_t *c, uint8_t out[32]) {
    if (!c || !c->ssl || !out) return false;
    X509 *cert = SSL_get_peer_certificate(c->ssl);
    if (!cert) return false;
    int der_len = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(cert), NULL);
    if (der_len <= 0 || der_len > 4096) { X509_free(cert); return false; }
    uint8_t *der = malloc((size_t)der_len);
    if (!der) { X509_free(cert); return false; }
    uint8_t *p = der;
    i2d_X509_PUBKEY(X509_get_X509_PUBKEY(cert), &p);
    X509_free(cert);
    unsigned int md_len = 0;
    int ok = EVP_Digest(der, (size_t)der_len, out, &md_len, EVP_sha256(), NULL);
    free(der);
    return ok == 1 && md_len == 32;
}

void wm_tls_close(wm_tls_conn_t *c) {
    if (!c) return;
    if (c->ssl) { SSL_shutdown(c->ssl); SSL_free(c->ssl); }
    if (c->ctx) SSL_CTX_free(c->ctx);
    if (c->own_sock && c->sock != WM_BAD_SOCK) wm_sock_close(c->sock);
    free(c);
}

wm_tls_srv_ctx_t *wm_tls_srv_ephemeral(const char *cn, wm_error_t *err_out) {
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    EVP_PKEY *pkey = NULL;
    if (!pctx || EVP_PKEY_keygen_init(pctx) != 1 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) != 1 ||
        EVP_PKEY_keygen(pctx, &pkey) != 1) {
        if (pctx) EVP_PKEY_CTX_free(pctx);
        if (err_out) *err_out = wm_errf(WM_ERR_TLS, "ephemeral keygen failed");
        return NULL;
    }
    EVP_PKEY_CTX_free(pctx);

    X509 *x509 = X509_new();
    if (!x509) { EVP_PKEY_free(pkey); return NULL; }
    X509_set_version(x509, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
    X509_gmtime_adj(X509_get_notBefore(x509), 0);
    X509_gmtime_adj(X509_get_notAfter(x509), 86400L * 30L);
    X509_set_pubkey(x509, pkey);
    X509_NAME *name = X509_NAME_new();
    if (!name) {
        X509_free(x509); EVP_PKEY_free(pkey);
        return NULL;
    }
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               (const unsigned char *)(cn ? cn : "localhost"), -1, -1, 0);
    X509_set_subject_name(x509, name);
    X509_set_issuer_name(x509, name);
    X509_NAME_free(name);
    if (X509_sign(x509, pkey, EVP_sha256()) == 0) {
        X509_free(x509); EVP_PKEY_free(pkey);
        return NULL;
    }

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx || SSL_CTX_use_certificate(ctx, x509) != 1 || SSL_CTX_use_PrivateKey(ctx, pkey) != 1) {
        if (ctx) SSL_CTX_free(ctx);
        X509_free(x509); EVP_PKEY_free(pkey);
        return NULL;
    }
    X509_free(x509); EVP_PKEY_free(pkey);

    wm_tls_srv_ctx_t *sctx = calloc(1, sizeof(wm_tls_srv_ctx_t));
    if (!sctx) { SSL_CTX_free(ctx); return NULL; }
    sctx->ctx = ctx;
    if (err_out) *err_out = wm_err_ok();
    return sctx;
}

wm_tls_conn_t *wm_tls_srv_accept(wm_tls_srv_ctx_t *sctx, wm_sock_t sock, bool own_sock, wm_error_t *err_out) {
    if (!sctx || !sctx->ctx || sock == WM_BAD_SOCK) return NULL;
    SSL *ssl = SSL_new(sctx->ctx);
    if (!ssl) return NULL;
    BIO *bio = BIO_new(bio_method());
    wm_bio_state_t *bst = calloc(1, sizeof(wm_bio_state_t));
    if (!bio || !bst) {
        if (bio) BIO_free(bio);
        free(bst);
        SSL_free(ssl);
        return NULL;
    }
    bst->sock = sock;
    BIO_set_data(bio, bst);
    SSL_set_bio(ssl, bio, bio);

    if (SSL_accept(ssl) != 1) {
        char msg[256];
        fmt_ssl_err(msg, sizeof(msg));
        if (err_out) *err_out = wm_errf(WM_ERR_TLS, "SSL_accept failed: %s", msg);
        SSL_free(ssl);
        if (own_sock) wm_sock_close(sock);
        return NULL;
    }

    wm_tls_conn_t *c = calloc(1, sizeof(wm_tls_conn_t));
    if (!c) { SSL_free(ssl); if (own_sock) wm_sock_close(sock); return NULL; }
    c->ssl = ssl; c->sock = sock; c->own_sock = own_sock;
    if (err_out) *err_out = wm_err_ok();
    return c;
}

void wm_tls_srv_free(wm_tls_srv_ctx_t *sctx) {
    if (!sctx) return;
    if (sctx->ctx) SSL_CTX_free(sctx->ctx);
    free(sctx);
}
