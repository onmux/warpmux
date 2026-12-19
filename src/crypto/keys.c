#include "warpmux/crypto.h"
#include "warpmux/config.h"

#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#ifdef OPENSSL_IS_BORINGSSL
#include <openssl/aead.h>
#endif

#include <string.h>

wm_error_t wm_rand_bytes(uint8_t *out, size_t len) {
    if (out == NULL || len == 0) return wm_errf(WM_ERR_TLS, "invalid buffer for random bytes");
#ifdef OPENSSL_IS_BORINGSSL
    if (RAND_bytes(out, len) != 1) return wm_errf(WM_ERR_TLS, "RAND_bytes failed");
#else
    if (RAND_bytes(out, (int)len) != 1) return wm_errf(WM_ERR_TLS, "RAND_bytes failed");
#endif
    return wm_err_ok();
}

wm_error_t wm_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    if (out == NULL || (data == NULL && len > 0)) {
        return wm_errf(WM_ERR_TLS, "invalid input for sha256");
    }
    unsigned int out_len = 0;
    if (EVP_Digest(data, len, out, &out_len, EVP_sha256(), NULL) != 1 || out_len != 32) {
        return wm_errf(WM_ERR_TLS, "EVP_Digest(SHA-256) failed");
    }
    return wm_err_ok();
}

wm_error_t wm_x25519_keygen(uint8_t priv[32], uint8_t pub[32], char priv_b64[48], char pub_b64[48]) {
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    if (pctx == NULL) return wm_errf(WM_ERR_TLS, "EVP_PKEY_CTX_new_id(X25519) failed");

    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_keygen_init(pctx) != 1 || EVP_PKEY_keygen(pctx, &pkey) != 1 || pkey == NULL) {
        EVP_PKEY_CTX_free(pctx);
        return wm_errf(WM_ERR_TLS, "X25519 keygen failed");
    }
    EVP_PKEY_CTX_free(pctx);

    uint8_t raw_priv[32], raw_pub[32];
    size_t plen = sizeof(raw_priv), ulen = sizeof(raw_pub);
    if (EVP_PKEY_get_raw_private_key(pkey, raw_priv, &plen) != 1 || plen != 32 ||
        EVP_PKEY_get_raw_public_key(pkey, raw_pub, &ulen) != 1 || ulen != 32) {
        EVP_PKEY_free(pkey);
        return wm_errf(WM_ERR_TLS, "failed to extract raw X25519 keys");
    }
    EVP_PKEY_free(pkey);

    if (priv) memcpy(priv, raw_priv, 32);
    if (pub)  memcpy(pub, raw_pub, 32);
    if (priv_b64) wm_b64_encode(raw_priv, 32, priv_b64, 48);
    if (pub_b64)  wm_b64_encode(raw_pub, 32, pub_b64, 48);
    memset(raw_priv, 0, sizeof(raw_priv));
    return wm_err_ok();
}

wm_error_t wm_x25519_pub_from_priv(const uint8_t priv[32], uint8_t pub[32]) {
    if (priv == NULL || pub == NULL) {
        return wm_errf(WM_ERR_TLS, "invalid X25519 key pointers");
    }
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv, 32);
    if (pkey == NULL) {
        return wm_errf(WM_ERR_TLS, "EVP_PKEY_new_raw_private_key(X25519) failed");
    }
    size_t ulen = 32;
    int ok = (EVP_PKEY_get_raw_public_key(pkey, pub, &ulen) == 1 && ulen == 32);
    EVP_PKEY_free(pkey);
    if (!ok) {
        return wm_errf(WM_ERR_TLS, "EVP_PKEY_get_raw_public_key(X25519) failed");
    }
    return wm_err_ok();
}

wm_error_t wm_x25519_dh(const uint8_t priv[32], const uint8_t pub[32], uint8_t out[32]) {
    if (priv == NULL || pub == NULL || out == NULL) {
        return wm_errf(WM_ERR_TLS, "invalid X25519 DH pointers");
    }
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv, 32);
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, pub, 32);
    if (pkey == NULL || peer == NULL) {
        if (pkey) EVP_PKEY_free(pkey);
        if (peer) EVP_PKEY_free(peer);
        return wm_errf(WM_ERR_TLS, "failed to load X25519 keys for DH");
    }
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, NULL);
    if (ctx == NULL) {
        EVP_PKEY_free(pkey);
        EVP_PKEY_free(peer);
        return wm_errf(WM_ERR_TLS, "EVP_PKEY_CTX_new failed");
    }
    size_t out_len = 32;
    bool ok = (EVP_PKEY_derive_init(ctx) == 1 &&
               EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
               EVP_PKEY_derive(ctx, out, &out_len) == 1 &&
               out_len == 32);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(peer);
    if (!ok) {
        return wm_errf(WM_ERR_TLS, "X25519 derive failed");
    }
    uint8_t acc = 0;
    for (size_t i = 0; i < 32; i++) acc |= out[i];
    if (acc == 0) {
        return wm_errf(WM_ERR_TLS, "X25519 shared secret is all-zero");
    }
    return wm_err_ok();
}

static void wg_build_nonce(uint64_t counter, uint8_t nonce[12]) {
    nonce[0] = 0; nonce[1] = 0; nonce[2] = 0; nonce[3] = 0;
    for (int i = 0; i < 8; i++) {
        nonce[4 + i] = (uint8_t)((counter >> (i * 8)) & 0xffu);
    }
}

wm_error_t wm_chacha20_poly1305_seal(const uint8_t key[32], uint64_t counter,
                                     const uint8_t *ad, size_t ad_len,
                                     const uint8_t *pt, size_t pt_len,
                                     uint8_t *ct_out, size_t *ct_len_out) {
    if (key == NULL || ct_out == NULL || (pt == NULL && pt_len > 0) || (ad == NULL && ad_len > 0)) {
        return wm_errf(WM_ERR_TLS, "invalid ChaCha20-Poly1305 seal arguments");
    }
    uint8_t nonce[12];
    wg_build_nonce(counter, nonce);

#ifdef OPENSSL_IS_BORINGSSL
    EVP_AEAD_CTX *ctx = EVP_AEAD_CTX_new(EVP_aead_chacha20_poly1305(), key, 32, 16);
    if (ctx == NULL) {
        return wm_errf(WM_ERR_TLS, "EVP_AEAD_CTX_new failed");
    }
    size_t out_len = 0;
    int ok = EVP_AEAD_CTX_seal(ctx, ct_out, &out_len, pt_len + 16,
                               nonce, 12, pt ? pt : (const uint8_t *)"", pt_len,
                               ad ? ad : (const uint8_t *)"", ad_len);
    EVP_AEAD_CTX_free(ctx);
    if (ok != 1) {
        return wm_errf(WM_ERR_TLS, "EVP_AEAD_CTX_seal failed");
    }
    if (ct_len_out) *ct_len_out = out_len;
    return wm_err_ok();
#else
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        return wm_errf(WM_ERR_TLS, "EVP_CIPHER_CTX_new failed");
    }
    int len = 0, total = 0;
    bool ok = (EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL) == 1 &&
               EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1 &&
               EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) == 1);
    if (ok && ad_len > 0) {
        ok = (EVP_EncryptUpdate(ctx, NULL, &len, ad, (int)ad_len) == 1);
    }
    if (ok && pt_len > 0) {
        ok = (EVP_EncryptUpdate(ctx, ct_out, &len, pt, (int)pt_len) == 1);
        if (ok) total += len;
    }
    if (ok) {
        ok = (EVP_EncryptFinal_ex(ctx, ct_out + total, &len) == 1);
        if (ok) total += len;
    }
    if (ok) {
        ok = (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, ct_out + total) == 1);
        if (ok) total += 16;
    }
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        return wm_errf(WM_ERR_TLS, "ChaCha20-Poly1305 encrypt failed");
    }
    if (ct_len_out) *ct_len_out = (size_t)total;
    return wm_err_ok();
#endif
}

wm_error_t wm_chacha20_poly1305_open(const uint8_t key[32], uint64_t counter,
                                     const uint8_t *ad, size_t ad_len,
                                     const uint8_t *ct, size_t ct_len,
                                     uint8_t *pt_out, size_t *pt_len_out) {
    if (key == NULL || ct == NULL || ct_len < 16 || (ad == NULL && ad_len > 0)) {
        return wm_errf(WM_ERR_TLS, "invalid ChaCha20-Poly1305 open arguments");
    }
    size_t body_len = ct_len - 16;
    if (body_len > 0 && pt_out == NULL) {
        return wm_errf(WM_ERR_TLS, "null plaintext output buffer");
    }
    uint8_t nonce[12];
    wg_build_nonce(counter, nonce);

#ifdef OPENSSL_IS_BORINGSSL
    EVP_AEAD_CTX *ctx = EVP_AEAD_CTX_new(EVP_aead_chacha20_poly1305(), key, 32, 16);
    if (ctx == NULL) {
        return wm_errf(WM_ERR_TLS, "EVP_AEAD_CTX_new failed");
    }
    size_t out_len = 0;
    uint8_t dummy = 0;
    int ok = EVP_AEAD_CTX_open(ctx, pt_out ? pt_out : &dummy, &out_len,
                               body_len > 0 ? body_len : 1,
                               nonce, 12, ct, ct_len,
                               ad ? ad : (const uint8_t *)"", ad_len);
    EVP_AEAD_CTX_free(ctx);
    if (ok != 1) {
        return wm_errf(WM_ERR_TLS, "ChaCha20-Poly1305 auth failed");
    }
    if (pt_len_out) *pt_len_out = out_len;
    return wm_err_ok();
#else
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        return wm_errf(WM_ERR_TLS, "EVP_CIPHER_CTX_new failed");
    }
    int len = 0, total = 0;
    uint8_t dummy = 0;
    bool ok = (EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL) == 1 &&
               EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1 &&
               EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) == 1);
    if (ok && ad_len > 0) {
        ok = (EVP_DecryptUpdate(ctx, NULL, &len, ad, (int)ad_len) == 1);
    }
    if (ok && body_len > 0) {
        ok = (EVP_DecryptUpdate(ctx, pt_out, &len, ct, (int)body_len) == 1);
        if (ok) total += len;
    }
    if (ok) {
        uint8_t tag[16];
        memcpy(tag, ct + body_len, 16);
        ok = (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1);
    }
    if (ok) {
        ok = (EVP_DecryptFinal_ex(ctx, pt_out ? (pt_out + total) : &dummy, &len) == 1);
        if (ok) total += len;
    }
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        return wm_errf(WM_ERR_TLS, "ChaCha20-Poly1305 auth failed");
    }
    if (pt_len_out) *pt_len_out = (size_t)total;
    return wm_err_ok();
#endif
}

wm_error_t wm_p256_keygen(uint8_t *der_priv, size_t *der_len, size_t der_cap,
                          char *spki_b64, size_t spki_cap) {
    if (!der_priv || !der_len || !spki_b64) {
        return wm_errf(WM_ERR_TLS, "invalid output pointers for ECDSA P-256");
    }
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (pctx == NULL) return wm_errf(WM_ERR_TLS, "EVP_PKEY_CTX_new_id(EC) failed");

    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_keygen_init(pctx) != 1 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) != 1 ||
        EVP_PKEY_keygen(pctx, &pkey) != 1 || pkey == NULL) {
        EVP_PKEY_CTX_free(pctx);
        return wm_errf(WM_ERR_TLS, "ECDSA P-256 keygen failed");
    }
    EVP_PKEY_CTX_free(pctx);

    int priv_sz = i2d_PrivateKey(pkey, NULL);
    int pub_sz  = i2d_PUBKEY(pkey, NULL);
    if (priv_sz <= 0 || pub_sz <= 0 || (size_t)priv_sz > der_cap || pub_sz > 256) {
        EVP_PKEY_free(pkey);
        return wm_errf(WM_ERR_TLS, "ECDSA P-256 DER size error");
    }

    uint8_t *p = der_priv;
    if (i2d_PrivateKey(pkey, &p) != priv_sz) {
        EVP_PKEY_free(pkey);
        return wm_errf(WM_ERR_TLS, "i2d_PrivateKey failed");
    }
    *der_len = (size_t)priv_sz;

    uint8_t spki[256];
    uint8_t *sp = spki;
    if (i2d_PUBKEY(pkey, &sp) != pub_sz) {
        EVP_PKEY_free(pkey);
        return wm_errf(WM_ERR_TLS, "i2d_PUBKEY failed");
    }
    EVP_PKEY_free(pkey);

    if (wm_b64_encode(spki, (size_t)pub_sz, spki_b64, spki_cap) == 0) {
        return wm_errf(WM_ERR_TLS, "Base64 encode of SPKI failed");
    }
    return wm_err_ok();
}

static char *bio_to_cstr(BIO *bio) {
    BUF_MEM *bptr = NULL;
    BIO_get_mem_ptr(bio, &bptr);
    if (bptr == NULL || bptr->length == 0) return NULL;
    char *s = malloc(bptr->length + 1);
    if (s != NULL) {
        memcpy(s, bptr->data, bptr->length);
        s[bptr->length] = '\0';
    }
    return s;
}

wm_error_t wm_p256_self_signed_cert(const char *key_in, char **cert_pem_out, char **key_pem_out) {
    if (key_in == NULL || key_in[0] == '\0' || cert_pem_out == NULL) {
        return wm_errf(WM_ERR_TLS, "invalid input for self-signed cert");
    }
    *cert_pem_out = NULL;
    if (key_pem_out) *key_pem_out = NULL;

    EVP_PKEY *pkey = NULL;
    if (strstr(key_in, "-----BEGIN ") != NULL) {
        BIO *kb = BIO_new_mem_buf(key_in, (int)strlen(key_in));
        if (kb != NULL) {
            pkey = PEM_read_bio_PrivateKey(kb, NULL, NULL, NULL);
            BIO_free(kb);
        }
    } else {
        uint8_t der[512];
        size_t der_len = 0;
        if (wm_b64_decode(key_in, der, sizeof(der), &der_len) == 0 && der_len > 0) {
            const uint8_t *dp = der;
            pkey = d2i_AutoPrivateKey(NULL, &dp, (long)der_len);
        }
    }
    if (pkey == NULL) {
        return wm_errf(WM_ERR_TLS, "failed to parse P-256 private key");
    }

    X509 *x509 = X509_new();
    if (x509 == NULL) {
        EVP_PKEY_free(pkey);
        return wm_errf(WM_ERR_TLS, "X509_new failed");
    }

    X509_set_version(x509, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x509), 0);
    X509_gmtime_adj(X509_getm_notBefore(x509), 0);
    X509_gmtime_adj(X509_getm_notAfter(x509), 86400L * 365L);
    X509_set_pubkey(x509, pkey);

    if (X509_sign(x509, pkey, EVP_sha256()) <= 0) {
        X509_free(x509);
        EVP_PKEY_free(pkey);
        return wm_errf(WM_ERR_TLS, "X509_sign failed");
    }

    BIO *cbio = BIO_new(BIO_s_mem());
    if (cbio == NULL || PEM_write_bio_X509(cbio, x509) != 1) {
        if (cbio) BIO_free(cbio);
        X509_free(x509);
        EVP_PKEY_free(pkey);
        return wm_errf(WM_ERR_TLS, "PEM_write_bio_X509 failed");
    }
    *cert_pem_out = bio_to_cstr(cbio);
    BIO_free(cbio);

    if (key_pem_out != NULL) {
        BIO *kbio = BIO_new(BIO_s_mem());
        if (kbio != NULL && PEM_write_bio_PKCS8PrivateKey(kbio, pkey, NULL, NULL, 0, NULL, NULL) == 1) {
            *key_pem_out = bio_to_cstr(kbio);
        }
        if (kbio) BIO_free(kbio);
    }

    X509_free(x509);
    EVP_PKEY_free(pkey);
    if (*cert_pem_out == NULL) {
        return wm_errf(WM_ERR_TLS, "failed serializing X509 PEM");
    }
    return wm_err_ok();
}
