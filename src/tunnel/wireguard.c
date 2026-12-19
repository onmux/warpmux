#include "warpmux/wireguard.h"
#include "warpmux/crypto.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

/* ========================================================================= */
/* Pure C11 BLAKE2s (RFC 7693)                                               */
/* ========================================================================= */

typedef struct {
    uint32_t h[8];
    uint32_t t[2];
    uint32_t f[2];
    uint8_t  buf[64];
    size_t   buflen;
    size_t   outlen;
} blake2s_ctx_t;

static const uint32_t B2S_IV[8] = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
};

static const uint8_t B2S_SIGMA[10][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15},
    {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3},
    {11, 8,12, 0, 5, 2,15,13,10,14, 3, 6, 7, 1, 9, 4},
    { 7, 9, 3, 1,13,12,11,14, 2, 6, 5,10, 4, 0,15, 8},
    { 9, 0, 5, 7, 2, 4,10,15,14, 1,11,12, 6, 8, 3,13},
    { 2,12, 6,10, 0,11, 8, 3, 4,13, 7, 5,15,14, 1, 9},
    {12, 5, 1,15,14,13, 4,10, 0, 7, 6, 3, 9, 2, 8,11},
    {13,11, 7,14,12, 1, 3, 9, 5, 0,15, 4, 8, 6, 2,10},
    { 6,15,14, 9,11, 3, 0, 8,12, 2,13, 7, 1, 4,10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5,15,11, 9,14, 3,12,13, 0}
};

static uint32_t load32_le(const uint8_t *p) {
    return ((uint32_t)p[0])       |
           ((uint32_t)p[1] << 8)  |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void store64_le(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)((v >> (i * 8)) & 0xffu);
    }
}

static uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

#define B2S_G(r, i, a, b, c, d) do { \
    a = a + b + m[B2S_SIGMA[r][2*(i)+0]]; \
    d = rotr32(d ^ a, 16); \
    c = c + d; \
    b = rotr32(b ^ c, 12); \
    a = a + b + m[B2S_SIGMA[r][2*(i)+1]]; \
    d = rotr32(d ^ a, 8); \
    c = c + d; \
    b = rotr32(b ^ c, 7); \
} while (0)

static void blake2s_compress(blake2s_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t m[16];
    uint32_t v[16];
    for (size_t i = 0; i < 16; i++) m[i] = load32_le(block + i * 4);
    for (size_t i = 0; i < 8; i++) {
        v[i]     = ctx->h[i];
        v[i + 8] = B2S_IV[i];
    }
    v[12] ^= ctx->t[0];
    v[13] ^= ctx->t[1];
    v[14] ^= ctx->f[0];
    v[15] ^= ctx->f[1];

    for (size_t r = 0; r < 10; r++) {
        B2S_G(r, 0, v[0], v[4], v[ 8], v[12]);
        B2S_G(r, 1, v[1], v[5], v[ 9], v[13]);
        B2S_G(r, 2, v[2], v[6], v[10], v[14]);
        B2S_G(r, 3, v[3], v[7], v[11], v[15]);
        B2S_G(r, 4, v[0], v[5], v[10], v[15]);
        B2S_G(r, 5, v[1], v[6], v[11], v[12]);
        B2S_G(r, 6, v[2], v[7], v[ 8], v[13]);
        B2S_G(r, 7, v[3], v[4], v[ 9], v[14]);
    }
    for (size_t i = 0; i < 8; i++) {
        ctx->h[i] ^= v[i] ^ v[i + 8];
    }
}

static void blake2s_init(blake2s_ctx_t *ctx, size_t outlen, const void *key, size_t keylen) {
    memset(ctx, 0, sizeof(*ctx));
    for (size_t i = 0; i < 8; i++) ctx->h[i] = B2S_IV[i];
    ctx->outlen = outlen;
    ctx->h[0] ^= 0x01010000u ^ ((uint32_t)keylen << 8) ^ (uint32_t)outlen;
    if (keylen > 0 && key != NULL) {
        uint8_t block[64];
        memset(block, 0, sizeof(block));
        memcpy(block, key, keylen);
        ctx->t[0] = 64;
        blake2s_compress(ctx, block);
        memset(block, 0, sizeof(block));
    }
}

static void blake2s_update(blake2s_ctx_t *ctx, const void *in, size_t inlen) {
    const uint8_t *p = (const uint8_t *)in;
    if (inlen == 0) return;
    if (ctx->buflen > 0) {
        size_t fill = 64 - ctx->buflen;
        if (inlen <= fill) {
            memcpy(ctx->buf + ctx->buflen, p, inlen);
            ctx->buflen += inlen;
            return;
        }
        memcpy(ctx->buf + ctx->buflen, p, fill);
        ctx->t[0] += 64;
        if (ctx->t[0] < 64) ctx->t[1]++;
        blake2s_compress(ctx, ctx->buf);
        ctx->buflen = 0;
        p += fill;
        inlen -= fill;
    }
    while (inlen > 64) {
        ctx->t[0] += 64;
        if (ctx->t[0] < 64) ctx->t[1]++;
        blake2s_compress(ctx, p);
        p += 64;
        inlen -= 64;
    }
    memcpy(ctx->buf, p, inlen);
    ctx->buflen = inlen;
}

static void blake2s_final(blake2s_ctx_t *ctx, uint8_t *out) {
    ctx->t[0] += (uint32_t)ctx->buflen;
    if (ctx->t[0] < (uint32_t)ctx->buflen) ctx->t[1]++;
    if (ctx->buflen < 64) {
        memset(ctx->buf + ctx->buflen, 0, 64 - ctx->buflen);
    }
    ctx->f[0] = 0xFFFFFFFFu;
    blake2s_compress(ctx, ctx->buf);
    uint8_t tmp[32];
    for (size_t i = 0; i < 8; i++) store32_le(tmp + i * 4, ctx->h[i]);
    memcpy(out, tmp, ctx->outlen);
}

void wm_blake2s(uint8_t *out, size_t outlen,
                const void *in, size_t inlen,
                const void *key, size_t keylen) {
    blake2s_ctx_t ctx;
    blake2s_init(&ctx, outlen, key, keylen);
    if (in != NULL && inlen > 0) {
        blake2s_update(&ctx, in, inlen);
    }
    blake2s_final(&ctx, out);
}

static void hmac_blake2s(const uint8_t *key, size_t keylen,
                         const uint8_t *data, size_t datalen,
                         uint8_t out[32]) {
    uint8_t k_pad[64];
    uint8_t i_pad[64];
    uint8_t o_pad[64];
    memset(k_pad, 0, sizeof(k_pad));
    if (keylen > 64) {
        wm_blake2s(k_pad, 32, key, keylen, NULL, 0);
    } else if (keylen > 0 && key != NULL) {
        memcpy(k_pad, key, keylen);
    }
    for (size_t i = 0; i < 64; i++) {
        i_pad[i] = k_pad[i] ^ 0x36u;
        o_pad[i] = k_pad[i] ^ 0x5cu;
    }
    blake2s_ctx_t ctx;
    blake2s_init(&ctx, 32, NULL, 0);
    blake2s_update(&ctx, i_pad, 64);
    if (data != NULL && datalen > 0) blake2s_update(&ctx, data, datalen);
    uint8_t inner[32];
    blake2s_final(&ctx, inner);

    blake2s_init(&ctx, 32, NULL, 0);
    blake2s_update(&ctx, o_pad, 64);
    blake2s_update(&ctx, inner, 32);
    blake2s_final(&ctx, out);
}

static void wg_kdf(const uint8_t key[32], const uint8_t *input, size_t input_len,
                   uint8_t *out1, uint8_t *out2, uint8_t *out3) {
    uint8_t prk[32];
    hmac_blake2s(key, 32, input, input_len, prk);

    uint8_t t1[32], buf[33];
    buf[0] = 0x01;
    hmac_blake2s(prk, 32, buf, 1, t1);
    if (out1) memcpy(out1, t1, 32);

    if (out2 || out3) {
        uint8_t t2[32];
        memcpy(buf, t1, 32);
        buf[32] = 0x02;
        hmac_blake2s(prk, 32, buf, 33, t2);
        if (out2) memcpy(out2, t2, 32);
        if (out3) {
            memcpy(buf, t2, 32);
            buf[32] = 0x03;
            hmac_blake2s(prk, 32, buf, 33, out3);
        }
    }
}

static void wg_mix_hash(uint8_t hash[32], const uint8_t *data, size_t len) {
    blake2s_ctx_t ctx;
    blake2s_init(&ctx, 32, NULL, 0);
    blake2s_update(&ctx, hash, 32);
    if (data != NULL && len > 0) blake2s_update(&ctx, data, len);
    blake2s_final(&ctx, hash);
}

static void wg_tai64n_now(uint8_t out[12]) {
    uint64_t sec = 0;
    uint32_t nsec = 0;
#ifdef _WIN32
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    /* Windows epoch 1601-01-01 to Unix epoch 1970-01-01 */
    const uint64_t epoch_diff = 116444736000000000ULL;
    if (t > epoch_diff) t -= epoch_diff;
    sec  = t / 10000000ULL;
    nsec = (uint32_t)((t % 10000000ULL) * 100ULL);
#else
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    sec  = (uint64_t)ts.tv_sec;
    nsec = (uint32_t)ts.tv_nsec;
#endif
    uint64_t tai_sec = sec + 0x400000000000000aULL;
    for (int i = 0; i < 8; i++) {
        out[i] = (uint8_t)((tai_sec >> ((7 - i) * 8)) & 0xffu);
    }
    for (int i = 0; i < 4; i++) {
        out[8 + i] = (uint8_t)((nsec >> ((3 - i) * 8)) & 0xffu);
    }
}

/* ========================================================================= */
/* Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s                                     */
/* ========================================================================= */

static const char WG_CONSTRUCTION[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
static const char WG_IDENTIFIER[]   = "WireGuard v1 zx2c4 Jason@zx2c4.com";
static const char WG_LABEL_MAC1[]   = "mac1----";

static void wg_noise_preamble(uint8_t ck[32], uint8_t h[32]) {
    wm_blake2s(ck, 32, WG_CONSTRUCTION, sizeof(WG_CONSTRUCTION) - 1, NULL, 0);
    memcpy(h, ck, 32);
    wg_mix_hash(h, (const uint8_t *)WG_IDENTIFIER, sizeof(WG_IDENTIFIER) - 1);
}

static void wg_compute_mac1(const uint8_t peer_pub[32], const uint8_t *msg, size_t msg_len,
                            uint8_t mac1[16]) {
    uint8_t key_in[8 + 32];
    memcpy(key_in, WG_LABEL_MAC1, 8);
    memcpy(key_in + 8, peer_pub, 32);
    uint8_t mac_key[32];
    wm_blake2s(mac_key, 32, key_in, sizeof(key_in), NULL, 0);
    wm_blake2s(mac1, 16, msg, msg_len, mac_key, 32);
}

wm_error_t wm_wg_noise_init_create(wm_wg_noise_t *st,
                                   const uint8_t local_priv[32],
                                   const uint8_t peer_pub[32],
                                   uint32_t sender_index,
                                   uint8_t out_pkt[148]) {
    if (!st || !local_priv || !peer_pub || !out_pkt) {
        return wm_errf(WM_ERR_CONFIG, "null argument to wg_noise_init_create");
    }
    uint8_t lpriv_copy[32], ppub_copy[32];
    memcpy(lpriv_copy, local_priv, 32);
    memcpy(ppub_copy, peer_pub, 32);
    memset(st, 0, sizeof(*st));
    memcpy(st->local_priv, lpriv_copy, 32);
    memcpy(st->peer_pub, ppub_copy, 32);
    memset(lpriv_copy, 0, sizeof(lpriv_copy));
    st->local_index = sender_index;

    wm_error_t err = wm_x25519_pub_from_priv(st->local_priv, st->local_pub);
    if (err.code != WM_OK) return err;

    err = wm_x25519_keygen(st->eph_priv, st->eph_pub, NULL, NULL);
    if (err.code != WM_OK) return err;

    wg_noise_preamble(st->chaining_key, st->hash);
    wg_mix_hash(st->hash, st->peer_pub, 32);

    memset(out_pkt, 0, 148);
    out_pkt[0] = 1; /* Handshake Initiation */
    store32_le(out_pkt + 4, sender_index);
    memcpy(out_pkt + 8, st->eph_pub, 32);

    wg_kdf(st->chaining_key, st->eph_pub, 32, st->chaining_key, NULL, NULL);
    wg_mix_hash(st->hash, st->eph_pub, 32);

    uint8_t ss[32], k[32];
    err = wm_x25519_dh(st->eph_priv, st->peer_pub, ss);
    if (err.code != WM_OK) return err;
    wg_kdf(st->chaining_key, ss, 32, st->chaining_key, k, NULL);

    size_t ct_len = 0;
    err = wm_chacha20_poly1305_seal(k, 0, st->hash, 32, st->local_pub, 32,
                                    out_pkt + 40, &ct_len);
    if (err.code != WM_OK) return err;
    wg_mix_hash(st->hash, out_pkt + 40, 48);

    err = wm_x25519_dh(st->local_priv, st->peer_pub, ss);
    if (err.code != WM_OK) return err;
    wg_kdf(st->chaining_key, ss, 32, st->chaining_key, k, NULL);

    uint8_t tai[12];
    wg_tai64n_now(tai);
    err = wm_chacha20_poly1305_seal(k, 0, st->hash, 32, tai, 12,
                                    out_pkt + 88, &ct_len);
    if (err.code != WM_OK) return err;
    wg_mix_hash(st->hash, out_pkt + 88, 28);

    wg_compute_mac1(st->peer_pub, out_pkt, 116, out_pkt + 116);
    memset(out_pkt + 132, 0, 16);
    return wm_err_ok();
}

wm_error_t wm_wg_noise_resp_accept(wm_wg_noise_t *resp,
                                   const uint8_t resp_priv[32],
                                   const uint8_t expected_init_pub[32],
                                   uint32_t resp_index,
                                   const uint8_t init_pkt[148],
                                   uint8_t out_pkt[92]) {
    if (!resp || !resp_priv || !init_pkt || !out_pkt) {
        return wm_errf(WM_ERR_CONFIG, "null argument to wg_noise_resp_accept");
    }
    if (init_pkt[0] != 1) {
        return wm_errf(WM_ERR_TLS, "not a WireGuard initiation packet");
    }
    memset(resp, 0, sizeof(*resp));
    memcpy(resp->local_priv, resp_priv, 32);
    resp->local_index = resp_index;

    wm_error_t err = wm_x25519_pub_from_priv(resp->local_priv, resp->local_pub);
    if (err.code != WM_OK) return err;

    wg_noise_preamble(resp->chaining_key, resp->hash);
    wg_mix_hash(resp->hash, resp->local_pub, 32);

    resp->remote_index = load32_le(init_pkt + 4);
    const uint8_t *init_eph = init_pkt + 8;

    wg_kdf(resp->chaining_key, init_eph, 32, resp->chaining_key, NULL, NULL);
    wg_mix_hash(resp->hash, init_eph, 32);

    uint8_t ss[32], k[32];
    err = wm_x25519_dh(resp->local_priv, init_eph, ss);
    if (err.code != WM_OK) return err;
    wg_kdf(resp->chaining_key, ss, 32, resp->chaining_key, k, NULL);

    size_t pt_len = 0;
    err = wm_chacha20_poly1305_open(k, 0, resp->hash, 32, init_pkt + 40, 48,
                                    resp->peer_pub, &pt_len);
    if (err.code != WM_OK || pt_len != 32) {
        return wm_errf(WM_ERR_TLS, "failed to decrypt initiator static key");
    }
    if (expected_init_pub && memcmp(resp->peer_pub, expected_init_pub, 32) != 0) {
        return wm_errf(WM_ERR_TLS, "initiator static key mismatch");
    }
    wg_mix_hash(resp->hash, init_pkt + 40, 48);

    err = wm_x25519_dh(resp->local_priv, resp->peer_pub, ss);
    if (err.code != WM_OK) return err;
    wg_kdf(resp->chaining_key, ss, 32, resp->chaining_key, k, NULL);

    uint8_t tai[12];
    err = wm_chacha20_poly1305_open(k, 0, resp->hash, 32, init_pkt + 88, 28, tai, &pt_len);
    if (err.code != WM_OK || pt_len != 12) {
        return wm_errf(WM_ERR_TLS, "failed to decrypt initiator timestamp");
    }
    wg_mix_hash(resp->hash, init_pkt + 88, 28);

    /* Build Type 2 Response */
    err = wm_x25519_keygen(resp->eph_priv, resp->eph_pub, NULL, NULL);
    if (err.code != WM_OK) return err;

    memset(out_pkt, 0, 92);
    out_pkt[0] = 2;
    store32_le(out_pkt + 4, resp_index);
    store32_le(out_pkt + 8, resp->remote_index);
    memcpy(out_pkt + 12, resp->eph_pub, 32);

    wg_kdf(resp->chaining_key, resp->eph_pub, 32, resp->chaining_key, NULL, NULL);
    wg_mix_hash(resp->hash, resp->eph_pub, 32);

    err = wm_x25519_dh(resp->eph_priv, init_eph, ss);
    if (err.code != WM_OK) return err;
    wg_kdf(resp->chaining_key, ss, 32, resp->chaining_key, NULL, NULL);

    err = wm_x25519_dh(resp->eph_priv, resp->peer_pub, ss);
    if (err.code != WM_OK) return err;
    wg_kdf(resp->chaining_key, ss, 32, resp->chaining_key, NULL, NULL);

    uint8_t psk[32], tau[32];
    memset(psk, 0, sizeof(psk));
    wg_kdf(resp->chaining_key, psk, 32, resp->chaining_key, tau, k);
    wg_mix_hash(resp->hash, tau, 32);

    size_t ct_len = 0;
    err = wm_chacha20_poly1305_seal(k, 0, resp->hash, 32, NULL, 0, out_pkt + 44, &ct_len);
    if (err.code != WM_OK) return err;
    wg_mix_hash(resp->hash, out_pkt + 44, 16);

    wg_compute_mac1(resp->peer_pub, out_pkt, 60, out_pkt + 60);
    memset(out_pkt + 76, 0, 16);

    /* Responder: recv_key = T1, send_key = T2 */
    wg_kdf(resp->chaining_key, NULL, 0, resp->recv_key, resp->send_key, NULL);
    resp->established = true;
    return wm_err_ok();
}

wm_error_t wm_wg_noise_init_consume(wm_wg_noise_t *st, const uint8_t resp_pkt[92]) {
    if (!st || !resp_pkt) {
        return wm_errf(WM_ERR_CONFIG, "null argument to wg_noise_init_consume");
    }
    if (resp_pkt[0] != 2) {
        return wm_errf(WM_ERR_TLS, "expected WireGuard handshake response (type 2)");
    }
    uint32_t sender = load32_le(resp_pkt + 4);
    uint32_t recver = load32_le(resp_pkt + 8);
    if (recver != st->local_index) {
        return wm_errf(WM_ERR_TLS, "WireGuard response receiver_index mismatch");
    }

    uint8_t ck[32], h[32];
    memcpy(ck, st->chaining_key, 32);
    memcpy(h, st->hash, 32);

    const uint8_t *peer_eph = resp_pkt + 12;
    wg_kdf(ck, peer_eph, 32, ck, NULL, NULL);
    wg_mix_hash(h, peer_eph, 32);

    uint8_t ss[32], k[32], tau[32], psk[32];
    wm_error_t err = wm_x25519_dh(st->eph_priv, peer_eph, ss);
    if (err.code != WM_OK) return err;
    wg_kdf(ck, ss, 32, ck, NULL, NULL);

    err = wm_x25519_dh(st->local_priv, peer_eph, ss);
    if (err.code != WM_OK) return err;
    wg_kdf(ck, ss, 32, ck, NULL, NULL);

    memset(psk, 0, sizeof(psk));
    wg_kdf(ck, psk, 32, ck, tau, k);
    wg_mix_hash(h, tau, 32);

    size_t pt_len = 0;
    err = wm_chacha20_poly1305_open(k, 0, h, 32, resp_pkt + 44, 16, NULL, &pt_len);
    if (err.code != WM_OK) return err;
    wg_mix_hash(h, resp_pkt + 44, 16);

    /* Initiator: send_key = T1, recv_key = T2 */
    wg_kdf(ck, NULL, 0, st->send_key, st->recv_key, NULL);
    st->remote_index = sender;
    st->send_counter = 0;
    st->recv_counter = 0;
    st->established  = true;
    return wm_err_ok();
}

/* ========================================================================= */
/* WARP client_id & UDP helpers                                              */
/* ========================================================================= */

static void inject_client_id(uint8_t *pkt, size_t len, const uint8_t client_id[3], bool enabled) {
    if (!enabled || len < 4) return;
    if (pkt[0] >= 1 && pkt[0] <= 4) {
        pkt[1] = client_id[0];
        pkt[2] = client_id[1];
        pkt[3] = client_id[2];
    }
}

static void strip_client_id(uint8_t *pkt, size_t len) {
    if (len < 4) return;
    if (pkt[0] >= 1 && pkt[0] <= 4) {
        pkt[1] = 0;
        pkt[2] = 0;
        pkt[3] = 0;
    }
}

static uint64_t wg_now_ms(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
#endif
}

static bool wg_would_block(void) {
#ifdef _WIN32
    int e = WSAGetLastError();
    return e == WSAEWOULDBLOCK || e == WSAEINTR;
#else
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
#endif
}

static wm_sock_t wg_udp_connect(const char *ip, uint16_t port, wm_error_t *err_out) {
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    int af = AF_INET;
    int addrlen = 0;

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port   = htons(port);
    if (inet_pton(AF_INET, ip, &sin.sin_addr) == 1) {
        af = AF_INET;
        memcpy(&ss, &sin, sizeof(sin));
        addrlen = (int)sizeof(sin);
    } else {
        struct sockaddr_in6 sin6;
        memset(&sin6, 0, sizeof(sin6));
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port   = htons(port);
        if (inet_pton(AF_INET6, ip, &sin6.sin6_addr) != 1) {
            if (err_out) *err_out = wm_errf(WM_ERR_CONFIG, "invalid peer IP: %s", ip);
            return WM_BAD_SOCK;
        }
        af = AF_INET6;
        memcpy(&ss, &sin6, sizeof(sin6));
        addrlen = (int)sizeof(sin6);
    }

    wm_sock_t s = socket(af, SOCK_DGRAM, IPPROTO_UDP);
    if (s == WM_BAD_SOCK) {
        if (err_out) *err_out = wm_errf(WM_ERR_IO, "UDP socket() failed");
        return WM_BAD_SOCK;
    }
    (void)wm_egress_apply(s);
    if (connect(s, (const struct sockaddr *)&ss, addrlen) != 0) {
        wm_sock_close(s);
        if (err_out) *err_out = wm_errf(WM_ERR_WIREGUARD, "UDP connect(%s:%u) failed", ip, (unsigned)port);
        return WM_BAD_SOCK;
    }
    (void)wm_sock_set_nonblock(s, true);
    if (err_out) *err_out = wm_err_ok();
    return s;
}

static size_t ip_packet_actual_len(const uint8_t *pkt, size_t len) {
    if (len < 1) return 0;
    uint8_t ver = (pkt[0] >> 4) & 0x0fu;
    if (ver == 4 && len >= 20) {
        size_t iplen = ((size_t)pkt[2] << 8) | (size_t)pkt[3];
        if (iplen >= 20 && iplen <= len) return iplen;
    } else if (ver == 6 && len >= 40) {
        size_t iplen = 40 + (((size_t)pkt[4] << 8) | (size_t)pkt[5]);
        if (iplen >= 40 && iplen <= len) return iplen;
    }
    return len;
}


/* ========================================================================= */
/* Packet Obfuscation (noize) for WireGuard DPI Bypass                       */
/* ========================================================================= */

static void wg_sleep_ms(int ms) {
    if (ms <= 0) return;
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
#endif
}

static int ci_eq_str(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        char ca = *a >= 'A' && *a <= 'Z' ? (char)(*a + 32) : *a;
        char cb = *b >= 'A' && *b <= 'Z' ? (char)(*b + 32) : *b;
        if (ca != cb) return 0;
        a++; b++;
    }
    return *a == '\0' && *b == '\0';
}

wm_noize_cfg_t wm_noize_from_profile(const char *name) {
    wm_noize_cfg_t c;
    memset(&c, 0, sizeof(c));
    if (name != NULL && (ci_eq_str(name, "off") || ci_eq_str(name, "none"))) {
        c.name = "off";
        c.enabled = false;
        return c;
    }
    if (name != NULL && ci_eq_str(name, "light")) {
        c.name = "light";
        c.i1 = "<b 0d0a0d0a><t><r 20-32>";
        c.i2 = "<rc 24-48>";
        c.jc_before_hs = 2; c.jc_after_i1 = 1; c.jc_after_hs = 1;
        c.jmin = 48; c.jmax = 190;
        c.junk_interval_ms = 3; c.handshake_delay_ms = 5;
        c.enabled = true;
        return c;
    }
    if (name != NULL && ci_eq_str(name, "firewall")) {
        c.name = "firewall";
        c.i1 = "<b 0d0a0d0a><t><rc 24-44>";
        c.i2 = "<b 504f5354><c><rd 12-24><rc 24-36>";
        c.i3 = "<b 474554><r 30-50>";
        c.jc_before_hs = 3; c.jc_after_i1 = 2; c.jc_after_hs = 2;
        c.jmin = 64; c.jmax = 300;
        c.junk_interval_ms = 2; c.handshake_delay_ms = 10;
        c.enabled = true;
        return c;
    }
    if (name != NULL && ci_eq_str(name, "gfw")) {
        c.name = "gfw";
        c.i1 = "<b 16030100><c><rc 48-72>";
        c.i2 = "<b 0d0a0d0a><t><rd 20-40><rc 36-60>";
        c.i3 = "<b 474554202f20485454502f312e31><rc 40-64>";
        c.i4 = "<b 504f5354><c><r 64-110>";
        c.i5 = "<rd 24-48><rc 32-56>";
        c.jc_before_hs = 5; c.jc_after_i1 = 3; c.jc_after_hs = 4;
        c.jmin = 96; c.jmax = 420;
        c.junk_interval_ms = 1; c.handshake_delay_ms = 16;
        c.enabled = true;
        return c;
    }
    if (name != NULL && (ci_eq_str(name, "aggressive") || ci_eq_str(name, "heavy"))) {
        c.name = "aggressive";
        c.i1 = "<b 0d0a0d0a><t><rc 40-64>";
        c.i2 = "<b 504f5354><t><rd 15-30><rc 30-50>";
        c.i3 = "<b 474554><rc 40-60>";
        c.i4 = "<r 60-100>";
        c.i5 = "<c><rd 20-40>";
        c.jc_before_hs = 4; c.jc_after_i1 = 3; c.jc_after_hs = 3;
        c.jmin = 80; c.jmax = 384;
        c.junk_interval_ms = 1; c.handshake_delay_ms = 12;
        c.enabled = true;
        return c;
    }
    /* Default: balanced */
    c.name = "balanced";
    c.i1 = "<b 0d0a0d0a><t><rc 20-40>";
    c.i2 = "<b 504f5354><rd 10-20><rc 20-30>";
    c.i3 = "<r 30-50>";
    c.jc_before_hs = 3; c.jc_after_i1 = 2; c.jc_after_hs = 1;
    c.jmin = 64; c.jmax = 256;
    c.junk_interval_ms = 2; c.handshake_delay_ms = 8;
    c.enabled = true;
    return c;
}

static uint32_t noize_rand_u32(void) {
    uint32_t v = 0;
    (void)wm_rand_bytes((uint8_t *)&v, sizeof(v));
    return v;
}

static size_t noize_rand_range(size_t lo, size_t hi) {
    if (hi <= lo) return lo;
    return lo + (size_t)(noize_rand_u32() % (uint32_t)(hi - lo + 1));
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t noize_parse_cps(const char *spec, uint8_t *out, size_t cap) {
    static uint32_t cps_counter = 1;
    if (!spec || !out || cap == 0) return 0;
    size_t pos = 0;
    const char *p = spec;

    while (*p) {
        const char *lt = strchr(p, '<');
        if (!lt) break;
        const char *gt = strchr(lt + 1, '>');
        if (!gt) break;

        char tag[16];
        size_t tlen = 0;
        const char *q = lt + 1;
        while (q < gt && *q != ' ' && *q != '\t' && tlen + 1 < sizeof(tag)) {
            tag[tlen++] = *q++;
        }
        tag[tlen] = '\0';
        while (q < gt && (*q == ' ' || *q == '\t')) q++;

        char arg[128];
        size_t alen = (size_t)(gt - q);
        if (alen >= sizeof(arg)) alen = sizeof(arg) - 1;
        memcpy(arg, q, alen);
        arg[alen] = '\0';

        if (strcmp(tag, "b") == 0) {
            const char *h = arg;
            if (h[0] == '0' && (h[1] == 'x' || h[1] == 'X')) h += 2;
            while (h[0] && h[1] && pos < cap) {
                while (*h == ' ') h++;
                if (!h[0] || !h[1]) break;
                int hi = hex_val(h[0]), lo = hex_val(h[1]);
                if (hi < 0 || lo < 0) break;
                out[pos++] = (uint8_t)((hi << 4) | lo);
                h += 2;
            }
        } else if (strcmp(tag, "t") == 0) {
            if (pos + 4 <= cap) {
                uint32_t ts = (uint32_t)time(NULL);
                out[pos++] = (uint8_t)((ts >> 24) & 0xffu);
                out[pos++] = (uint8_t)((ts >> 16) & 0xffu);
                out[pos++] = (uint8_t)((ts >> 8) & 0xffu);
                out[pos++] = (uint8_t)(ts & 0xffu);
            }
        } else if (strcmp(tag, "c") == 0) {
            if (pos + 4 <= cap) {
                uint32_t c = cps_counter++;
                out[pos++] = (uint8_t)((c >> 24) & 0xffu);
                out[pos++] = (uint8_t)((c >> 16) & 0xffu);
                out[pos++] = (uint8_t)((c >> 8) & 0xffu);
                out[pos++] = (uint8_t)(c & 0xffu);
            }
        } else if (strcmp(tag, "r") == 0 || strcmp(tag, "rc") == 0 || strcmp(tag, "rd") == 0) {
            unsigned lo = 0, hi = 0;
            if (sscanf(arg, "%u-%u", &lo, &hi) == 2 && hi >= lo) {
                /* range parsed */
            } else if (sscanf(arg, "%u", &lo) == 1) {
                hi = lo;
            }
            size_t len = noize_rand_range(lo, hi);
            if (pos + len > cap) len = cap - pos;
            if (strcmp(tag, "r") == 0) {
                if (len > 0) (void)wm_rand_bytes(out + pos, len);
                pos += len;
            } else if (strcmp(tag, "rc") == 0) {
                static const char AZ[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
                for (size_t i = 0; i < len; i++) {
                    out[pos++] = (uint8_t)AZ[noize_rand_u32() % (sizeof(AZ) - 1)];
                }
            } else {
                for (size_t i = 0; i < len; i++) {
                    out[pos++] = (uint8_t)('0' + (noize_rand_u32() % 10));
                }
            }
        }
        p = gt + 1;
    }
    return pos;
}

static size_t noize_wrap_ikev2(const uint8_t *payload, size_t plen, uint8_t *out, size_t cap) {
    if (!payload || plen == 0 || cap < 48 + plen) return 0;
    uint8_t ispi[8], rspi[8];
    if (plen >= 8) {
        memcpy(ispi, payload, 8);
    } else {
        (void)wm_rand_bytes(ispi, 8);
    }
    (void)wm_rand_bytes(rspi, 8);

    uint32_t total_len = (uint32_t)(28 + 24 + plen);
    uint16_t sa_len    = (uint16_t)(24 + plen);

    memcpy(out + 0, ispi, 8);
    memcpy(out + 8, rspi, 8);
    out[16] = 0x21; out[17] = 0x20; out[18] = 0x22; out[19] = 0x08;
    out[20] = 0x00; out[21] = 0x00; out[22] = 0x00; out[23] = 0x00;
    out[24] = (uint8_t)((total_len >> 24) & 0xffu);
    out[25] = (uint8_t)((total_len >> 16) & 0xffu);
    out[26] = (uint8_t)((total_len >> 8) & 0xffu);
    out[27] = (uint8_t)(total_len & 0xffu);
    out[28] = 0x00; out[29] = 0x00;
    out[30] = (uint8_t)((sa_len >> 8) & 0xffu);
    out[31] = (uint8_t)(sa_len & 0xffu);
    static const uint8_t sa_hdr[16] = {
        0x00, 0x00, 0x00, 0x14, 0x01, 0x01, 0x00, 0x04,
        0x03, 0x00, 0x00, 0x08, 0x01, 0x00, 0x00, 0x0c
    };
    memcpy(out + 32, sa_hdr, 16);
    /* note: wrap_ikev2 in reference has 4 trailing zero bytes -> 52B header */
    out[48] = 0x00; out[49] = 0x00; out[50] = 0x00; out[51] = 0x00;
    if (cap < 52 + plen) return 0;
    memcpy(out + 52, payload, plen);
    return 52 + plen;
}

static void noize_send_junk(wm_sock_t sock, const wm_noize_cfg_t *cfg) {
    size_t jmin = cfg->jmin > 0 ? cfg->jmin : 1;
    size_t jmax = cfg->jmax >= jmin ? cfg->jmax : jmin;
    if (jmax > 1024) jmax = 1024;
    size_t len = noize_rand_range(jmin, jmax);
    uint8_t buf[1024];
    (void)wm_rand_bytes(buf, len);
    (void)send(sock, (const char *)buf, (int)len, 0);
}

static void noize_apply_pre_hs(wm_sock_t sock, const wm_noize_cfg_t *cfg) {
    if (!cfg || !cfg->enabled) return;

    if (cfg->i1) {
        uint8_t pay[512], framed[600];
        size_t plen = noize_parse_cps(cfg->i1, pay, sizeof(pay));
        size_t flen = noize_wrap_ikev2(pay, plen, framed, sizeof(framed));
        if (flen > 0) {
            (void)send(sock, (const char *)framed, (int)flen, 0);
            wg_sleep_ms(2);
        }
    }
    for (size_t i = 0; i < cfg->jc_after_i1; i++) {
        noize_send_junk(sock, cfg);
        wg_sleep_ms(cfg->junk_interval_ms);
    }
    for (size_t i = 0; i < cfg->jc_before_hs; i++) {
        noize_send_junk(sock, cfg);
        wg_sleep_ms(cfg->junk_interval_ms);
    }
    const char *sigs[4] = { cfg->i2, cfg->i3, cfg->i4, cfg->i5 };
    for (size_t i = 0; i < 4; i++) {
        if (sigs[i]) {
            uint8_t pkt[512];
            size_t len = noize_parse_cps(sigs[i], pkt, sizeof(pkt));
            if (len > 0) {
                (void)send(sock, (const char *)pkt, (int)len, 0);
                wg_sleep_ms(1);
            }
        }
    }
    wg_sleep_ms(cfg->handshake_delay_ms);
}

static void noize_apply_post_hs(wm_sock_t sock, const wm_noize_cfg_t *cfg) {
    if (!cfg || !cfg->enabled) return;
    for (size_t i = 0; i < cfg->jc_after_hs; i++) {
        noize_send_junk(sock, cfg);
        wg_sleep_ms(cfg->junk_interval_ms);
    }
}

/* ========================================================================= */
/* WireGuard Tunnel Session                                                  */
/* ========================================================================= */

struct wm_wg {
    wm_sock_t      sock;
    wm_wg_noise_t  noise;
    wm_wg_noise_t  pending_noise;
    bool           rekey_pending;
    uint8_t        local_priv[32];
    uint8_t        peer_pub[32];
    uint8_t        client_id[3];
    bool           use_client_id;
    uint16_t       keepalive_sec;
    wm_noize_cfg_t noize;
    uint8_t        local_ipv4[4];
    uint64_t       last_tx_ms;
    uint64_t       last_rx_ms;
    uint64_t       last_hs_ms;
    uint64_t       last_rekey_tx_ms;
    uint64_t       last_probe_tx_ms;
    void         (*on_packet)(const uint8_t *ip_pkt, size_t len, void *ctx);
    void          *on_packet_ctx;
#ifdef _WIN32
    CRITICAL_SECTION lock;
#else
    pthread_mutex_t  lock;
#endif
};

static void wg_lock_init(wm_wg_t *wg) {
#ifdef _WIN32
    InitializeCriticalSection(&wg->lock);
#else
    pthread_mutex_init(&wg->lock, NULL);
#endif
}

static void wg_lock(wm_wg_t *wg) {
#ifdef _WIN32
    EnterCriticalSection(&wg->lock);
#else
    pthread_mutex_lock(&wg->lock);
#endif
}

static void wg_unlock(wm_wg_t *wg) {
#ifdef _WIN32
    LeaveCriticalSection(&wg->lock);
#else
    pthread_mutex_unlock(&wg->lock);
#endif
}

static void wg_lock_destroy(wm_wg_t *wg) {
#ifdef _WIN32
    DeleteCriticalSection(&wg->lock);
#else
    pthread_mutex_destroy(&wg->lock);
#endif
}

static uint32_t wg_random_index(void) {
    uint32_t idx = 0;
    (void)wm_rand_bytes((uint8_t *)&idx, sizeof(idx));
    if (idx == 0) idx = 1;
    return idx;
}


static uint16_t wg_inet_csum16(const uint8_t *data, size_t len, uint32_t init) {
    uint32_t sum = init;
    while (len > 1) {
        sum += ((uint32_t)data[0] << 8) | (uint32_t)data[1];
        data += 2;
        len -= 2;
    }
    if (len == 1) sum += ((uint32_t)data[0] << 8);
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    return (uint16_t)(~sum & 0xffffu);
}

static wm_error_t wg_send_health_probe_locked(wm_wg_t *wg) {
    if (!wg->noise.established) return wm_err_ok();
    /* Minimal DNS query for '.' (root) IN NS to 1.1.1.1:53 */
    static const uint8_t dns_q[17] = {
        0x57, 0x50, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01
    };
    uint8_t pt[48]; /* 20 IP + 8 UDP + 17 DNS = 45 -> padded 48 */
    memset(pt, 0, sizeof(pt));
    size_t udp_len = 8 + sizeof(dns_q);
    size_t ip_len = 20 + udp_len;
    pt[0] = 0x45;
    pt[2] = (uint8_t)(ip_len >> 8);
    pt[3] = (uint8_t)(ip_len & 0xffu);
    pt[4] = 0x57; pt[5] = 0x50;
    pt[6] = 0x40;
    pt[8] = 64;
    pt[9] = 17;
    memcpy(pt + 12, wg->local_ipv4, 4);
    pt[16] = 1; pt[17] = 1; pt[18] = 1; pt[19] = 1;
    uint16_t ics = wg_inet_csum16(pt, 20, 0);
    pt[10] = (uint8_t)(ics >> 8);
    pt[11] = (uint8_t)(ics & 0xffu);

    /* sport = 54321 (0xD431), dport = 53 */
    pt[20] = 0xD4; pt[21] = 0x31;
    pt[22] = 0x00; pt[23] = 53;
    pt[24] = (uint8_t)(udp_len >> 8);
    pt[25] = (uint8_t)(udp_len & 0xffu);
    memcpy(pt + 28, dns_q, sizeof(dns_q));

    uint32_t pseudo = ((uint32_t)pt[12] << 8) | pt[13];
    pseudo += ((uint32_t)pt[14] << 8) | pt[15];
    pseudo += ((uint32_t)pt[16] << 8) | pt[17];
    pseudo += ((uint32_t)pt[18] << 8) | pt[19];
    pseudo += 17u + (uint32_t)udp_len;
    uint16_t ucs = wg_inet_csum16(pt + 20, udp_len, pseudo);
    if (ucs == 0) ucs = 0xffffu;
    pt[26] = (uint8_t)(ucs >> 8);
    pt[27] = (uint8_t)(ucs & 0xffu);

    uint8_t pkt[16 + 48 + 16];
    memset(pkt, 0, 16);
    pkt[0] = 4;
    store32_le(pkt + 4, wg->noise.remote_index);
    uint64_t ctr = wg->noise.send_counter++;
    store64_le(pkt + 8, ctr);

    size_t ct_len = 0;
    wm_error_t err = wm_chacha20_poly1305_seal(wg->noise.send_key, ctr, NULL, 0,
                                               pt, sizeof(pt), pkt + 16, &ct_len);
    if (err.code != WM_OK) return err;
    size_t total = 16 + ct_len;
    inject_client_id(pkt, total, wg->client_id, wg->use_client_id);
    int n = send(wg->sock, (const char *)pkt, (int)total, 0);
    if (n < 0 && !wg_would_block()) {
        return wm_errf(WM_ERR_IO, "WireGuard health probe send failed");
    }
    wg->last_tx_ms = wg_now_ms();
    return wm_err_ok();
}

static bool is_health_probe_reply(const uint8_t *pt, size_t len) {
    if (len < 28) return false;
    if (((pt[0] >> 4) & 0x0fu) != 4) return false;
    size_t ihl = (size_t)(pt[0] & 0x0fu) * 4;
    if (ihl < 20 || len < ihl + 8 || pt[9] != 17) return false;
    /* from 1.1.1.1:53 to dport 54321 (0xD431) */
    return pt[12] == 1 && pt[13] == 1 && pt[14] == 1 && pt[15] == 1 &&
           pt[ihl] == 0 && pt[ihl + 1] == 53 &&
           pt[ihl + 2] == 0xD4 && pt[ihl + 3] == 0x31;
}

static wm_error_t wg_send_keepalive_locked(wm_wg_t *wg) {
    if (!wg->noise.established) return wm_err_ok();
    uint8_t pkt[32];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 4;
    store32_le(pkt + 4, wg->noise.remote_index);
    uint64_t ctr = wg->noise.send_counter++;
    store64_le(pkt + 8, ctr);

    size_t ct_len = 0;
    wm_error_t err = wm_chacha20_poly1305_seal(wg->noise.send_key, ctr, NULL, 0,
                                               NULL, 0, pkt + 16, &ct_len);
    if (err.code != WM_OK) return err;
    inject_client_id(pkt, sizeof(pkt), wg->client_id, wg->use_client_id);
    int n = send(wg->sock, (const char *)pkt, (int)sizeof(pkt), 0);
    if (n < 0 && !wg_would_block()) {
        return wm_errf(WM_ERR_IO, "WireGuard keepalive send failed");
    }
    wg->last_tx_ms = wg_now_ms();
    return wm_err_ok();
}

wm_wg_t *wm_wg_connect(const wm_wg_cfg_t *cfg, wm_error_t *err_out) {
    if (!cfg || !cfg->peer_ip || !cfg->peer_ip[0]) {
        if (err_out) *err_out = wm_errf(WM_ERR_CONFIG, "missing WireGuard peer_ip");
        return NULL;
    }
    wm_error_t err = wm_err_ok();
    wm_sock_t sock = wg_udp_connect(cfg->peer_ip, cfg->port ? cfg->port : 2408, &err);
    if (sock == WM_BAD_SOCK) {
        if (err_out) *err_out = err;
        return NULL;
    }

    wm_wg_t *wg = calloc(1, sizeof(*wg));
    if (!wg) {
        wm_sock_close(sock);
        if (err_out) *err_out = wm_errf(WM_ERR_OTHER, "out of memory");
        return NULL;
    }
    wg->sock = sock;
    memcpy(wg->local_priv, cfg->local_private_key, 32);
    memcpy(wg->peer_pub, cfg->peer_public_key, 32);
    memcpy(wg->client_id, cfg->client_id, 3);
    wg->use_client_id = cfg->use_client_id;
    wg->keepalive_sec = cfg->persistent_keepalive ? cfg->persistent_keepalive : 5;
    wg->noize         = cfg->noize;
    {
        struct in_addr ina;
        const char *lip = (cfg->local_ipv4 && cfg->local_ipv4[0]) ? cfg->local_ipv4 : "172.16.0.2";
        if (inet_pton(AF_INET, lip, &ina) != 1) inet_pton(AF_INET, "172.16.0.2", &ina);
        memcpy(wg->local_ipv4, &ina.s_addr, 4);
    }
    wg->on_packet     = cfg->on_packet;
    wg->on_packet_ctx = cfg->on_packet_ctx;
    wg_lock_init(wg);

    int total_ms = cfg->timeout_ms > 0 ? cfg->timeout_ms : 7500;
    int per_try_ms = total_ms / 3;
    if (per_try_ms < 2000) per_try_ms = 2000;

    bool handshaked = false;
    for (int attempt = 0; attempt < 3 && !handshaked; attempt++) {
        if (attempt > 0) {
            wm_sock_close(wg->sock);
            wg->sock = wg_udp_connect(cfg->peer_ip, cfg->port ? cfg->port : 2408, &err);
            if (wg->sock == WM_BAD_SOCK) break;
        }
        uint8_t init_pkt[148];
        err = wm_wg_noise_init_create(&wg->noise, cfg->local_private_key, cfg->peer_public_key,
                                      wg_random_index(), init_pkt);
        if (err.code != WM_OK) break;

        noize_apply_pre_hs(wg->sock, &wg->noize);
        inject_client_id(init_pkt, sizeof(init_pkt), wg->client_id, wg->use_client_id);
        if (send(wg->sock, (const char *)init_pkt, (int)sizeof(init_pkt), 0) != (int)sizeof(init_pkt)) {
            err = wm_errf(WM_ERR_IO, "WireGuard initiation send failed");
            break;
        }
        noize_apply_post_hs(wg->sock, &wg->noize);
        wg->last_hs_ms = wg_now_ms();

        uint64_t deadline = wg_now_ms() + (uint64_t)per_try_ms;
        for (;;) {
            uint64_t now = wg_now_ms();
            if (now >= deadline) {
                err = wm_errf(WM_ERR_WIREGUARD, "WireGuard handshake timeout");
                break;
            }
            int rem = (int)(deadline - now);
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(wg->sock, &rfds);
            struct timeval tv = { rem / 1000, (rem % 1000) * 1000 };
#ifdef _WIN32
            int sel = select(0, &rfds, NULL, NULL, &tv);
#else
            int sel = select(wg->sock + 1, &rfds, NULL, NULL, &tv);
#endif
            if (sel <= 0) {
                err = wm_errf(WM_ERR_WIREGUARD, "WireGuard handshake timeout");
                break;
            }
            uint8_t rx[256];
            int n = recv(wg->sock, (char *)rx, (int)sizeof(rx), 0);
            if (n < 0) {
                if (wg_would_block()) continue;
                err = wm_errf(WM_ERR_IO, "WireGuard recv failed");
                break;
            }
            strip_client_id(rx, (size_t)n);
            if (n == 92 && rx[0] == 2) {
                err = wm_wg_noise_init_consume(&wg->noise, rx);
                if (err.code == WM_OK) {
                    handshaked = true;
                    wg->last_rx_ms = wg_now_ms();
                    wg->last_tx_ms = wg->last_rx_ms;
                    (void)wg_send_keepalive_locked(wg);
                    break;
                }
            }
        }
    }

    if (!handshaked) {
        wg_lock_destroy(wg);
        if (wg->sock != WM_BAD_SOCK) wm_sock_close(wg->sock);
        free(wg);
        if (err_out) *err_out = err.code != WM_OK ? err : wm_errf(WM_ERR_WIREGUARD, "WireGuard handshake failed");
        return NULL;
    }

    if (err_out) *err_out = wm_err_ok();
    return wg;
}

wm_error_t wm_wg_send_ip(wm_wg_t *wg, const uint8_t *ip_pkt, size_t len) {
    if (!wg || !ip_pkt || len == 0 || len > 4096) {
        return wm_errf(WM_ERR_CONFIG, "invalid WireGuard IP packet");
    }
    size_t padded_len = (len + 15u) & ~15u;
    uint8_t pt[4112];
    memcpy(pt, ip_pkt, len);
    if (padded_len > len) memset(pt + len, 0, padded_len - len);

    uint8_t pkt[16 + 4112 + 16];
    memset(pkt, 0, 16);
    pkt[0] = 4;

    wg_lock(wg);
    if (!wg->noise.established) {
        wg_unlock(wg);
        return wm_errf(WM_ERR_IO, "WireGuard tunnel not established");
    }
    store32_le(pkt + 4, wg->noise.remote_index);
    uint64_t ctr = wg->noise.send_counter++;
    store64_le(pkt + 8, ctr);

    size_t ct_len = 0;
    wm_error_t err = wm_chacha20_poly1305_seal(wg->noise.send_key, ctr, NULL, 0,
                                               pt, padded_len, pkt + 16, &ct_len);
    if (err.code == WM_OK) {
        size_t total = 16 + ct_len;
        inject_client_id(pkt, total, wg->client_id, wg->use_client_id);
        int sent = send(wg->sock, (const char *)pkt, (int)total, 0);
        if (sent < 0 && !wg_would_block()) {
            err = wm_errf(WM_ERR_IO, "WireGuard UDP send failed");
        } else {
            wg->last_tx_ms = wg_now_ms();
        }
    }
    wg_unlock(wg);
    return err;
}

int wm_wg_pump(wm_wg_t *wg) {
    if (!wg) return -1;

    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(wg->sock, &rfds);
    struct timeval tv = { 0, 5000 }; /* 5ms poll */
#ifdef _WIN32
    int sel = select(0, &rfds, NULL, NULL, &tv);
#else
    int sel = select(wg->sock + 1, &rfds, NULL, NULL, &tv);
#endif
    if (sel > 0) {
        uint8_t rx[8192];
        uint8_t pt[8192];
        for (int iter = 0; iter < 64; iter++) {
            int n = recv(wg->sock, (char *)rx, (int)sizeof(rx), 0);
            if (n < 0) {
                if (wg_would_block()) break;
                return -1;
            }
            if (n == 0) break;

            strip_client_id(rx, (size_t)n);
            if (n >= 32 && rx[0] == 4) {
                uint64_t ctr = ((uint64_t)load32_le(rx + 8)) |
                               ((uint64_t)load32_le(rx + 12) << 32);
                size_t pt_len = 0;
                uint8_t rkey[32];
                wg_lock(wg);
                memcpy(rkey, wg->noise.recv_key, 32);
                wg_unlock(wg);

                if (wm_chacha20_poly1305_open(rkey, ctr, NULL, 0,
                                              rx + 16, (size_t)n - 16,
                                              pt, &pt_len).code == WM_OK) {
                    wg_lock(wg);
                    wg->last_rx_ms = wg_now_ms();
                    wg_unlock(wg);

                    if (pt_len >= 20 && wg->on_packet != NULL) {
                        size_t iplen = ip_packet_actual_len(pt, pt_len);
                        if (iplen >= 20 && !is_health_probe_reply(pt, iplen)) {
                            wg->on_packet(pt, iplen, wg->on_packet_ctx);
                        }
                    }
                }
            } else if (n == 92 && rx[0] == 2) {
                wg_lock(wg);
                if (wg->rekey_pending &&
                    wm_wg_noise_init_consume(&wg->pending_noise, rx).code == WM_OK) {
                    wg->noise = wg->pending_noise;
                    memset(&wg->pending_noise, 0, sizeof(wg->pending_noise));
                    wg->rekey_pending = false;
                    wg->last_rx_ms = wg_now_ms();
                    (void)wg_send_keepalive_locked(wg);
                }
                wg_unlock(wg);
            }
        }
    }

    uint64_t now = wg_now_ms();
    wg_lock(wg);
    if (wg->keepalive_sec > 0 &&
        now >= wg->last_tx_ms + (uint64_t)wg->keepalive_sec * 1000ULL) {
        (void)wg_send_keepalive_locked(wg);
    }
    /* Active health probe + stale detection */
    if (now >= wg->last_rx_ms + 5000ULL &&
        now >= wg->last_probe_tx_ms + 3000ULL) {
        wg->last_probe_tx_ms = now;
        (void)wg_send_health_probe_locked(wg);
    }
    if (now >= wg->last_rx_ms + 15000ULL) {
        WM_LOGW("wireguard", "WireGuard tunnel stale (no valid data from peer for 15s)");
        wg_unlock(wg);
        return -1;
    }
    /* Rekey after 120s without clobbering active session keys */
    if (!wg->rekey_pending && now >= wg->last_hs_ms + 120000ULL) {
        uint8_t init_pkt[148];
        if (wm_wg_noise_init_create(&wg->pending_noise, wg->local_priv, wg->peer_pub,
                                    wg_random_index(), init_pkt).code == WM_OK) {
            wg->rekey_pending = true;
            wg->last_hs_ms = now;
            wg->last_rekey_tx_ms = now;
            noize_apply_pre_hs(wg->sock, &wg->noize);
            inject_client_id(init_pkt, sizeof(init_pkt), wg->client_id, wg->use_client_id);
            (void)send(wg->sock, (const char *)init_pkt, (int)sizeof(init_pkt), 0);
            noize_apply_post_hs(wg->sock, &wg->noize);
        }
    } else if (wg->rekey_pending && now >= wg->last_rekey_tx_ms + 5000ULL) {
        if (now >= wg->last_hs_ms + 45000ULL) {
            wg_unlock(wg);
            return -1;
        }
        uint8_t init_pkt[148];
        if (wm_wg_noise_init_create(&wg->pending_noise, wg->local_priv, wg->peer_pub,
                                    wg_random_index(), init_pkt).code == WM_OK) {
            wg->last_rekey_tx_ms = now;
            noize_apply_pre_hs(wg->sock, &wg->noize);
            inject_client_id(init_pkt, sizeof(init_pkt), wg->client_id, wg->use_client_id);
            (void)send(wg->sock, (const char *)init_pkt, (int)sizeof(init_pkt), 0);
            noize_apply_post_hs(wg->sock, &wg->noize);
        }
    }
    wg_unlock(wg);
    return 0;
}

void wm_wg_close(wm_wg_t *wg) {
    if (!wg) return;
    wm_sock_close(wg->sock);
    wg_lock_destroy(wg);
    memset(wg, 0, sizeof(*wg));
    free(wg);
}

/* ========================================================================= */
/* WireGuard UDP Endpoint Prober                                             */
/* ========================================================================= */

static const char *k_wg_seeds_v4[] = {
    "162.159.192.1",
    "162.159.195.1",
    "188.114.96.1",
    "188.114.97.1",
    "162.159.193.1",
    "162.159.192.2",
    "162.159.195.2",
    "188.114.96.2",
    "188.114.97.2",
    "188.114.98.1",
    "188.114.99.1"
};

static const uint16_t k_wg_ports[] = {
    2408, 500, 1701, 4500, 854, 859, 890, 903, 942, 1002, 2371, 3138, 4198, 7156, 8854
};

wm_error_t wm_wg_probe_endpoint(const char *ip, uint16_t port,
                                const uint8_t priv[32], const uint8_t peer_pub[32],
                                const uint8_t client_id[3], bool use_client_id,
                                const wm_noize_cfg_t *noize,
                                int timeout_ms, uint32_t *rtt_ms_out) {
    if (!ip || !priv || !peer_pub) {
        return wm_errf(WM_ERR_CONFIG, "invalid WireGuard probe arguments");
    }
    wm_error_t err = wm_err_ok();
    wm_sock_t s = wg_udp_connect(ip, port ? port : 2408, &err);
    if (s == WM_BAD_SOCK) return err;

    wm_wg_noise_t st;
    uint8_t init_pkt[148];
    err = wm_wg_noise_init_create(&st, priv, peer_pub, wg_random_index(), init_pkt);
    if (err.code != WM_OK) {
        wm_sock_close(s);
        return err;
    }
    noize_apply_pre_hs(s, noize);
    inject_client_id(init_pkt, sizeof(init_pkt), client_id, use_client_id);

    uint64_t t0 = wg_now_ms();
    if (send(s, (const char *)init_pkt, (int)sizeof(init_pkt), 0) != (int)sizeof(init_pkt)) {
        wm_sock_close(s);
        return wm_errf(WM_ERR_IO, "WireGuard probe send failed");
    }

    int ms = timeout_ms > 0 ? timeout_ms : 1500;
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(s, &rfds);
    struct timeval tv = { ms / 1000, (ms % 1000) * 1000 };
#ifdef _WIN32
    int sel = select(0, &rfds, NULL, NULL, &tv);
#else
    int sel = select(s + 1, &rfds, NULL, NULL, &tv);
#endif
    if (sel <= 0) {
        wm_sock_close(s);
        return wm_errf(WM_ERR_WIREGUARD, "WireGuard probe timeout");
    }

    uint8_t rx[256];
    int n = recv(s, (char *)rx, (int)sizeof(rx), 0);
    wm_sock_close(s);
    if (n != 92) {
        return wm_errf(WM_ERR_TLS, "unexpected WireGuard probe response len=%d", n);
    }
    strip_client_id(rx, (size_t)n);
    err = wm_wg_noise_init_consume(&st, rx);
    if (err.code != WM_OK) return err;

    uint64_t t1 = wg_now_ms();
    if (rtt_ms_out) *rtt_ms_out = (uint32_t)(t1 >= t0 ? (t1 - t0) : 0);
    return wm_err_ok();
}

typedef struct {
    char     ip[64];
    uint16_t port;
} wg_cand_t;

#define WG_COOLDOWN_MAX 8
typedef struct {
    char     ip[64];
    uint16_t port;
    uint64_t until_ms;
} wg_cooldown_entry_t;

static wg_cooldown_entry_t g_wg_cooldown[WG_COOLDOWN_MAX];
static size_t g_wg_cooldown_idx = 0;

void wm_wg_peer_cooldown_add(const char *ip, uint16_t port, uint32_t ttl_sec) {
    if (!ip || !ip[0] || ttl_sec == 0) return;
    uint64_t now = wg_now_ms();
    uint64_t until = now + (uint64_t)ttl_sec * 1000ULL;
    for (size_t i = 0; i < WG_COOLDOWN_MAX; i++) {
        if (g_wg_cooldown[i].ip[0] &&
            strcmp(g_wg_cooldown[i].ip, ip) == 0 &&
            g_wg_cooldown[i].port == port) {
            g_wg_cooldown[i].until_ms = until;
            return;
        }
    }
    snprintf(g_wg_cooldown[g_wg_cooldown_idx].ip,
             sizeof(g_wg_cooldown[g_wg_cooldown_idx].ip), "%s", ip);
    g_wg_cooldown[g_wg_cooldown_idx].port = port;
    g_wg_cooldown[g_wg_cooldown_idx].until_ms = until;
    g_wg_cooldown_idx = (g_wg_cooldown_idx + 1) % WG_COOLDOWN_MAX;
}

static bool wg_peer_in_cooldown(const char *ip, uint16_t port, uint64_t now_ms) {
    for (size_t i = 0; i < WG_COOLDOWN_MAX; i++) {
        if (g_wg_cooldown[i].ip[0] &&
            g_wg_cooldown[i].until_ms > now_ms &&
            strcmp(g_wg_cooldown[i].ip, ip) == 0 &&
            g_wg_cooldown[i].port == port) {
            return true;
        }
    }
    return false;
}

wm_error_t wm_wg_probe_fastest(const uint8_t priv[32], const uint8_t peer_pub[32],
                               const uint8_t client_id[3], bool use_client_id,
                               const wm_noize_cfg_t *noize,
                               int timeout_ms, wm_probe_res_t *best_out) {
    return wm_wg_probe_fastest_ex(priv, peer_pub, client_id, use_client_id,
                                  noize, timeout_ms, NULL, 0, best_out);
}

static size_t wg_build_probe_cands(wg_cand_t cands[64], const char *exclude_ip,
                                   uint16_t exclude_port, bool use_cooldown) {
    size_t n_seeds = sizeof(k_wg_seeds_v4) / sizeof(k_wg_seeds_v4[0]);
    size_t n_ports = sizeof(k_wg_ports) / sizeof(k_wg_ports[0]);
    uint64_t now_ms = wg_now_ms();
    size_t ncands = 0;

    /* Spread across ports first: primary ports across all seeds, then extra ports */
    for (size_t p = 0; p < 4 && ncands < 64; p++) {
        for (size_t i = 0; i < n_seeds && ncands < 64; i++) {
            if (exclude_ip && exclude_ip[0] &&
                strcmp(k_wg_seeds_v4[i], exclude_ip) == 0 &&
                (exclude_port == 0 || k_wg_ports[p] == exclude_port)) {
                continue;
            }
            if (use_cooldown && wg_peer_in_cooldown(k_wg_seeds_v4[i], k_wg_ports[p], now_ms)) {
                continue;
            }
            snprintf(cands[ncands].ip, sizeof(cands[ncands].ip), "%s", k_wg_seeds_v4[i]);
            cands[ncands].port = k_wg_ports[p];
            ncands++;
        }
    }
    for (size_t p = 4; p < n_ports && ncands < 64; p++) {
        const char *sip = k_wg_seeds_v4[p % n_seeds];
        if (exclude_ip && exclude_ip[0] &&
            strcmp(sip, exclude_ip) == 0 &&
            (exclude_port == 0 || k_wg_ports[p] == exclude_port)) {
            continue;
        }
        if (use_cooldown && wg_peer_in_cooldown(sip, k_wg_ports[p], now_ms)) {
            continue;
        }
        snprintf(cands[ncands].ip, sizeof(cands[ncands].ip), "%s", sip);
        cands[ncands].port = k_wg_ports[p];
        ncands++;
    }
    return ncands;
}

wm_error_t wm_wg_probe_fastest_ex(const uint8_t priv[32], const uint8_t peer_pub[32],
                                  const uint8_t client_id[3], bool use_client_id,
                                  const wm_noize_cfg_t *noize,
                                  int timeout_ms, const char *exclude_ip,
                                  uint16_t exclude_port, wm_probe_res_t *best_out) {
    if (!priv || !peer_pub || !best_out) {
        return wm_errf(WM_ERR_CONFIG, "invalid WireGuard prober arguments");
    }
    memset(best_out, 0, sizeof(*best_out));

    int per_batch_ms = timeout_ms > 0 ? timeout_ms : 1500;
    const size_t BATCH = 12;

    for (int pass = 0; pass < 2; pass++) {
        bool use_cooldown = (pass == 0);
        wg_cand_t cands[64];
        size_t ncands = wg_build_probe_cands(cands, exclude_ip, exclude_port, use_cooldown);
        if (ncands == 0) continue;

        for (size_t base = 0; base < ncands; base += BATCH) {
            size_t cnt = ncands - base;
            if (cnt > BATCH) cnt = BATCH;

            wm_sock_t socks[12];
            wm_wg_noise_t states[12];
            uint64_t send_t0[12];
            int max_fd = -1;

            for (size_t j = 0; j < cnt; j++) {
                socks[j] = wg_udp_connect(cands[base + j].ip, cands[base + j].port, NULL);
                send_t0[j] = 0;
                if (socks[j] == WM_BAD_SOCK) continue;

                uint8_t init_pkt[148];
                if (wm_wg_noise_init_create(&states[j], priv, peer_pub,
                                            wg_random_index(), init_pkt).code != WM_OK) {
                    wm_sock_close(socks[j]);
                    socks[j] = WM_BAD_SOCK;
                    continue;
                }
                noize_apply_pre_hs(socks[j], noize);
                inject_client_id(init_pkt, sizeof(init_pkt), client_id, use_client_id);
                send_t0[j] = wg_now_ms();
                if (send(socks[j], (const char *)init_pkt, (int)sizeof(init_pkt), 0) != (int)sizeof(init_pkt)) {
                    wm_sock_close(socks[j]);
                    socks[j] = WM_BAD_SOCK;
                    continue;
                }
#ifndef _WIN32
                if (socks[j] > max_fd) max_fd = socks[j];
#else
                (void)max_fd;
#endif
            }

            /* Start receive deadline AFTER sending all candidates in this batch
             * so synchronous noize_apply_pre_hs() delays never starve select(). */
            uint64_t deadline = wg_now_ms() + (uint64_t)per_batch_ms;
            bool found = false;
            while (!found) {
                uint64_t now = wg_now_ms();
                if (now >= deadline) break;
                int rem = (int)(deadline - now);

                fd_set rfds;
                FD_ZERO(&rfds);
                size_t active = 0;
                for (size_t j = 0; j < cnt; j++) {
                    if (socks[j] != WM_BAD_SOCK) {
                        FD_SET(socks[j], &rfds);
                        active++;
                    }
                }
                if (active == 0) break;

                struct timeval tv = { rem / 1000, (rem % 1000) * 1000 };
#ifdef _WIN32
                int sel = select(0, &rfds, NULL, NULL, &tv);
#else
                int sel = select(max_fd + 1, &rfds, NULL, NULL, &tv);
#endif
                if (sel <= 0) break;

                for (size_t j = 0; j < cnt; j++) {
                    if (socks[j] == WM_BAD_SOCK || !FD_ISSET(socks[j], &rfds)) continue;
                    uint8_t rx[256];
                    int n = recv(socks[j], (char *)rx, (int)sizeof(rx), 0);
                    if (n == 92) {
                        strip_client_id(rx, (size_t)n);
                        if (wm_wg_noise_init_consume(&states[j], rx).code == WM_OK) {
                            uint64_t t1 = wg_now_ms();
                            uint64_t st0 = send_t0[j] ? send_t0[j] : t1;
                            snprintf(best_out->ip, sizeof(best_out->ip), "%s", cands[base + j].ip);
                            best_out->port = cands[base + j].port;
                            best_out->rtt_ms = (uint32_t)(t1 >= st0 ? (t1 - st0) : 0);
                            best_out->ok = true;
                            best_out->pin_matched = true;
                            found = true;
                            break;
                        }
                    }
                }
            }

            for (size_t j = 0; j < cnt; j++) {
                if (socks[j] != WM_BAD_SOCK) wm_sock_close(socks[j]);
            }
            if (found) return wm_err_ok();
        }
    }

    return wm_errf(WM_ERR_NO_ENDPOINT, "no WireGuard UDP endpoint responded");
}
