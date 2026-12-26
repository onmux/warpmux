#include "warpmux/cli.h"
#include "warpmux/config.h"
#include "warpmux/core.h"
#include "warpmux/crypto.h"
#include "warpmux/http.h"
#include "warpmux/masque.h"
#include "warpmux/net.h"
#include "warpmux/netstack.h"
#include "warpmux/proxy.h"
#include "warpmux/wireguard.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

static void test_base64_and_config(void) {
    const uint8_t raw[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x42 };
    char b64[32];
    size_t n = wm_b64_encode(raw, sizeof(raw), b64, sizeof(b64));
    assert(n > 0);
    uint8_t dec[32];
    size_t dec_len = 0;
    assert(wm_b64_decode(b64, dec, sizeof(dec), &dec_len) == 0);
    assert(dec_len == sizeof(raw));
    assert(memcmp(dec, raw, sizeof(raw)) == 0);

    wm_identity_t id;
    wm_identity_init(&id);
    id.device_id = strdup("dev-test-123");
    id.access_token = strdup("tok-abc");
    id.ipv4 = strdup("172.16.0.2");
    id.ipv6 = strdup("2606:4700:110::2");
    id.assigned_endpoint = strdup("162.159.192.1:2408");
    const char *tmp = "test_warpmux.toml";
    assert(wm_config_save(tmp, &id).code == WM_OK);
    wm_identity_free(&id);

    wm_identity_t loaded;
    bool found = false;
    assert(wm_config_load(tmp, &loaded, &found).code == WM_OK);
    assert(found);
    assert(strcmp(loaded.device_id, "dev-test-123") == 0);
    assert(strcmp(loaded.ipv4, "172.16.0.2") == 0);
    wm_identity_free(&loaded);
    remove(tmp);
    printf("[PASS] base64 + config\n");
}

static void test_routing_and_sniff(void) {
    wm_ruleset_t *rs = wm_routing_parse("ads.example.com,*.tracker.net,port:25",
                                        "*.local,10.0.0.0/8");
    assert(rs != NULL);
    assert(wm_routing_decide(rs, "ads.example.com", 443) == WM_ROUTE_BLOCK);
    assert(wm_routing_decide(rs, "sub.tracker.net", 80) == WM_ROUTE_BLOCK);
    assert(wm_routing_decide(rs, "mail.example.org", 25) == WM_ROUTE_BLOCK);
    assert(wm_routing_decide(rs, "nas.local", 443) == WM_ROUTE_DIRECT);
    assert(wm_routing_decide(rs, "10.1.2.3", 80) == WM_ROUTE_DIRECT);
    assert(wm_routing_decide(rs, "cloudflare.com", 443) == WM_ROUTE_PROXY);
    wm_routing_free(rs);

    const char *http_req = "GET / HTTP/1.1\r\nHost: example.org:8080\r\n\r\n";
    char host[128] = {0};
    assert(wm_sniff_host((const uint8_t *)http_req, strlen(http_req), host, sizeof(host)));
    assert(strcmp(host, "example.org") == 0);
    printf("[PASS] routing + sniff\n");
}

static void test_dns_and_nat64(void) {
    uint8_t pkt[256];
    size_t len = wm_dns_encode_query(0x1234, "one.one.one.one", WM_DNS_A, pkt, sizeof(pkt));
    assert(len > 12);
    assert(pkt[0] == 0x12 && pkt[1] == 0x34);

    wm_nat64_t n64;
    assert(wm_nat64_parse("64:ff9b::/96", &n64).code == WM_OK);
    assert(n64.mode == WM_NAT64_PREFIXES && n64.count == 1);
    uint8_t v4[4] = { 1, 1, 1, 1 };
    uint8_t v6[16];
    char v6s[64];
    wm_nat64_embed_v4(&n64.prefixes[0], v4, v6);
    assert(wm_nat64_fmt_v6(v6, v6s, sizeof(v6s)));
    assert(strcmp(v6s, "64:ff9b::101:101") == 0);
    printf("[PASS] dns + nat64\n");
}

static void test_crypto_and_json_reg(void) {
    uint8_t priv[32], pub[32];
    char priv_b64[48], pub_b64[48];
    assert(wm_x25519_keygen(priv, pub, priv_b64, pub_b64).code == WM_OK);

    uint8_t der[512];
    size_t der_len = 0;
    char spki[256];
    assert(wm_p256_keygen(der, &der_len, sizeof(der), spki, sizeof(spki)).code == WM_OK);
    assert(der_len > 32);

    const char *sample_json =
        "{\"id\":\"dev-1\",\"token\":\"tok-1\",\"config\":{"
        "\"client_id\":\"AQID\","
        "\"interface\":{\"addresses\":{\"v4\":\"172.16.0.2\",\"v6\":\"2606:4700:110::2\"}},"
        "\"peers\":[{\"public_key\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\","
        "\"endpoint\":{\"v4\":\"162.159.192.1:2408\"}}]}}";
    wm_identity_t id;
    assert(wm_api_parse_reg_json(sample_json, true, NULL, der, der_len, &id).code == WM_OK);
    assert(strcmp(id.device_id, "dev-1") == 0);
    assert(id.key_pem != NULL && strlen(id.key_pem) > 20);
    wm_identity_free(&id);

    assert(wm_exitloc_matches("US,DE", "de"));
    assert(!wm_exitloc_matches("!IR,CN", "ir"));
    printf("[PASS] crypto + reg json + exitloc\n");
}

static void on_cap(uint64_t type, const uint8_t *payload, size_t len, void *ctx) {
    int *hits = (int *)ctx;
    if (type == WM_CAPSULE_DATAGRAM && len == 4 && payload[0] == 0x45) {
        (*hits)++;
    }
}

static void test_capsule_varint(void) {
    uint8_t buf[32];
    const uint64_t vals[] = { 0, 63, 64, 16383, 16384, 1073741823ULL, 4611686018427387903ULL };
    for (size_t i = 0; i < sizeof(vals) / sizeof(vals[0]); i++) {
        size_t w = wm_varint_encode(vals[i], buf, sizeof(buf));
        assert(w > 0);
        uint64_t out = 0;
        size_t r = wm_varint_decode(buf, w, &out);
        assert(r == w && out == vals[i]);
    }

    const uint8_t ip_pkt[4] = { 0x45, 0x00, 0x00, 0x14 };
    uint8_t cap[64];
    size_t clen = wm_capsule_encode_dgram(ip_pkt, sizeof(ip_pkt), cap, sizeof(cap));
    assert(clen > 0);

    wm_capsule_parser_t p;
    wm_capsule_parser_init(&p);
    int hits = 0;
    assert(wm_capsule_parser_feed(&p, cap, clen, on_cap, &hits));
    assert(hits == 1);
    wm_capsule_parser_free(&p);
    printf("[PASS] capsule + varint\n");
}

static wm_sock_t loopback_dial(const char *host, uint16_t port, void *ctx) {
    (void)ctx;
    wm_error_t err;
    return wm_tcp_connect(host, port, 3000, &err);
}

static void test_socks5_loopback(void) {
    wm_error_t err;
    wm_sock_t echo_srv = wm_tcp_listen("127.0.0.1", 0, &err);
    assert(echo_srv != WM_BAD_SOCK);

    struct sockaddr_in sin;
    socklen_t slen = sizeof(sin);
    assert(getsockname(echo_srv, (struct sockaddr *)&sin, &slen) == 0);
    uint16_t echo_port = ntohs(sin.sin_port);

    wm_socks_cfg_t scfg = {
        .bind_addr  = "127.0.0.1:0",
        .rules      = NULL,
        .sniff_sni  = false,
        .sniff_ms   = 0,
        .proxy_dial = loopback_dial,
        .proxy_ctx  = NULL
    };
    wm_socks_srv_t *srv = wm_socks_start(&scfg, &err);
    assert(srv != NULL);
    uint16_t proxy_port = wm_socks_port(srv);

    wm_sock_t cli = wm_tcp_connect("127.0.0.1", proxy_port, 3000, &err);
    assert(cli != WM_BAD_SOCK);

    uint8_t greet[3] = { 0x05, 0x01, 0x00 };
    assert(wm_sock_send_all(cli, greet, 3) == 0);
    uint8_t gresp[2] = {0};
    assert(recv(cli, (char *)gresp, 2, 0) == 2 && gresp[1] == 0x00);

    uint8_t req[10] = {
        0x05, 0x01, 0x00, 0x01,
        127, 0, 0, 1,
        (uint8_t)(echo_port >> 8), (uint8_t)(echo_port & 0xFF)
    };
    assert(wm_sock_send_all(cli, req, 10) == 0);

    wm_sock_t acc = accept(echo_srv, NULL, NULL);
    assert(acc != WM_BAD_SOCK);

    uint8_t rresp[10] = {0};
    assert(recv(cli, (char *)rresp, 10, 0) == 10 && rresp[1] == 0x00);

    assert(wm_sock_send_all(cli, (const uint8_t *)"ping", 4) == 0);
    char buf[8] = {0};
    assert(recv(acc, buf, 4, 0) == 4 && memcmp(buf, "ping", 4) == 0);

    wm_sock_close(acc);
    wm_sock_close(cli);
    wm_sock_close(echo_srv);
    wm_socks_stop(srv);
    printf("[PASS] socks5 loopback\n");
}


static void test_wireguard_crypto_and_handshake(void) {
    /* RFC 7693 BLAKE2s-256("abc") */
    static const uint8_t expected_b2s[32] = {
        0x50, 0x8c, 0x5e, 0x8c, 0x32, 0x7c, 0x14, 0xe2,
        0xe1, 0xa7, 0x2b, 0xa3, 0x4e, 0xeb, 0x45, 0x2f,
        0x37, 0x45, 0x8b, 0x20, 0x9e, 0xd6, 0x3a, 0x29,
        0x4d, 0x99, 0x9b, 0x4c, 0x86, 0x67, 0x59, 0x82
    };
    uint8_t digest[32];
    wm_blake2s(digest, 32, "abc", 3, NULL, 0);
    assert(memcmp(digest, expected_b2s, 32) == 0);

    uint8_t a_priv[32], a_pub[32], b_priv[32], b_pub[32];
    assert(wm_x25519_keygen(a_priv, a_pub, NULL, NULL).code == WM_OK);
    assert(wm_x25519_keygen(b_priv, b_pub, NULL, NULL).code == WM_OK);

    uint8_t ss1[32], ss2[32];
    assert(wm_x25519_dh(a_priv, b_pub, ss1).code == WM_OK);
    assert(wm_x25519_dh(b_priv, a_pub, ss2).code == WM_OK);
    assert(memcmp(ss1, ss2, 32) == 0);

    wm_wg_noise_t init_st, resp_st;
    uint8_t init_pkt[148], resp_pkt[92];
    assert(wm_wg_noise_init_create(&init_st, a_priv, b_pub, 0x11223344u, init_pkt).code == WM_OK);
    assert(init_pkt[0] == 1);
    assert(wm_wg_noise_resp_accept(&resp_st, b_priv, a_pub, 0x55667788u, init_pkt, resp_pkt).code == WM_OK);
    assert(resp_pkt[0] == 2);
    assert(wm_wg_noise_init_consume(&init_st, resp_pkt).code == WM_OK);

    assert(init_st.established && resp_st.established);
    assert(memcmp(init_st.send_key, resp_st.recv_key, 32) == 0);
    assert(memcmp(init_st.recv_key, resp_st.send_key, 32) == 0);

    const uint8_t msg[] = "hello-wireguard-tunnel";
    uint8_t ct[64], pt[64];
    size_t ct_len = 0, pt_len = 0;
    assert(wm_chacha20_poly1305_seal(init_st.send_key, 7, NULL, 0, msg, sizeof(msg), ct, &ct_len).code == WM_OK);
    assert(ct_len == sizeof(msg) + 16);
    assert(wm_chacha20_poly1305_open(resp_st.recv_key, 7, NULL, 0, ct, ct_len, pt, &pt_len).code == WM_OK);
    assert(pt_len == sizeof(msg) && memcmp(pt, msg, sizeof(msg)) == 0);
    printf("[PASS] wireguard blake2s, x25519 dh, noise_ikpsk2 handshake & aead\n");
}



static void test_http_proxy_loopback(void) {
    wm_error_t err;
    wm_sock_t echo_srv = wm_tcp_listen("127.0.0.1", 0, &err);
    assert(echo_srv != WM_BAD_SOCK);

    struct sockaddr_in sin;
    socklen_t slen = sizeof(sin);
    assert(getsockname(echo_srv, (struct sockaddr *)&sin, &slen) == 0);
    uint16_t echo_port = ntohs(sin.sin_port);

    wm_socks_cfg_t hcfg = {
        .bind_addr  = "127.0.0.1:0",
        .rules      = NULL,
        .sniff_sni  = false,
        .sniff_ms   = 0,
        .proxy_dial = loopback_dial,
        .proxy_ctx  = NULL,
        .http_mode  = true
    };
    wm_socks_srv_t *srv = wm_socks_start(&hcfg, &err);
    assert(srv != NULL);
    uint16_t hport = wm_socks_port(srv);

    wm_sock_t cli = wm_tcp_connect("127.0.0.1", hport, 3000, &err);
    assert(cli != WM_BAD_SOCK);

    char creq[128];
    snprintf(creq, sizeof(creq), "CONNECT 127.0.0.1:%u HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n",
             (unsigned)echo_port, (unsigned)echo_port);
    assert(wm_sock_send_all(cli, (const uint8_t *)creq, strlen(creq)) == 0);

    wm_sock_t acc = accept(echo_srv, NULL, NULL);
    assert(acc != WM_BAD_SOCK);

    char resp[128] = {0};
    int rn = recv(cli, resp, sizeof(resp) - 1, 0);
    assert(rn > 0 && strstr(resp, "200 Connection Established") != NULL);

    assert(wm_sock_send_all(cli, (const uint8_t *)"hpx!", 4) == 0);
    char buf[8] = {0};
    assert(recv(acc, buf, 4, 0) == 4 && memcmp(buf, "hpx!", 4) == 0);

    wm_sock_close(acc);
    wm_sock_close(cli);
    wm_sock_close(echo_srv);
    wm_socks_stop(srv);
    printf("[PASS] http connect proxy loopback\n");
}

static void test_zero_trust_token_extract(void) {
    char out[256];
    const char *raw_jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig123";
    assert(wm_zt_extract_token(raw_jwt, out, sizeof(out)));
    assert(strcmp(out, raw_jwt) == 0);

    const char *cb_url = "  com.cloudflare.warp://acme.cloudflareaccess.com/auth?token=hdr.pay.sig&state=1  ";
    assert(wm_zt_extract_token(cb_url, out, sizeof(out)));
    assert(strcmp(out, "hdr.pay.sig") == 0);

    assert(!wm_zt_extract_token("", out, sizeof(out)));
    assert(!wm_zt_extract_token("not-a-jwt", out, sizeof(out)));
    assert(!wm_zt_extract_token("a..c", out, sizeof(out)));
    assert(!wm_zt_extract_token("a.b.c\r\nInjected: 1", out, sizeof(out)));
    printf("[PASS] zero trust token extract\n");
}

int main(void) {
    assert(wm_net_init().code == WM_OK);
    test_base64_and_config();
    test_routing_and_sniff();
    test_dns_and_nat64();
    test_crypto_and_json_reg();
    test_capsule_varint();
    test_socks5_loopback();
    test_http_proxy_loopback();
    test_wireguard_crypto_and_handshake();
    test_zero_trust_token_extract();
    wm_net_cleanup();
    printf("All warpmux unit tests passed!\n");
    return 0;
}
