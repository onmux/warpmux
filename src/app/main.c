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

#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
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
#include <pthread.h>
#endif

static volatile sig_atomic_t g_interrupted = 0;
static volatile sig_atomic_t g_dns_fail_streak = 0;
static volatile sig_atomic_t g_wg_ready = 0;
static time_t g_dns_grace_until_ts = 0;
static void dns_cache_init_once(void);

static void on_signal(int sig) {
    (void)sig;
    g_interrupted = 1;
}

static void sleep_ms(int ms) {
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
#endif
}

static wm_sock_t upstream_dial(const char *host, uint16_t port, void *ctx) {
    const wm_upstream_t *up = (const wm_upstream_t *)ctx;
    wm_error_t err;
    if (up != NULL && up->kind != WM_UPSTREAM_NONE) {
        return wm_upstream_dial(up, host, port, 10000, &err);
    }
    return wm_tcp_connect(host, port, 10000, &err);
}

static wm_socks_srv_t *start_optional_http_proxy(const wm_ruleset_t *rules,
                                                 wm_socks_dial_fn dial, void *dial_ctx,
                                                 char *out_addr, size_t out_cap) {
    char haddr[128] = {0};
    if (wm_env_get("WARPMUX_HTTP_PROXY", haddr, sizeof(haddr)) != 0 || haddr[0] == '\0') {
        snprintf(haddr, sizeof(haddr), "127.0.0.1:8085");
    }
    if (strcmp(haddr, "off") == 0 || strcmp(haddr, "0") == 0 || strcmp(haddr, "none") == 0) {
        if (out_addr && out_cap > 0) out_addr[0] = '\0';
        return NULL;
    }
    wm_socks_cfg_t hcfg = {
        .bind_addr  = haddr,
        .rules      = rules,
        .sniff_sni  = false,
        .sniff_ms   = 0,
        .proxy_dial = dial,
        .proxy_ctx  = dial_ctx,
        .http_mode  = true
    };
    wm_error_t herr;
    wm_socks_srv_t *hsrv = wm_socks_start(&hcfg, &herr);
    if (hsrv == NULL) {
        WM_LOGW("app", "HTTP proxy failed on %s: %s", haddr, herr.message);
        if (out_addr && out_cap > 0) out_addr[0] = '\0';
        return NULL;
    }
    if (out_addr && out_cap > 0) snprintf(out_addr, out_cap, "%s", haddr);
    return hsrv;
}

static bool start_proxy_listeners(const wm_ruleset_t *rules,
                                  wm_socks_dial_fn dial, void *dial_ctx,
                                  wm_socks_srv_t **primary_out,
                                  wm_socks_srv_t **secondary_out,
                                  char *desc_out, size_t desc_cap,
                                  wm_error_t *err_out) {
    char pmode[32] = {0};
    char haddr[128] = {0};
    char saddr[128] = {0};
    *primary_out = NULL;
    *secondary_out = NULL;
    if (wm_env_get("WARPMUX_PROXY_MODE", pmode, sizeof(pmode)) != 0 || !pmode[0]) {
        snprintf(pmode, sizeof(pmode), "mixed");
    }
    if (wm_env_get("WARPMUX_HTTP_PROXY", haddr, sizeof(haddr)) != 0 || !haddr[0]) {
        snprintf(haddr, sizeof(haddr), "127.0.0.1:8085");
    }
    if (wm_env_get("WARPMUX_SOCKS", saddr, sizeof(saddr)) != 0 || !saddr[0]) {
        snprintf(saddr, sizeof(saddr), "127.0.0.1:8086");
    }
    if (strcmp(pmode, "mixed") == 0) {
        if (strcmp(haddr, "off") == 0 || strcmp(haddr, "0") == 0 || strcmp(haddr, "none") == 0) {
            snprintf(haddr, sizeof(haddr), "127.0.0.1:8085");
        }
        wm_socks_cfg_t mcfg = {
            .bind_addr  = haddr,
            .rules      = rules,
            .sniff_sni  = true,
            .sniff_ms   = 400,
            .proxy_dial = dial,
            .proxy_ctx  = dial_ctx,
            .http_mode  = false,
            .mixed_mode = true
        };
        *primary_out = wm_socks_start(&mcfg, err_out);
        if (!*primary_out) return false;
        snprintf(desc_out, desc_cap, "Mixed (HTTP+SOCKS5) %s", haddr);
        return true;
    }
    if (strcmp(pmode, "http") == 0) {
        if (strcmp(haddr, "off") == 0 || strcmp(haddr, "0") == 0 || strcmp(haddr, "none") == 0) {
            snprintf(haddr, sizeof(haddr), "127.0.0.1:8085");
        }
        wm_socks_cfg_t hcfg = {
            .bind_addr  = haddr,
            .rules      = rules,
            .sniff_sni  = false,
            .sniff_ms   = 0,
            .proxy_dial = dial,
            .proxy_ctx  = dial_ctx,
            .http_mode  = true,
            .mixed_mode = false
        };
        *primary_out = wm_socks_start(&hcfg, err_out);
        if (!*primary_out) return false;
        snprintf(desc_out, desc_cap, "HTTP %s", haddr);
        return true;
    }
    if (strcmp(pmode, "socks5") == 0) {
        if (strcmp(saddr, "off") == 0 || strcmp(saddr, "0") == 0 || strcmp(saddr, "none") == 0) {
            snprintf(saddr, sizeof(saddr), "127.0.0.1:8086");
        }
        wm_socks_cfg_t scfg = {
            .bind_addr  = saddr,
            .rules      = rules,
            .sniff_sni  = true,
            .sniff_ms   = 400,
            .proxy_dial = dial,
            .proxy_ctx  = dial_ctx,
            .http_mode  = false,
            .mixed_mode = false
        };
        *primary_out = wm_socks_start(&scfg, err_out);
        if (!*primary_out) return false;
        snprintf(desc_out, desc_cap, "SOCKS5 %s", saddr);
        return true;
    }
    /* dual: separate HTTP and SOCKS5 listeners */
    wm_socks_cfg_t scfg = {
        .bind_addr  = saddr,
        .rules      = rules,
        .sniff_sni  = true,
        .sniff_ms   = 400,
        .proxy_dial = dial,
        .proxy_ctx  = dial_ctx,
        .http_mode  = false,
        .mixed_mode = false
    };
    *primary_out = wm_socks_start(&scfg, err_out);
    if (!*primary_out) return false;
    char http_used[128] = {0};
    *secondary_out = start_optional_http_proxy(rules, dial, dial_ctx, http_used, sizeof(http_used));
    if (*secondary_out) {
        snprintf(desc_out, desc_cap, "HTTP %s | SOCKS5 %s", http_used, saddr);
    } else {
        snprintf(desc_out, desc_cap, "SOCKS5 %s", saddr);
    }
    return true;
}

static int run_socks5_serve(const wm_ruleset_t *rules, const wm_upstream_t *up) {
    char bind_addr[256];
    if (wm_env_get("WARPMUX_SOCKS", bind_addr, sizeof(bind_addr)) != 0 || bind_addr[0] == '\0') {
        snprintf(bind_addr, sizeof(bind_addr), "127.0.0.1:8086");
    }

    wm_socks_cfg_t cfg = {
        .bind_addr  = bind_addr,
        .rules      = rules,
        .sniff_sni  = true,
        .sniff_ms   = 400,
        .proxy_dial = upstream_dial,
        .proxy_ctx  = (void *)up
    };

    wm_error_t err;
    dns_cache_init_once();
    wm_socks_srv_t *srv = wm_socks_start(&cfg, &err);
    if (srv == NULL) {
        char detail[576];
        wm_err_format(&err, detail, sizeof(detail));
        WM_LOGE("app", "failed to start SOCKS5 server: %s", detail);
        return EXIT_FAILURE;
    }

    char http_addr[128] = {0};
    wm_socks_srv_t *hsrv = start_optional_http_proxy(rules, upstream_dial, (void *)up, http_addr, sizeof(http_addr));
    if (hsrv != NULL) {
        WM_LOGI("app", "HTTP proxy listening on %s | SOCKS5 on %s; press Ctrl+C to stop", http_addr, bind_addr);
    } else {
        WM_LOGI("app", "SOCKS5 proxy listening on %s (port %u); press Ctrl+C to stop",
                bind_addr, (unsigned)wm_socks_port(srv));
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    while (!g_interrupted) {
        sleep_ms(100);
    }

    WM_LOGI("app", "shutting down SOCKS5 server...");
    if (hsrv != NULL) wm_socks_stop(hsrv);
    wm_socks_stop(srv);
    return EXIT_SUCCESS;
}

typedef struct {
    wm_masque_h2_t *h2;
    wm_masque_h3_t *h3;
    wm_wg_t        *wg;
    wm_netstack_t  *ns;
    const wm_upstream_t *up;
    const wm_frag_cfg_t *frag;
#ifdef _WIN32
    CRITICAL_SECTION wg_mu;
#else
    pthread_mutex_t  wg_mu;
#endif
    bool             wg_mu_init;
} tunnel_ctx_t;

static void tctx_wg_lock(tunnel_ctx_t *t) {
    if (!t->wg_mu_init) return;
#ifdef _WIN32
    EnterCriticalSection(&t->wg_mu);
#else
    pthread_mutex_lock(&t->wg_mu);
#endif
}

static void tctx_wg_unlock(tunnel_ctx_t *t) {
    if (!t->wg_mu_init) return;
#ifdef _WIN32
    LeaveCriticalSection(&t->wg_mu);
#else
    pthread_mutex_unlock(&t->wg_mu);
#endif
}

static wm_error_t masque_tx_ip(const uint8_t *ip_pkt, size_t len, void *ctx) {
    tunnel_ctx_t *t = (tunnel_ctx_t *)ctx;
    tctx_wg_lock(t);
    wm_error_t err = t->h2 ? wm_masque_h2_send_ip(t->h2, ip_pkt, len)
                   : t->h3 ? wm_masque_h3_send_ip(t->h3, ip_pkt, len)
                           : wm_errf(WM_ERR_MASQUE, "MASQUE reconnecting");
    tctx_wg_unlock(t);
    return err;
}

static wm_error_t wg_tx_ip(const uint8_t *ip_pkt, size_t len, void *ctx) {
    tunnel_ctx_t *t = (tunnel_ctx_t *)ctx;
    tctx_wg_lock(t);
    wm_error_t err = t->wg ? wm_wg_send_ip(t->wg, ip_pkt, len)
                           : wm_errf(WM_ERR_IO, "WireGuard reconnecting");
    tctx_wg_unlock(t);
    return err;
}

static void tunnel_rx_ip(const uint8_t *ip_pkt, size_t len, void *ctx) {
    tunnel_ctx_t *t = (tunnel_ctx_t *)ctx;
    wm_netstack_inject_ip(t->ns, ip_pkt, len);
}

typedef struct {
    char     host[128];
    char     ip[64];
    time_t   expires_at;
} dns_cache_entry_t;

#define DNS_CACHE_SIZE 128
static dns_cache_entry_t g_dns_cache[DNS_CACHE_SIZE];
static size_t g_dns_cache_next = 0;
#ifdef _WIN32
static CRITICAL_SECTION g_dns_cache_mu;
static bool g_dns_cache_init = false;
static void dns_cache_init_once(void) {
    if (!g_dns_cache_init) {
        InitializeCriticalSection(&g_dns_cache_mu);
        g_dns_cache_init = true;
    }
}
#define DNS_LOCK()   EnterCriticalSection(&g_dns_cache_mu)
#define DNS_UNLOCK() LeaveCriticalSection(&g_dns_cache_mu)
#else
static pthread_mutex_t g_dns_cache_mu = PTHREAD_MUTEX_INITIALIZER;
static void dns_cache_init_once(void) { (void)0; }
#define DNS_LOCK()   pthread_mutex_lock(&g_dns_cache_mu)
#define DNS_UNLOCK() pthread_mutex_unlock(&g_dns_cache_mu)
#endif

static bool dns_cache_lookup(const char *host, char *ip_out, size_t cap) {
    dns_cache_init_once();
    time_t now = time(NULL);
    DNS_LOCK();
    for (size_t i = 0; i < DNS_CACHE_SIZE; i++) {
        if (g_dns_cache[i].host[0] != '\0' &&
            g_dns_cache[i].expires_at >= now &&
            strcmp(g_dns_cache[i].host, host) == 0) {
            snprintf(ip_out, cap, "%s", g_dns_cache[i].ip);
            DNS_UNLOCK();
            return true;
        }
    }
    DNS_UNLOCK();
    return false;
}

static void dns_cache_store(const char *host, const char *ip) {
    dns_cache_init_once();
    DNS_LOCK();
    size_t slot = g_dns_cache_next % DNS_CACHE_SIZE;
    for (size_t i = 0; i < DNS_CACHE_SIZE; i++) {
        if (strcmp(g_dns_cache[i].host, host) == 0) {
            slot = i;
            break;
        }
    }
    if (slot == g_dns_cache_next % DNS_CACHE_SIZE) g_dns_cache_next++;
    snprintf(g_dns_cache[slot].host, sizeof(g_dns_cache[slot].host), "%s", host);
    snprintf(g_dns_cache[slot].ip, sizeof(g_dns_cache[slot].ip), "%s", ip);
    g_dns_cache[slot].expires_at = time(NULL) + 60;
    DNS_UNLOCK();
}

static wm_sock_t tunnel_proxy_dial(const char *host, uint16_t port, void *ctx) {
    tunnel_ctx_t *t = (tunnel_ctx_t *)ctx;
    char resolved[64] = {0};
    const char *dial_ip = host;

    bool is_ip = (strchr(host, ':') != NULL);
    if (!is_ip) {
        is_ip = true;
        for (const char *p = host; *p; p++) {
            if ((*p < '0' || *p > '9') && *p != '.') {
                is_ip = false;
                break;
            }
        }
    }
    if (!is_ip) {
        if (dns_cache_lookup(host, resolved, sizeof(resolved))) {
            if (resolved[0] == '\0' || strcmp(resolved, "-") == 0) {
                return WM_BAD_SOCK;
            }
            dial_ip = resolved;
        } else {
            char ips[4][64];
            size_t cnt = 0;
            wm_error_t derr = wm_netstack_dns_query(t->ns, "1.1.1.1", host, WM_DNS_A, 3500, ips, 4, &cnt);
            if (derr.code == WM_OK && cnt == 0) {
                derr = wm_netstack_dns_query(t->ns, "1.1.1.1", host, WM_DNS_AAAA, 3500, ips, 4, &cnt);
            }
            if (derr.code != WM_OK || cnt == 0) {
                const char *reason = (derr.code != WM_OK && derr.message[0]) ? derr.message : "no A/AAAA records";
                WM_LOGW("app", "in-tunnel DNS failed for %s: %s", host, reason);
                if (derr.code == WM_OK && cnt == 0) {
                    /* Cache negative result briefly to avoid burst retries */
                    dns_cache_store(host, "-");
                }
                if (g_wg_ready && strstr(reason, "timeout") != NULL &&
                    time(NULL) >= g_dns_grace_until_ts) {
                    g_dns_fail_streak++;
                }
                return WM_BAD_SOCK;
            }
            g_dns_fail_streak = 0;
            snprintf(resolved, sizeof(resolved), "%s", ips[0]);
            dns_cache_store(host, resolved);
            dial_ip = resolved;
        }
    }

    wm_error_t err;
    return wm_netstack_dial_tcp(t->ns, dial_ip, port, 10000, &err);
}

static bool env_tls_insecure(bool def_val) {
    char v[16];
    if (wm_env_get("WARPMUX_INSECURE", v, sizeof(v)) == 0 && v[0] != '\0') {
        if (strcmp(v, "1") == 0 || strcmp(v, "true") == 0 || strcmp(v, "yes") == 0) return true;
        if (strcmp(v, "0") == 0 || strcmp(v, "false") == 0 || strcmp(v, "no") == 0) return false;
    }
    if (wm_env_get("WARPMUX_TLS_VERIFY", v, sizeof(v)) == 0 && v[0] != '\0') {
        if (strcmp(v, "1") == 0 || strcmp(v, "true") == 0 || strcmp(v, "yes") == 0) return false;
        if (strcmp(v, "0") == 0 || strcmp(v, "false") == 0 || strcmp(v, "no") == 0) return true;
    }
    return def_val;
}

static uint16_t env_keepalive_secs(uint16_t def_val) {
    char v[16];
    if (wm_env_get("WARPMUX_WG_KEEPALIVE", v, sizeof(v)) == 0 && v[0] != '\0') {
        int s = atoi(v);
        if (s >= 1 && s <= 3600) return (uint16_t)s;
    }
    return def_val;
}

/* 0 = v4, 1 = v6, 2 = both */
static int env_ip_family(void) {
    char v[16];
    if (wm_env_get("WARPMUX_IP", v, sizeof(v)) == 0 && v[0] != '\0') {
        if (strcmp(v, "v6") == 0 || strcmp(v, "6") == 0 || strcmp(v, "ipv6") == 0) return 1;
        if (strcmp(v, "both") == 0 || strcmp(v, "dual") == 0 || strcmp(v, "all") == 0) return 2;
    }
    return 0;
}

static size_t append_masque_v6_seeds(const char *fixed_sni, wm_probe_res_t *out, size_t count, size_t max_out) {
    static const char *const V6_SEEDS[] = {
        "2606:4700:103::",
        "2606:4700:102::",
        "2606:4700:d0::a29f:c602",
        "2606:4700:d1::a29f:c702",
    };
    const size_t nv6 = sizeof(V6_SEEDS) / sizeof(V6_SEEDS[0]);
    for (size_t i = 0; i < nv6 && count < max_out; i++) {
        memset(&out[count], 0, sizeof(out[count]));
        snprintf(out[count].ip, sizeof(out[count].ip), "%s", V6_SEEDS[i]);
        snprintf(out[count].sni, sizeof(out[count].sni), "%s",
                 fixed_sni ? fixed_sni : WM_MASQUE_DEFAULT_SNI);
        out[count].port = 443;
        count++;
    }
    return count;
}

static size_t resolve_masque_candidates(const wm_frag_cfg_t *frag,
                                        wm_probe_res_t *out, size_t max_out) {
    if (out == NULL || max_out == 0) return 0;

    char peer_ovr[128] = {0};
    char sni_ovr[128] = {0};
    (void)wm_env_get("WARPMUX_MASQUE_SNI", sni_ovr, sizeof(sni_ovr));
    const char *fixed_sni = sni_ovr[0] ? sni_ovr : NULL;

    if ((wm_env_get("WARPMUX_MASQUE_PEER", peer_ovr, sizeof(peer_ovr)) == 0 && peer_ovr[0]) ||
        (wm_env_get("WARPMUX_PEER", peer_ovr, sizeof(peer_ovr)) == 0 && peer_ovr[0])) {
        char ip[64] = {0};
        uint16_t port = 443;
        if (wm_parse_host_port(peer_ovr, ip, sizeof(ip), &port)) {
            memset(&out[0], 0, sizeof(out[0]));
            snprintf(out[0].ip, sizeof(out[0].ip), "%s", ip);
            snprintf(out[0].sni, sizeof(out[0].sni), "%s",
                     fixed_sni ? fixed_sni : WM_MASQUE_DEFAULT_SNI);
            out[0].port = port ? port : 443;
            out[0].ok = true;
            WM_LOGI("app", "using forced MASQUE peer %s:%u (sni=%s)",
                    out[0].ip, (unsigned)out[0].port, out[0].sni);
            return 1;
        }
    }

    int ip_fam = env_ip_family();
    bool insec = env_tls_insecure(true);
    if (ip_fam == 1) {
        WM_LOGI("app", "IP family=v6; using Cloudflare MASQUE IPv6 gateways");
        return append_masque_v6_seeds(fixed_sni, out, 0, max_out);
    }

    WM_LOGI("app", "scanning Cloudflare MASQUE /24 gateways (162.159.198.0/24, 162.159.199.0/24)...");
    size_t n = wm_prober_scan_masque(443, fixed_sni, true, insec, 3000, frag, out, max_out);
    if (n > 0) {
        if (ip_fam == 2) n = append_masque_v6_seeds(fixed_sni, out, n, max_out);
        return n;
    }

    WM_LOGW("app", "MASQUE /24 scan found no pinned gateway; falling back to default seeds");
    const char *seeds[8];
    size_t nseeds = wm_prober_seeds(seeds, 8);
    size_t cnt = nseeds < max_out ? nseeds : max_out;
    for (size_t i = 0; i < cnt; i++) {
        memset(&out[i], 0, sizeof(out[i]));
        snprintf(out[i].ip, sizeof(out[i].ip), "%s", seeds[i]);
        snprintf(out[i].sni, sizeof(out[i].sni), "%s",
                 fixed_sni ? fixed_sni : WM_MASQUE_DEFAULT_SNI);
        out[i].port = 443;
    }
    if (ip_fam == 2) cnt = append_masque_v6_seeds(fixed_sni, out, cnt, max_out);
    return cnt;
}

static wm_masque_h2_t *connect_h2_rotating(wm_masque_h2_cfg_t *cfg,
                                           const wm_probe_res_t *cands, size_t ncands,
                                           size_t start_idx, size_t *used_idx,
                                           char *used_ip, size_t used_ip_cap,
                                           uint16_t *used_port,
                                           wm_error_t *err_out) {
    wm_masque_h2_t *last = NULL;
    wm_error_t last_err = wm_err_ok();
    for (size_t step = 0; step < ncands; step++) {
        size_t i = (start_idx + step) % ncands;
        cfg->peer_ip = cands[i].ip;
        cfg->port    = cands[i].port ? cands[i].port : 443;
        if (cands[i].sni[0]) cfg->sni = cands[i].sni;

        wm_error_t err = wm_err_ok();
        wm_masque_h2_t *s = wm_masque_h2_connect(cfg, &err);
        int st = wm_masque_h2_status(s);
        if (s != NULL && st != 400 && st != 0) {
            snprintf(used_ip, used_ip_cap, "%s", cands[i].ip);
            if (used_port) *used_port = cfg->port;
            if (used_idx) *used_idx = i;
            if (used_idx) *used_idx = i;
            if (last) wm_masque_h2_close(last);
            if (err_out) *err_out = wm_err_ok();
            return s;
        }
        if (s != NULL) {
            WM_LOGI("app", "MASQUE endpoint %s:%u returned HTTP %d; trying next IP...",
                    cands[i].ip, (unsigned)cfg->port, st);
            if (last) wm_masque_h2_close(last);
            last = s;
            snprintf(used_ip, used_ip_cap, "%s", cands[i].ip);
            if (used_port) *used_port = cfg->port;
        } else {
            last_err = err;
        }
    }
    if (err_out) *err_out = last_err;
    return last;
}

static int run_masque_h2_tunnel(const wm_identity_t *id, bool has_id,
                                const wm_ruleset_t *rules, const wm_upstream_t *up,
                                const wm_frag_cfg_t *frag) {
    if (!wm_masque_h2_supported()) {
        WM_LOGE("app", "HTTP/2 MASQUE requires nghttp2");
        return EXIT_FAILURE;
    }
    if (!wm_netstack_supported()) {
        WM_LOGE("app", "userspace tunnel requires lwIP (place lwip in third_party/lwip and rebuild)");
        return EXIT_FAILURE;
    }
    if (!has_id || id == NULL || !id->cert_pem || !id->cert_pem[0] || !id->key_pem || !id->key_pem[0]) {
        WM_LOGE("app", "missing MASQUE mTLS certificate/key");
        return EXIT_FAILURE;
    }

    wm_probe_res_t cands[4];
    size_t ncands = resolve_masque_candidates(frag, cands, 4);
    if (ncands == 0) {
        WM_LOGE("app", "no MASQUE endpoints found");
        return EXIT_FAILURE;
    }

    tunnel_ctx_t tctx = { .h2 = NULL, .wg = NULL, .ns = NULL, .up = up, .frag = frag, .wg_mu_init = true };
#ifdef _WIN32
    InitializeCriticalSection(&tctx.wg_mu);
#else
    pthread_mutex_init(&tctx.wg_mu, NULL);
#endif
    wm_netstack_cfg_t ncfg = {
        .local_ipv4 = (has_id && id->ipv4 && id->ipv4[0]) ? id->ipv4 : "172.16.0.2",
        .local_ipv6 = (has_id && id->ipv6) ? id->ipv6 : NULL,
        .mtu        = 1280,
        .tx_ip      = masque_tx_ip,
        .tx_ctx     = &tctx
    };
    wm_error_t err = wm_err_ok();
    tctx.ns = wm_netstack_start(&ncfg, &err);
    if (tctx.ns == NULL) {
        WM_LOGE("app", "netstack start failed: %s", err.message);
        return EXIT_FAILURE;
    }

    wm_masque_h2_cfg_t hcfg = {
        .peer_ip         = cands[0].ip,
        .port            = cands[0].port ? cands[0].port : 443,
        .sni             = cands[0].sni[0] ? cands[0].sni : WM_MASQUE_DEFAULT_SNI,
        .authority       = "cloudflareaccess.com",
        .path            = "/",
        .client_cert_pem = id->cert_pem,
        .client_key_pem  = id->key_pem,
        .insecure        = env_tls_insecure(true),
        .timeout_ms      = 5000,
        .upstream        = (up && up->kind != WM_UPSTREAM_NONE) ? up : NULL,
        .frag            = frag ? *frag : wm_frag_disabled(),
        .on_packet       = tunnel_rx_ip,
        .on_packet_ctx   = &tctx
    };
    char used_peer[64] = {0};
    uint16_t used_port = 443;
    size_t used_idx = 0;
    tctx.h2 = connect_h2_rotating(&hcfg, cands, ncands, 0, &used_idx,
                                  used_peer, sizeof(used_peer), &used_port, &err);
    if (tctx.h2 == NULL || wm_masque_h2_status(tctx.h2) != 200) {
        WM_LOGE("app", "MASQUE H2 connect failed (status=%d): %s",
                wm_masque_h2_status(tctx.h2), err.message);
        if (tctx.h2) wm_masque_h2_close(tctx.h2);
        wm_netstack_stop(tctx.ns);
        return EXIT_FAILURE;
    }
    wm_log_set_ctx("h2", "tcp", "UP");
    WM_LOGI("app", "MASQUE H2 tunnel connected to %s:%u (status=%d, sni=%s)",
            used_peer[0] ? used_peer : cands[0].ip, (unsigned)used_port,
            wm_masque_h2_status(tctx.h2), hcfg.sni);

    dns_cache_init_once();
    wm_socks_srv_t *srv = NULL, *hsrv = NULL;
    char proxy_desc[256] = {0};
    if (!start_proxy_listeners(rules, tunnel_proxy_dial, &tctx, &srv, &hsrv,
                               proxy_desc, sizeof(proxy_desc), &err)) {
        WM_LOGE("app", "proxy start failed: %s", err.message);
        wm_masque_h2_close(tctx.h2);
        wm_netstack_stop(tctx.ns);
        return EXIT_FAILURE;
    }
    WM_LOGI("app", "warpmux MASQUE H2 tunnel | %s", proxy_desc);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    while (!g_interrupted) {
        wm_netstack_poll(tctx.ns, 10);
        if (wm_masque_h2_pump(tctx.h2) != 0) {
            if (g_interrupted) break;
            wm_log_set_ctx("h2", "tcp", "RECONNECT");
            WM_LOGW("app", "MASQUE H2 session ended; reconnecting...");
            tctx_wg_lock(&tctx);
            wm_masque_h2_t *old_h2 = tctx.h2;
            tctx.h2 = NULL;
            tctx_wg_unlock(&tctx);
            if (old_h2) wm_masque_h2_close(old_h2);

            for (int w = 0; w < 20 && !g_interrupted; w++) {
                wm_netstack_poll(tctx.ns, 50);
            }
            if (g_interrupted) break;

            size_t next_idx = (ncands > 1) ? ((used_idx + 1) % ncands) : 0;
            wm_masque_h2_t *new_h2 = connect_h2_rotating(&hcfg, cands, ncands,
                                                         next_idx, &used_idx,
                                                         used_peer, sizeof(used_peer),
                                                         &used_port, &err);
            if (new_h2 == NULL || wm_masque_h2_status(new_h2) != 200) {
                if (new_h2) wm_masque_h2_close(new_h2);
                ncands = resolve_masque_candidates(frag, cands, 4);
                if (ncands > 0) {
                    new_h2 = connect_h2_rotating(&hcfg, cands, ncands,
                                                 0, &used_idx,
                                                 used_peer, sizeof(used_peer),
                                                 &used_port, &err);
                }
            }
            if (new_h2 != NULL && wm_masque_h2_status(new_h2) == 200) {
                tctx_wg_lock(&tctx);
                tctx.h2 = new_h2;
                tctx_wg_unlock(&tctx);
                wm_log_set_ctx("h2", "tcp", "UP");
                WM_LOGI("app", "MASQUE H2 tunnel reconnected to %s:%u",
                        used_peer[0] ? used_peer : cands[0].ip, (unsigned)used_port);
            } else {
                if (new_h2) wm_masque_h2_close(new_h2);
                WM_LOGE("app", "MASQUE H2 reconnect failed: %s", err.message);
                break;
            }
        }
    }

    wm_socks_stop(srv);
    tctx_wg_lock(&tctx);
    wm_masque_h2_t *final_h2 = tctx.h2;
    tctx.h2 = NULL;
    tctx_wg_unlock(&tctx);
    if (final_h2) wm_masque_h2_close(final_h2);
    wm_netstack_stop(tctx.ns);
    return EXIT_SUCCESS;
}

static wm_masque_h3_t *connect_h3_rotating(wm_masque_h3_cfg_t *cfg,
                                           const wm_probe_res_t *cands, size_t ncands,
                                           size_t start_idx, size_t *used_idx,
                                           char *used_ip, size_t used_ip_cap,
                                           uint16_t *used_port,
                                           wm_error_t *err_out) {
    static const uint16_t k_h3_ports[] = { 443, 8095, 8443, 4443, 500, 1701, 4500 };
    char forced_peer[128] = {0};
    bool has_forced = ((wm_env_get("WARPMUX_MASQUE_PEER", forced_peer, sizeof(forced_peer)) == 0 && forced_peer[0]) ||
                       (wm_env_get("WARPMUX_PEER", forced_peer, sizeof(forced_peer)) == 0 && forced_peer[0]));
    size_t nports = has_forced ? 1 : (sizeof(k_h3_ports) / sizeof(k_h3_ports[0]));

    wm_masque_h3_t *last = NULL;
    wm_error_t last_err = wm_err_ok();
    for (size_t pi = 0; pi < nports; pi++) {
        for (size_t step = 0; step < ncands; step++) {
            size_t i = (start_idx + step) % ncands;
            cfg->peer_ip = cands[i].ip;
            cfg->port    = has_forced ? (cands[i].port ? cands[i].port : 443) : k_h3_ports[pi];
            if (cands[i].sni[0]) cfg->sni = cands[i].sni;

            wm_error_t err = wm_err_ok();
            wm_masque_h3_t *s = wm_masque_h3_connect(cfg, &err);
            int st = wm_masque_h3_status(s);
            if (s != NULL && st != 400 && st != 0) {
                snprintf(used_ip, used_ip_cap, "%s", cands[i].ip);
                if (used_port) *used_port = cfg->port;
                if (used_idx) *used_idx = i;
                if (last) wm_masque_h3_close(last);
                if (err_out) *err_out = wm_err_ok();
                return s;
            }
            if (s != NULL) {
                WM_LOGI("app", "MASQUE H3 endpoint %s:%u returned HTTP %d; trying next...",
                        cands[i].ip, (unsigned)cfg->port, st);
                if (last) wm_masque_h3_close(last);
                last = s;
                snprintf(used_ip, used_ip_cap, "%s", cands[i].ip);
                if (used_port) *used_port = cfg->port;
            } else {
                last_err = err;
            }
        }
    }
    if (err_out) *err_out = last_err;
    return last;
}

static int run_masque_h3_tunnel(const wm_identity_t *id, bool has_id,
                                const wm_ruleset_t *rules, const wm_upstream_t *up,
                                const wm_frag_cfg_t *frag) {
    if (!wm_masque_h3_supported()) {
        WM_LOGE("app", "HTTP/3 MASQUE requires ngtcp2 + nghttp3");
        return EXIT_FAILURE;
    }
    if (!wm_netstack_supported()) {
        WM_LOGE("app", "userspace tunnel requires lwIP (place lwip in third_party/lwip and rebuild)");
        return EXIT_FAILURE;
    }
    if (!has_id || id == NULL || !id->cert_pem || !id->cert_pem[0] || !id->key_pem || !id->key_pem[0]) {
        WM_LOGE("app", "missing MASQUE mTLS certificate/key");
        return EXIT_FAILURE;
    }

    wm_probe_res_t cands[8];
    size_t ncands = resolve_masque_candidates(frag, cands, 8);
    if (ncands == 0) {
        WM_LOGE("app", "no MASQUE endpoints found");
        return EXIT_FAILURE;
    }

    tunnel_ctx_t tctx = { .h2 = NULL, .h3 = NULL, .wg = NULL, .ns = NULL, .up = up, .frag = frag, .wg_mu_init = true };
#ifdef _WIN32
    InitializeCriticalSection(&tctx.wg_mu);
#else
    pthread_mutex_init(&tctx.wg_mu, NULL);
#endif
    wm_netstack_cfg_t ncfg = {
        .local_ipv4 = (has_id && id->ipv4 && id->ipv4[0]) ? id->ipv4 : "172.16.0.2",
        .local_ipv6 = (has_id && id->ipv6) ? id->ipv6 : NULL,
        .mtu        = 1280,
        .tx_ip      = masque_tx_ip,
        .tx_ctx     = &tctx
    };
    wm_error_t err = wm_err_ok();
    tctx.ns = wm_netstack_start(&ncfg, &err);
    if (tctx.ns == NULL) {
        WM_LOGE("app", "netstack start failed: %s", err.message);
        return EXIT_FAILURE;
    }

    wm_masque_h3_cfg_t hcfg = {
        .peer_ip         = cands[0].ip,
        .port            = cands[0].port ? cands[0].port : 443,
        .sni             = cands[0].sni[0] ? cands[0].sni : WM_MASQUE_DEFAULT_SNI,
        .authority       = "cloudflareaccess.com",
        .path            = "/",
        .client_cert_pem = id->cert_pem,
        .client_key_pem  = id->key_pem,
        .insecure        = env_tls_insecure(true),
        .timeout_ms      = 10000,
        .on_packet       = tunnel_rx_ip,
        .on_packet_ctx   = &tctx
    };
    char used_peer[64] = {0};
    uint16_t used_port = 443;
    size_t used_idx = 0;
    tctx.h3 = connect_h3_rotating(&hcfg, cands, ncands, 0, &used_idx,
                                  used_peer, sizeof(used_peer), &used_port, &err);
    if (tctx.h3 == NULL || wm_masque_h3_status(tctx.h3) != 200) {
        WM_LOGE("app", "MASQUE H3 connect failed (status=%d): %s",
                wm_masque_h3_status(tctx.h3), err.message);
        if (tctx.h3) wm_masque_h3_close(tctx.h3);
        wm_netstack_stop(tctx.ns);
        return EXIT_FAILURE;
    }
    wm_log_set_ctx("h3", "qudp", "UP");
    WM_LOGI("app", "MASQUE H3 tunnel connected to %s:%u (status=%d, sni=%s)",
            used_peer[0] ? used_peer : cands[0].ip, (unsigned)used_port,
            wm_masque_h3_status(tctx.h3), hcfg.sni);

    dns_cache_init_once();
    wm_socks_srv_t *srv = NULL, *hsrv = NULL;
    char proxy_desc[256] = {0};
    if (!start_proxy_listeners(rules, tunnel_proxy_dial, &tctx, &srv, &hsrv,
                               proxy_desc, sizeof(proxy_desc), &err)) {
        WM_LOGE("app", "proxy start failed: %s", err.message);
        wm_masque_h3_close(tctx.h3);
        wm_netstack_stop(tctx.ns);
        return EXIT_FAILURE;
    }
    WM_LOGI("app", "warpmux MASQUE H3 tunnel | %s", proxy_desc);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    while (!g_interrupted) {
        wm_netstack_poll(tctx.ns, 10);
        if (wm_masque_h3_pump(tctx.h3) != 0) {
            if (g_interrupted) break;
            wm_log_set_ctx("h3", "qudp", "RECONNECT");
            WM_LOGW("app", "MASQUE H3 session ended; reconnecting...");
            tctx_wg_lock(&tctx);
            wm_masque_h3_t *old_h3 = tctx.h3;
            tctx.h3 = NULL;
            tctx_wg_unlock(&tctx);
            if (old_h3) wm_masque_h3_close(old_h3);

            for (int w = 0; w < 20 && !g_interrupted; w++) {
                wm_netstack_poll(tctx.ns, 50);
            }
            if (g_interrupted) break;

            size_t next_idx = (ncands > 1) ? ((used_idx + 1) % ncands) : 0;
            wm_masque_h3_t *new_h3 = connect_h3_rotating(&hcfg, cands, ncands,
                                                         next_idx, &used_idx,
                                                         used_peer, sizeof(used_peer),
                                                         &used_port, &err);
            if (new_h3 == NULL || wm_masque_h3_status(new_h3) != 200) {
                if (new_h3) wm_masque_h3_close(new_h3);
                ncands = resolve_masque_candidates(frag, cands, 4);
                if (ncands > 0) {
                    new_h3 = connect_h3_rotating(&hcfg, cands, ncands,
                                                 0, &used_idx,
                                                 used_peer, sizeof(used_peer),
                                                 &used_port, &err);
                }
            }
            if (new_h3 != NULL && wm_masque_h3_status(new_h3) == 200) {
                tctx_wg_lock(&tctx);
                tctx.h3 = new_h3;
                tctx_wg_unlock(&tctx);
                wm_log_set_ctx("h3", "qudp", "UP");
                WM_LOGI("app", "MASQUE H3 tunnel reconnected to %s:%u",
                        used_peer[0] ? used_peer : cands[0].ip, (unsigned)used_port);
            } else {
                if (new_h3) wm_masque_h3_close(new_h3);
                WM_LOGE("app", "MASQUE H3 reconnect failed: %s", err.message);
                break;
            }
        }
    }

    wm_socks_stop(srv);
    tctx_wg_lock(&tctx);
    wm_masque_h3_t *final_h3 = tctx.h3;
    tctx.h3 = NULL;
    tctx_wg_unlock(&tctx);
    if (final_h3) wm_masque_h3_close(final_h3);
    wm_netstack_stop(tctx.ns);
    return EXIT_SUCCESS;
}

static bool identity_has_wg_keys(const wm_identity_t *id) {
    if (!id) return false;
    uint8_t acc_priv = 0, acc_pub = 0;
    for (size_t i = 0; i < 32; i++) {
        acc_priv |= id->wg_private_key[i];
        acc_pub  |= id->wg_peer_public_key[i];
    }
    return acc_priv != 0 && acc_pub != 0;
}

static wm_noize_cfg_t load_noize_cfg(void) {
    char prof[64] = {0};
    if (wm_env_get("WARPMUX_NOIZE", prof, sizeof(prof)) == 0 && prof[0] != '\0') {
        return wm_noize_from_profile(prof);
    }
    return wm_noize_from_profile("balanced");
}

static wm_error_t resolve_wg_peer_ex(const wm_identity_t *id, const wm_noize_cfg_t *noize,
                                     const char *exclude_ip, uint16_t exclude_port,
                                     char *ip_out, size_t ip_cap,
                                     uint16_t *port_out, uint32_t *rtt_out) {
    char override[128] = {0};
    if ((wm_env_get("WARPMUX_WG_PEER", override, sizeof(override)) == 0 && override[0]) ||
        (wm_env_get("WARPMUX_PEER", override, sizeof(override)) == 0 && override[0])) {
        uint16_t p = 2408;
        if (wm_parse_host_port(override, ip_out, ip_cap, &p)) {
            *port_out = p ? p : 2408;
            if (rtt_out) *rtt_out = 0;
            return wm_err_ok();
        }
    }

    wm_log_set_ctx("wg", "udp", "SCAN");
    WM_LOGI("app", "probing Cloudflare WARP WireGuard UDP endpoints...");
    wm_probe_res_t best;
    wm_error_t err = wm_wg_probe_fastest_ex(id->wg_private_key, id->wg_peer_public_key,
                                            id->client_id, true, noize, 1500,
                                            exclude_ip, exclude_port, &best);
    if (err.code == WM_OK) {
        snprintf(ip_out, ip_cap, "%s", best.ip);
        *port_out = best.port;
        if (rtt_out) *rtt_out = best.rtt_ms;
        return wm_err_ok();
    }

    if (id->assigned_endpoint && id->assigned_endpoint[0]) {
        uint16_t p = 2408;
        if (wm_parse_host_port(id->assigned_endpoint, ip_out, ip_cap, &p)) {
            *port_out = p ? p : 2408;
            if (rtt_out) *rtt_out = 0;
            return wm_err_ok();
        }
    }
    return err;
}

static wm_error_t resolve_wg_peer(const wm_identity_t *id, const wm_noize_cfg_t *noize,
                                  char *ip_out, size_t ip_cap,
                                  uint16_t *port_out, uint32_t *rtt_out) {
    return resolve_wg_peer_ex(id, noize, NULL, 0, ip_out, ip_cap, port_out, rtt_out);
}

static int run_wg_tunnel(wm_identity_t *id, bool *has_id, const char *cfg_path,
                         const wm_ruleset_t *rules, const wm_upstream_t *up,
                         const wm_frag_cfg_t *frag) {
    if (!wm_netstack_supported()) {
        WM_LOGE("app", "userspace tunnel requires lwIP (place lwip in third_party/lwip and rebuild)");
        return EXIT_FAILURE;
    }

    const wm_upstream_t *u = (up && up->kind != WM_UPSTREAM_NONE) ? up : NULL;
    if (!*has_id || !identity_has_wg_keys(id)) {
        WM_LOGI("app", "no WireGuard identity found; registering new WARP device...");
        wm_identity_free(id);
        wm_identity_init(id);
        wm_error_t rerr = wm_api_register_warp(false, NULL, true, u, frag, id);
        if (rerr.code != WM_OK) {
            WM_LOGE("app", "WARP registration failed: %s", rerr.message);
            return EXIT_FAILURE;
        }
        *has_id = true;
        if (cfg_path && cfg_path[0]) {
            (void)wm_config_save(cfg_path, id);
            WM_LOGI("app", "saved new WARP identity to %s", cfg_path);
        }
    }

    wm_noize_cfg_t noize = load_noize_cfg();
    WM_LOGI("app", "WireGuard noize profile: %s", noize.name ? noize.name : "off");
    char peer_ip[64] = {0};
    uint16_t peer_port = 2408;
    uint32_t probe_rtt = 0;
    wm_error_t err = resolve_wg_peer(id, &noize, peer_ip, sizeof(peer_ip), &peer_port, &probe_rtt);
    if (err.code != WM_OK) {
        WM_LOGE("app", "WireGuard endpoint probe failed: %s", err.message);
        return EXIT_FAILURE;
    }
    WM_LOGI("app", "selected WireGuard endpoint %s:%u (RTT=%u ms)",
            peer_ip, (unsigned)peer_port, (unsigned)probe_rtt);

    tunnel_ctx_t tctx = { .h2 = NULL, .wg = NULL, .ns = NULL, .up = up, .frag = frag };
    wm_netstack_cfg_t ncfg = {
        .local_ipv4 = (id->ipv4 && id->ipv4[0]) ? id->ipv4 : "172.16.0.2",
        .local_ipv6 = id->ipv6,
        .mtu        = 1280,
        .tx_ip      = wg_tx_ip,
        .tx_ctx     = &tctx
    };
    tctx.ns = wm_netstack_start(&ncfg, &err);
    if (tctx.ns == NULL) {
        WM_LOGE("app", "netstack start failed: %s", err.message);
        return EXIT_FAILURE;
    }

    wm_wg_cfg_t wcfg = {
        .peer_ip              = peer_ip,
        .port                 = peer_port,
        .local_ipv4           = ncfg.local_ipv4,
        .use_client_id        = true,
        .persistent_keepalive = env_keepalive_secs(5),
        .timeout_ms           = 7500,
        .noize                = noize,
        .on_packet            = tunnel_rx_ip,
        .on_packet_ctx        = &tctx
    };
    memcpy(wcfg.local_private_key, id->wg_private_key, 32);
    memcpy(wcfg.peer_public_key, id->wg_peer_public_key, 32);
    memcpy(wcfg.client_id, id->client_id, 3);

    tctx.wg = wm_wg_connect(&wcfg, &err);
    char forced_noize[64] = {0};
    bool has_forced_noize = (wm_env_get("WARPMUX_NOIZE", forced_noize, sizeof(forced_noize)) == 0 &&
                             forced_noize[0] != '\0');
    if (tctx.wg == NULL && !has_forced_noize) {
        static const char *const k_fallbacks[] = { "gfw", "firewall", "aggressive", "light" };
        for (size_t fi = 0; fi < sizeof(k_fallbacks) / sizeof(k_fallbacks[0]) && tctx.wg == NULL; fi++) {
            WM_LOGW("app", "WireGuard handshake with profile '%s' timed out; trying '%s'...",
                    wcfg.noize.name ? wcfg.noize.name : "off", k_fallbacks[fi]);
            wcfg.noize = wm_noize_from_profile(k_fallbacks[fi]);
            tctx.wg = wm_wg_connect(&wcfg, &err);
        }
    }
    if (tctx.wg == NULL) {
        WM_LOGE("app", "WireGuard handshake failed: %s", err.message);
        wm_netstack_stop(tctx.ns);
#ifdef _WIN32
        DeleteCriticalSection(&tctx.wg_mu);
#else
        pthread_mutex_destroy(&tctx.wg_mu);
#endif
        return EXIT_FAILURE;
    }
    wm_log_set_ctx("wg", "udp", "UP");
    WM_LOGI("app", "WireGuard tunnel established with %s:%u", peer_ip, (unsigned)peer_port);

    dns_cache_init_once();
    wm_socks_srv_t *srv = NULL, *hsrv = NULL;
    char proxy_desc[256] = {0};
    if (!start_proxy_listeners(rules, tunnel_proxy_dial, &tctx, &srv, &hsrv,
                               proxy_desc, sizeof(proxy_desc), &err)) {
        WM_LOGE("app", "proxy start failed: %s", err.message);
        wm_wg_close(tctx.wg);
        wm_netstack_stop(tctx.ns);
#ifdef _WIN32
        DeleteCriticalSection(&tctx.wg_mu);
#else
        pthread_mutex_destroy(&tctx.wg_mu);
#endif
        return EXIT_FAILURE;
    }
    WM_LOGI("app", "warpmux WireGuard tunnel | %s", proxy_desc);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    int fail_streak = 0;
    int stale_events = 0;
    time_t last_reconnect_ts = time(NULL);
    g_dns_fail_streak = 0;
    g_dns_grace_until_ts = time(NULL) + 20;
    g_wg_ready = 1;
    while (!g_interrupted) {
        wm_netstack_poll(tctx.ns, 5);
        bool dns_stalled = (g_dns_fail_streak >= 8 && time(NULL) >= g_dns_grace_until_ts);
        if (dns_stalled || wm_wg_pump(tctx.wg) != 0) {
            if (g_interrupted) break;
            time_t now_ts = time(NULL);
            if (now_ts - last_reconnect_ts > 60) {
                stale_events = 0;
            }
            stale_events++;
            last_reconnect_ts = now_ts;
            g_wg_ready = 0;
            g_dns_fail_streak = 0;
            wm_log_set_ctx("wg", "udp", "RECONNECT");
            if (dns_stalled) {
                WM_LOGW("app", "in-tunnel DNS stalled (8 timeouts); rotating WireGuard peer...");
            } else {
                WM_LOGW("app", "WireGuard tunnel stalled; reconnecting (rotate=%s)...",
                        (stale_events >= 2) ? "yes" : "no");
            }
            tctx_wg_lock(&tctx);
            wm_wg_t *old_wg = tctx.wg;
            tctx.wg = NULL;
            tctx_wg_unlock(&tctx);
            wm_wg_close(old_wg);

            wm_wg_t *new_wg = NULL;
            while (!g_interrupted && new_wg == NULL) {
                fail_streak++;
                if (dns_stalled || stale_events >= 2 || fail_streak >= 2) {
                    char next_ip[64] = {0};
                    uint16_t next_port = peer_port;
                    uint32_t next_rtt = 0;
                    wm_wg_peer_cooldown_add(peer_ip, peer_port, 180);
                    if (resolve_wg_peer_ex(id, &wcfg.noize, peer_ip, peer_port,
                                           next_ip, sizeof(next_ip),
                                           &next_port, &next_rtt).code == WM_OK) {
                        snprintf(peer_ip, sizeof(peer_ip), "%s", next_ip);
                        peer_port = next_port;
                        wcfg.port = peer_port;
                    }
                }
                new_wg = wm_wg_connect(&wcfg, &err);
                if (new_wg == NULL && !has_forced_noize) {
                    static const char *const k_fallbacks[] = { "gfw", "firewall", "aggressive", "light", "balanced" };
                    for (size_t fi = 0; fi < sizeof(k_fallbacks) / sizeof(k_fallbacks[0]) && new_wg == NULL && !g_interrupted; fi++) {
                        wcfg.noize = wm_noize_from_profile(k_fallbacks[fi]);
                        new_wg = wm_wg_connect(&wcfg, &err);
                    }
                }
                if (new_wg == NULL && !g_interrupted) {
                    WM_LOGW("app", "WireGuard reconnect failed (%s); retrying in 2s...", err.message);
                    sleep_ms(2000);
                }
            }
            if (new_wg == NULL) break;
            fail_streak = 0;
            tctx_wg_lock(&tctx);
            tctx.wg = new_wg;
            tctx_wg_unlock(&tctx);
            g_dns_fail_streak = 0;
            g_dns_grace_until_ts = time(NULL) + 20;
            g_wg_ready = 1;
            wm_log_set_ctx("wg", "udp", "UP");
            WM_LOGI("app", "WireGuard tunnel re-established with %s:%u", peer_ip, (unsigned)peer_port);
        }
    }
    g_wg_ready = 0;
    if (hsrv != NULL) wm_socks_stop(hsrv);
    wm_socks_stop(srv);
    tctx_wg_lock(&tctx);
    wm_wg_t *fin_wg = tctx.wg;
    tctx.wg = NULL;
    tctx_wg_unlock(&tctx);
    wm_wg_close(fin_wg);
    wm_netstack_stop(tctx.ns);
#ifdef _WIN32
    DeleteCriticalSection(&tctx.wg_mu);
#else
    pthread_mutex_destroy(&tctx.wg_mu);
#endif
    return EXIT_SUCCESS;
}

static uint16_t inet_csum16(const uint8_t *data, size_t len, uint32_t init) {
    uint32_t sum = init;
    while (len > 1) {
        sum += ((uint32_t)data[0] << 8) | (uint32_t)data[1];
        data += 2;
        len -= 2;
    }
    if (len == 1) {
        sum += ((uint32_t)data[0] << 8);
    }
    while (sum >> 16) {
        sum = (sum & 0xffffu) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xffffu);
}

typedef struct {
    bool     got_dns;
    uint16_t tx_id;
    char     ips[4][64];
    size_t   ip_count;
} wg_test_rx_t;

static void wg_test_on_packet(const uint8_t *ip_pkt, size_t len, void *ctx) {
    wg_test_rx_t *rx = (wg_test_rx_t *)ctx;
    if (!rx || len < 28) return;
    if (((ip_pkt[0] >> 4) & 0x0fu) != 4) return;
    size_t ihl = (size_t)(ip_pkt[0] & 0x0fu) * 4;
    if (ihl < 20 || len < ihl + 8) return;
    if (ip_pkt[9] != 17) return; /* UDP */
    size_t udp_len = ((size_t)ip_pkt[ihl + 4] << 8) | (size_t)ip_pkt[ihl + 5];
    if (udp_len < 8 || ihl + udp_len > len) return;

    const uint8_t *dns = ip_pkt + ihl + 8;
    size_t dns_len = udp_len - 8;
    size_t cnt = wm_dns_parse_ips(dns, dns_len, rx->tx_id, rx->ips, 4);
    if (cnt > 0) {
        rx->ip_count = cnt;
        rx->got_dns = true;
    }
}

static int run_wg_test(wm_identity_t *id, bool *has_id, const char *cfg_path,
                       const wm_upstream_t *up, const wm_frag_cfg_t *frag) {
    const wm_upstream_t *u = (up && up->kind != WM_UPSTREAM_NONE) ? up : NULL;
    if (!*has_id || !identity_has_wg_keys(id)) {
        printf("No WireGuard identity found; registering WARP device...\n");
        wm_identity_free(id);
        wm_identity_init(id);
        wm_error_t rerr = wm_api_register_warp(false, NULL, true, u, frag, id);
        if (rerr.code != WM_OK) {
            printf("WARP register error: %s\n", rerr.message);
            return EXIT_FAILURE;
        }
        *has_id = true;
        if (cfg_path && cfg_path[0]) {
            (void)wm_config_save(cfg_path, id);
        }
    }

    wm_noize_cfg_t noize = load_noize_cfg();
    printf("WireGuard noize profile: %s\n", noize.name ? noize.name : "off");
    char peer_ip[64] = {0};
    uint16_t peer_port = 2408;
    uint32_t rtt = 0;
    wm_error_t err = resolve_wg_peer(id, &noize, peer_ip, sizeof(peer_ip), &peer_port, &rtt);
    if (err.code != WM_OK) {
        printf("WireGuard probe error: %s\n", err.message);
        return EXIT_FAILURE;
    }
    printf("WireGuard peer: %s:%u (probe RTT=%u ms)\n", peer_ip, (unsigned)peer_port, (unsigned)rtt);

    wg_test_rx_t rx_state;
    memset(&rx_state, 0, sizeof(rx_state));
    rx_state.tx_id = 0x5747;

    wm_wg_cfg_t wcfg = {
        .peer_ip              = peer_ip,
        .port                 = peer_port,
        .use_client_id        = true,
        .persistent_keepalive = env_keepalive_secs(25),
        .timeout_ms           = 5000,
        .noize                = noize,
        .on_packet            = wg_test_on_packet,
        .on_packet_ctx        = &rx_state
    };
    memcpy(wcfg.local_private_key, id->wg_private_key, 32);
    memcpy(wcfg.peer_public_key, id->wg_peer_public_key, 32);
    memcpy(wcfg.client_id, id->client_id, 3);

    wm_wg_t *wg = wm_wg_connect(&wcfg, &err);
    if (!wg) {
        printf("WireGuard handshake failed: %s\n", err.message);
        return EXIT_FAILURE;
    }
    printf("WireGuard handshake OK! Sending encrypted DNS query to 1.1.1.1:53...\n");

    uint8_t dns_buf[256];
    size_t dns_len = wm_dns_encode_query(rx_state.tx_id, "cloudflare.com", WM_DNS_A,
                                         dns_buf, sizeof(dns_buf));
    if (dns_len == 0) {
        wm_wg_close(wg);
        return EXIT_FAILURE;
    }

    struct in_addr src_in, dst_in;
    const char *local_ip = (id->ipv4 && id->ipv4[0]) ? id->ipv4 : "172.16.0.2";
    if (inet_pton(AF_INET, local_ip, &src_in) != 1) inet_pton(AF_INET, "172.16.0.2", &src_in);
    inet_pton(AF_INET, "1.1.1.1", &dst_in);

    uint8_t pkt[512];
    memset(pkt, 0, sizeof(pkt));
    size_t udp_len = 8 + dns_len;
    size_t ip_len  = 20 + udp_len;

    pkt[0] = 0x45;
    pkt[2] = (uint8_t)(ip_len >> 8);
    pkt[3] = (uint8_t)(ip_len & 0xffu);
    pkt[4] = 0x12; pkt[5] = 0x34;
    pkt[6] = 0x40;
    pkt[8] = 64;
    pkt[9] = 17; /* UDP */
    memcpy(pkt + 12, &src_in.s_addr, 4);
    memcpy(pkt + 16, &dst_in.s_addr, 4);
    uint16_t ip_csum = inet_csum16(pkt, 20, 0);
    pkt[10] = (uint8_t)(ip_csum >> 8);
    pkt[11] = (uint8_t)(ip_csum & 0xffu);

    pkt[20] = 0xa1; pkt[21] = 0x11; /* sport 41233 */
    pkt[22] = 0x00; pkt[23] = 53;   /* dport 53 */
    pkt[24] = (uint8_t)(udp_len >> 8);
    pkt[25] = (uint8_t)(udp_len & 0xffu);
    memcpy(pkt + 28, dns_buf, dns_len);

    uint32_t pseudo = 0;
    pseudo += ((uint32_t)pkt[12] << 8) | pkt[13];
    pseudo += ((uint32_t)pkt[14] << 8) | pkt[15];
    pseudo += ((uint32_t)pkt[16] << 8) | pkt[17];
    pseudo += ((uint32_t)pkt[18] << 8) | pkt[19];
    pseudo += 17u;
    pseudo += (uint32_t)udp_len;
    uint16_t udp_csum = inet_csum16(pkt + 20, udp_len, pseudo);
    if (udp_csum == 0) udp_csum = 0xffffu;
    pkt[26] = (uint8_t)(udp_csum >> 8);
    pkt[27] = (uint8_t)(udp_csum & 0xffu);

    err = wm_wg_send_ip(wg, pkt, ip_len);
    if (err.code != WM_OK) {
        printf("WireGuard send error: %s\n", err.message);
        wm_wg_close(wg);
        return EXIT_FAILURE;
    }

    for (int i = 0; i < 600 && !rx_state.got_dns; i++) {
        if (wm_wg_pump(wg) != 0) break;
    }
    wm_wg_close(wg);

    if (!rx_state.got_dns) {
        printf("WireGuard handshake succeeded, but no DNS reply received within 3s.\n");
        return EXIT_FAILURE;
    }
    printf("WireGuard data-plane OK! cloudflare.com -> %s\n", rx_state.ips[0]);
    return EXIT_SUCCESS;
}

static int run_keygen_test(void) {
    uint8_t priv[32], pub[32];
    char priv_b64[48], pub_b64[48];
    wm_error_t err = wm_x25519_keygen(priv, pub, priv_b64, pub_b64);
    if (err.code != WM_OK) {
        printf("X25519 error: %s\n", err.message);
        return EXIT_FAILURE;
    }
    uint8_t der[512];
    size_t der_len = 0;
    char spki_b64[256];
    err = wm_p256_keygen(der, &der_len, sizeof(der), spki_b64, sizeof(spki_b64));
    if (err.code != WM_OK) {
        printf("ECDSA P-256 error: %s\n", err.message);
        return EXIT_FAILURE;
    }
    printf("X25519  pub : %s\n", pub_b64);
    printf("P-256 SPKI  : %s (priv DER %zu bytes)\n", spki_b64, der_len);
    return EXIT_SUCCESS;
}

static int run_doh_test(const char *domain, const wm_upstream_t *up, const wm_frag_cfg_t *frag) {
    char ips[8][64];
    size_t count = 0;
    const wm_upstream_t *u = (up && up->kind != WM_UPSTREAM_NONE) ? up : NULL;
    wm_error_t err = wm_doh_query("1.1.1.1", 443, "cloudflare-dns.com", "/dns-query",
                                  domain, WM_DNS_A, true, 8000, u, frag, ips, 8, &count);
    if (err.code != WM_OK) {
        printf("DoH error: %s\n", err.message);
        return EXIT_FAILURE;
    }
    printf("DoH %s -> %zu IP(s):\n", domain, count);
    for (size_t i = 0; i < count; i++) {
        printf("  %s\n", ips[i]);
    }
    return EXIT_SUCCESS;
}

static int run_trace_test(const wm_upstream_t *up, const wm_frag_cfg_t *frag) {
    wm_trace_t tr;
    const wm_upstream_t *u = (up && up->kind != WM_UPSTREAM_NONE) ? up : NULL;
    wm_error_t err = wm_exitloc_fetch(NULL, 443, true, u, frag, &tr);
    if (err.code != WM_OK) {
        printf("Trace error: %s\n", err.message);
        return EXIT_FAILURE;
    }
    printf("ip=%s loc=%s colo=%s warp=%s\n", tr.ip, tr.loc, tr.colo, tr.warp);
    return EXIT_SUCCESS;
}

static void zt_trim_line(char *s) {
    if (s == NULL) return;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\r' || s[n - 1] == '\n' || s[n - 1] == ' ' || s[n - 1] == '\t')) {
        s[--n] = '\0';
    }
}

static void zt_normalize_team(const char *raw, char *out, size_t cap) {
    out[0] = '\0';
    if (raw == NULL || cap < 2) return;
    while (*raw == ' ' || *raw == '\t') raw++;
    if (strncmp(raw, "https://", 8) == 0) raw += 8;
    else if (strncmp(raw, "http://", 7) == 0) raw += 7;
    size_t n = 0;
    while (raw[n] != '\0' && raw[n] != '/' && raw[n] != '?' && raw[n] != ' ' && n + 1 < cap) {
        out[n] = raw[n];
        n++;
    }
    out[n] = '\0';
    const char *suf = ".cloudflareaccess.com";
    size_t slen = strlen(suf);
    if (n > slen && strcmp(out + n - slen, suf) == 0) {
        out[n - slen] = '\0';
    }
}

static int run_zero_trust(const char *cfg_path, bool is_masque,
                          const char *zt_team_arg,
                          const char *zt_cid_arg,
                          const char *zt_csec_arg,
                          const char *zt_token_arg,
                          const wm_upstream_t *up, const wm_frag_cfg_t *frag) {
    char env_tok[4096], env_team[128], env_cid[256], env_csec[512];
    char team_buf[128], cid_buf[256], csec_buf[512];
    char input_buf[4096], jwt[4096];
    memset(env_tok, 0, sizeof(env_tok));
    memset(env_team, 0, sizeof(env_team));
    memset(env_cid, 0, sizeof(env_cid));
    memset(env_csec, 0, sizeof(env_csec));
    memset(team_buf, 0, sizeof(team_buf));
    memset(cid_buf, 0, sizeof(cid_buf));
    memset(csec_buf, 0, sizeof(csec_buf));
    memset(input_buf, 0, sizeof(input_buf));
    memset(jwt, 0, sizeof(jwt));

    const wm_upstream_t *u = (up && up->kind != WM_UPSTREAM_NONE) ? up : NULL;

    const char *raw_tok = zt_token_arg;
    if ((raw_tok == NULL || raw_tok[0] == '\0') &&
        wm_env_get("WARPMUX_ZT_TOKEN", env_tok, sizeof(env_tok)) == 0 && env_tok[0] != '\0') {
        raw_tok = env_tok;
    }

    const char *raw_team = zt_team_arg;
    if ((raw_team == NULL || raw_team[0] == '\0') &&
        wm_env_get("WARPMUX_ZT_TEAM", env_team, sizeof(env_team)) == 0 && env_team[0] != '\0') {
        raw_team = env_team;
    }
    const char *raw_cid = zt_cid_arg;
    if ((raw_cid == NULL || raw_cid[0] == '\0') &&
        wm_env_get("WARPMUX_ZT_CLIENT_ID", env_cid, sizeof(env_cid)) == 0 && env_cid[0] != '\0') {
        raw_cid = env_cid;
    }
    const char *raw_csec = zt_csec_arg;
    if ((raw_csec == NULL || raw_csec[0] == '\0') &&
        wm_env_get("WARPMUX_ZT_CLIENT_SECRET", env_csec, sizeof(env_csec)) == 0 && env_csec[0] != '\0') {
        raw_csec = env_csec;
    }

    bool have_jwt = false;
    if (raw_tok != NULL && raw_tok[0] != '\0') {
        have_jwt = wm_zt_extract_token(raw_tok, jwt, sizeof(jwt));
        if (!have_jwt) {
            printf("Zero Trust error: invalid token or callback URL format.\n");
            goto zt_fail;
        }
    } else if (raw_team != NULL && raw_team[0] != '\0' &&
               raw_cid != NULL && raw_cid[0] != '\0' &&
               raw_csec != NULL && raw_csec[0] != '\0') {
        zt_normalize_team(raw_team, team_buf, sizeof(team_buf));
        printf("Exchanging Service Token with https://%s.cloudflareaccess.com/warp ...\n", team_buf);
        wm_error_t terr = wm_zt_fetch_jwt_service_token(team_buf, raw_cid, raw_csec, true, u, frag, jwt, sizeof(jwt));
        if (terr.code != WM_OK) {
            printf("Zero Trust Service Token error: %s\n", terr.message);
            goto zt_fail;
        }
        have_jwt = true;
    } else {
        char team_raw[256] = {0};
        char mode_line[32] = {0};
        printf("\n--- Cloudflare Zero Trust Enrollment ---\n");
        if (raw_team != NULL && raw_team[0] != '\0') {
            zt_normalize_team(raw_team, team_buf, sizeof(team_buf));
            printf("Team: %s.cloudflareaccess.com\n", team_buf);
        } else {
            printf("Team name from <team>.cloudflareaccess.com : ");
            fflush(stdout);
            if (fgets(team_raw, sizeof(team_raw), stdin) == NULL) {
                printf("Zero Trust canceled (no team name provided).\n");
                goto zt_fail;
            }
            zt_trim_line(team_raw);
            zt_normalize_team(team_raw, team_buf, sizeof(team_buf));
            if (team_buf[0] == '\0') {
                printf("Zero Trust error: team name cannot be empty.\n");
                goto zt_fail;
            }
        }

        printf("\n  [1] Service Token (recommended: Client ID + Client Secret)\n");
        printf("  [2] Access JWT    (direct token paste, no browser)\n");
        printf("Select method [1-2] (default 1): ");
        fflush(stdout);
        if (fgets(mode_line, sizeof(mode_line), stdin) == NULL) {
            printf("Zero Trust canceled.\n");
            goto zt_fail;
        }
        zt_trim_line(mode_line);
        if (mode_line[0] == '2') {
            printf("\n(Token is cleared from memory and never saved or logged.)\n");
            printf("Paste Access JWT token: ");
            fflush(stdout);
            if (fgets(input_buf, sizeof(input_buf), stdin) == NULL) {
                printf("Zero Trust canceled (no token provided).\n");
                goto zt_fail;
            }
            zt_trim_line(input_buf);
            have_jwt = wm_zt_extract_token(input_buf, jwt, sizeof(jwt));
            if (!have_jwt) {
                printf("Zero Trust error: invalid token or callback URL format.\n");
                goto zt_fail;
            }
        } else {
            printf("\n(Credentials are used only for enrollment and never saved or logged.)\n");
            printf("CF-Access-Client-Id     : ");
            fflush(stdout);
            if (fgets(cid_buf, sizeof(cid_buf), stdin) == NULL) {
                printf("Zero Trust canceled.\n");
                goto zt_fail;
            }
            zt_trim_line(cid_buf);
            printf("CF-Access-Client-Secret : ");
            fflush(stdout);
            if (fgets(csec_buf, sizeof(csec_buf), stdin) == NULL) {
                printf("Zero Trust canceled.\n");
                goto zt_fail;
            }
            zt_trim_line(csec_buf);
            if (cid_buf[0] == '\0' || csec_buf[0] == '\0') {
                printf("Zero Trust error: Client ID and Client Secret are required.\n");
                goto zt_fail;
            }
            printf("Exchanging Service Token with https://%s.cloudflareaccess.com/warp ...\n", team_buf);
            wm_error_t terr = wm_zt_fetch_jwt_service_token(team_buf, cid_buf, csec_buf, true, u, frag, jwt, sizeof(jwt));
            memset(cid_buf, 0, sizeof(cid_buf));
            memset(csec_buf, 0, sizeof(csec_buf));
            if (terr.code != WM_OK) {
                printf("Zero Trust Service Token error: %s\n", terr.message);
                goto zt_fail;
            }
            have_jwt = true;
        }
    }

    memset(input_buf, 0, sizeof(input_buf));
    memset(env_tok, 0, sizeof(env_tok));
    memset(env_cid, 0, sizeof(env_cid));
    memset(env_csec, 0, sizeof(env_csec));

    if (!have_jwt) goto zt_fail;

    wm_identity_t id;
    wm_identity_init(&id);
    wm_error_t err = wm_api_register_warp_jwt(is_masque, NULL, true, jwt, u, frag, &id);
    memset(jwt, 0, sizeof(jwt));
    if (err.code != WM_OK) {
        wm_identity_free(&id);
        printf("Zero Trust registration error: %s\n", err.message);
        return EXIT_FAILURE;
    }

    if (is_masque && cfg_path && cfg_path[0]) {
        wm_error_t cerr = wm_api_ensure_masque_cert(&id, cfg_path, NULL, true, u, frag);
        if (cerr.code != WM_OK) {
            printf("Warning: MASQUE certificate setup failed: %s\n", cerr.message);
        }
    }

    printf("Enrolled Zero Trust %s device!\n", is_masque ? "MASQUE" : "WireGuard");
    printf("  device_id : %s\n", id.device_id ? id.device_id : "");
    printf("  ipv4/ipv6 : %s / %s\n", id.ipv4, id.ipv6);
    printf("  endpoint  : %s\n", id.assigned_endpoint ? id.assigned_endpoint : "");
    if (cfg_path && cfg_path[0]) {
        wm_error_t serr = wm_config_save(cfg_path, &id);
        if (serr.code == WM_OK) {
            printf("  saved     : %s\n", cfg_path);
        } else {
            printf("Warning: failed to save %s: %s\n", cfg_path, serr.message);
        }
    }
    wm_identity_free(&id);
    return EXIT_SUCCESS;

zt_fail:
    memset(env_tok, 0, sizeof(env_tok));
    memset(env_cid, 0, sizeof(env_cid));
    memset(env_csec, 0, sizeof(env_csec));
    memset(cid_buf, 0, sizeof(cid_buf));
    memset(csec_buf, 0, sizeof(csec_buf));
    memset(input_buf, 0, sizeof(input_buf));
    memset(jwt, 0, sizeof(jwt));
    return EXIT_FAILURE;
}

static int run_register_test(const char *cfg_path, const wm_upstream_t *up, const wm_frag_cfg_t *frag) {
    wm_identity_t id;
    const wm_upstream_t *u = (up && up->kind != WM_UPSTREAM_NONE) ? up : NULL;
    wm_error_t err = wm_api_register_warp(true, NULL, true, u, frag, &id);
    if (err.code != WM_OK) {
        printf("WARP register error: %s\n", err.message);
        return EXIT_FAILURE;
    }
    printf("Registered WARP/MASQUE device!\n");
    printf("  device_id : %s\n", id.device_id);
    printf("  ipv4/ipv6 : %s / %s\n", id.ipv4, id.ipv6);
    printf("  endpoint  : %s\n", id.assigned_endpoint ? id.assigned_endpoint : "");
    if (cfg_path && cfg_path[0]) {
        wm_error_t serr = wm_config_save(cfg_path, &id);
        if (serr.code == WM_OK) {
            printf("  saved     : %s\n", cfg_path);
        }
    }
    wm_identity_free(&id);
    return EXIT_SUCCESS;
}

static int run_probe_test(const wm_frag_cfg_t *frag) {
    printf("Scanning Cloudflare MASQUE /24 gateways on port 443...\n");
    wm_probe_res_t res[4];
    size_t n = wm_prober_scan_masque(443, NULL, true, true, 3000, frag, res, 4);
    if (n == 0) {
        printf("Probe error: no working pinned MASQUE gateway found\n");
        return EXIT_FAILURE;
    }
    for (size_t i = 0; i < n; i++) {
        printf("MASQUE endpoint %zu: %s:%u (sni=%s, RTT=%u ms, pin_matched=%s)\n",
               i + 1, res[i].ip, (unsigned)res[i].port, res[i].sni,
               (unsigned)res[i].rtt_ms, res[i].pin_matched ? "yes" : "no");
    }
    return EXIT_SUCCESS;
}

static int run_masque_h2_test(const wm_identity_t *id, bool has_id,
                              const wm_upstream_t *up, const wm_frag_cfg_t *frag) {
    if (!wm_masque_h2_supported()) {
        printf("MASQUE H2 not compiled with nghttp2.\n");
        return EXIT_FAILURE;
    }
    wm_probe_res_t cands[4];
    size_t ncands = resolve_masque_candidates(frag, cands, 4);
    if (ncands == 0) {
        printf("MASQUE H2 connect error: no candidate gateways found\n");
        return EXIT_FAILURE;
    }
    const wm_upstream_t *u = (up && up->kind != WM_UPSTREAM_NONE) ? up : NULL;

    wm_masque_h2_cfg_t cfg = {
        .peer_ip         = cands[0].ip,
        .port            = cands[0].port ? cands[0].port : 443,
        .sni             = cands[0].sni[0] ? cands[0].sni : WM_MASQUE_DEFAULT_SNI,
        .authority       = "cloudflareaccess.com",
        .path            = "/",
        .client_cert_pem = has_id ? id->cert_pem : NULL,
        .client_key_pem  = has_id ? id->key_pem  : NULL,
        .insecure        = env_tls_insecure(true),
        .timeout_ms      = 5000,
        .upstream        = u,
        .frag            = frag ? *frag : wm_frag_disabled()
    };
    char used_peer[64] = {0};
    uint16_t used_port = 443;
    wm_error_t err = wm_err_ok();
    wm_masque_h2_t *sess = connect_h2_rotating(&cfg, cands, ncands, 0, NULL, used_peer, sizeof(used_peer), &used_port, &err);
    if (sess == NULL) {
        printf("MASQUE H2 connect error: %s\n", err.message);
        return EXIT_FAILURE;
    }
    printf("MASQUE H2 session connected to %s:%u -> HTTP status %d (mtls=%s, sni=%s)\n",
           used_peer[0] ? used_peer : cands[0].ip, (unsigned)used_port,
           wm_masque_h2_status(sess),
           (has_id && id->cert_pem && id->cert_pem[0]) ? "yes" : "no",
           cfg.sni);
    wm_masque_h2_close(sess);
    return EXIT_SUCCESS;
}

static int run_masque_h3_test(const wm_identity_t *id, bool has_id, const wm_frag_cfg_t *frag) {
    if (!wm_masque_h3_supported()) {
        printf("MASQUE H3 not compiled with ngtcp2 + nghttp3.\n");
        return EXIT_FAILURE;
    }
    wm_probe_res_t cands[8];
    size_t ncands = resolve_masque_candidates(frag, cands, 8);
    if (ncands == 0) {
        printf("MASQUE H3 connect error: no candidate gateways found\n");
        return EXIT_FAILURE;
    }

    wm_masque_h3_cfg_t cfg = {
        .peer_ip         = cands[0].ip,
        .port            = cands[0].port ? cands[0].port : 443,
        .sni             = cands[0].sni[0] ? cands[0].sni : WM_MASQUE_DEFAULT_SNI,
        .authority       = "cloudflareaccess.com",
        .path            = "/",
        .client_cert_pem = has_id ? id->cert_pem : NULL,
        .client_key_pem  = has_id ? id->key_pem  : NULL,
        .insecure        = env_tls_insecure(true),
        .timeout_ms      = 10000
    };
    char used_peer[64] = {0};
    uint16_t used_port = 443;
    wm_error_t err = wm_err_ok();
    wm_masque_h3_t *sess = connect_h3_rotating(&cfg, cands, ncands, 0, NULL, used_peer, sizeof(used_peer), &used_port, &err);
    if (sess == NULL) {
        printf("MASQUE H3 connect error: %s\n", err.message);
        return EXIT_FAILURE;
    }
    printf("MASQUE H3 session connected to %s:%u -> HTTP status %d (mtls=%s, sni=%s)\n",
           used_peer[0] ? used_peer : cands[0].ip, (unsigned)used_port,
           wm_masque_h3_status(sess),
           (has_id && id->cert_pem && id->cert_pem[0]) ? "yes" : "no",
           cfg.sni);
    wm_masque_h3_close(sess);
    return EXIT_SUCCESS;
}

int main(int argc, char **argv) {
#ifdef _WIN32
    SetConsoleOutputCP(65001);
#endif
    wm_env_clear();

    bool show_menu      = false;
    bool serve_only     = false;
    bool keygen_test    = false;
    bool trace_test     = false;
    bool register_test  = false;
    bool zero_trust     = false;
    bool probe_test     = false;
    bool masque_h2_test = false;
    bool masque_h3_test = false;
    bool wg_test        = false;
    const char *doh_domain = NULL;
    const char *zt_token   = NULL;
    const char *zt_team    = NULL;
    const char *zt_cid     = NULL;
    const char *zt_csec    = NULL;

    int filtered_argc = 0;
    const char **filtered_argv = calloc((size_t)(argc > 0 ? argc : 1), sizeof(char *));
    if (filtered_argv == NULL) return EXIT_FAILURE;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--menu") == 0 || strcmp(argv[i], "-m") == 0) {
            show_menu = true;
        } else if (strcmp(argv[i], "--serve") == 0) {
            serve_only = true;
        } else if (strcmp(argv[i], "--keygen-test") == 0) {
            keygen_test = true;
        } else if (strcmp(argv[i], "--trace-test") == 0) {
            trace_test = true;
        } else if (strcmp(argv[i], "--register-test") == 0) {
            register_test = true;
        } else if (strcmp(argv[i], "--zero-trust") == 0 || strcmp(argv[i], "--zt") == 0) {
            zero_trust = true;
        } else if (strcmp(argv[i], "--zt-token") == 0 && i + 1 < argc) {
            zt_token = argv[++i];
            zero_trust = true;
        } else if (strcmp(argv[i], "--zt-team") == 0 && i + 1 < argc) {
            zt_team = argv[++i];
            zero_trust = true;
        } else if (strcmp(argv[i], "--zt-client-id") == 0 && i + 1 < argc) {
            zt_cid = argv[++i];
            zero_trust = true;
        } else if (strcmp(argv[i], "--zt-client-secret") == 0 && i + 1 < argc) {
            zt_csec = argv[++i];
            zero_trust = true;
        } else if (strcmp(argv[i], "--probe-test") == 0) {
            probe_test = true;
        } else if (strcmp(argv[i], "--masque-h2-test") == 0) {
            masque_h2_test = true;
        } else if (strcmp(argv[i], "--masque-h3-test") == 0) {
            masque_h3_test = true;
        } else if (strcmp(argv[i], "--wg-test") == 0) {
            wg_test = true;
        } else if (strcmp(argv[i], "--doh-test") == 0 && i + 1 < argc) {
            doh_domain = argv[++i];
        } else {
            filtered_argv[filtered_argc++] = argv[i];
        }
    }

    wm_cli_action_t action = WM_CLI_RUN;
    wm_error_t err = wm_cli_parse(filtered_argc, filtered_argv, &action);
    free(filtered_argv);
    if (err.code != WM_OK) {
        char detail[576];
        wm_err_format(&err, detail, sizeof(detail));
        fprintf(stderr, "Error: %s\n", detail);
        wm_env_clear();
        return EXIT_FAILURE;
    }
    if (action == WM_CLI_EXIT) {
        wm_env_clear();
        return EXIT_SUCCESS;
    }
    if (show_menu) {
        if (!wm_cli_menu(&serve_only, &masque_h3_test, &masque_h2_test, &wg_test,
                         &probe_test, &register_test, &trace_test, &keygen_test, &zero_trust)) {
            wm_env_clear();
            return EXIT_SUCCESS;
        }
    }

    wm_log_init();
    WM_LOGI("app", "warpmux %s (C11)", WARPMUX_VERSION);

    err = wm_net_init();
    if (err.code != WM_OK) {
        WM_LOGE("app", "%s", err.message);
        wm_env_clear();
        return EXIT_FAILURE;
    }
    err = wm_egress_init();
    if (err.code != WM_OK) {
        WM_LOGE("app", "%s", err.message);
        wm_net_cleanup();
        wm_env_clear();
        return EXIT_FAILURE;
    }

    wm_stats_init();
    wm_stats_start_reporter();

    wm_ruleset_t *rules = wm_routing_from_env();
    wm_frag_cfg_t frag_cfg = wm_frag_from_env();
    wm_nat64_t nat64;
    (void)wm_nat64_from_env(&nat64);

    wm_upstream_t upstream;
    if (wm_upstream_from_env(&upstream).code != WM_OK) {
        upstream.kind = WM_UPSTREAM_NONE;
    }

    char proto[32] = {0};
    wm_env_get("WARPMUX_PROTOCOL", proto, sizeof(proto));
    char h2_env[16] = {0};
    bool h2_mode = true;
    if (wm_env_get("WARPMUX_MASQUE_HTTP2", h2_env, sizeof(h2_env)) == 0 && h2_env[0] != '\0') {
        h2_mode = (strcmp(h2_env, "0") != 0 && strcmp(h2_env, "false") != 0 && strcmp(h2_env, "no") != 0);
    }
    bool is_masque = masque_h2_test || masque_h3_test || (strcmp(proto, "masque") == 0);

    bool zt_mode = zero_trust || wm_env_flag("WARPMUX_ZERO_TRUST");
    char cfg_path[512];
    if (is_masque && wm_env_get("WARPMUX_MASQUE_CONFIG", cfg_path, sizeof(cfg_path)) == 0 && cfg_path[0] != '\0') {
        /* use explicit --masque-config */
    } else if (wm_env_get("WARPMUX_CONFIG", cfg_path, sizeof(cfg_path)) == 0 && cfg_path[0] != '\0') {
        /* use explicit --config */
    } else if (is_masque) {
        snprintf(cfg_path, sizeof(cfg_path), "%s", zt_mode ? "warpmux-masque-zt.toml" : "warpmux-masque.toml");
    } else {
        snprintf(cfg_path, sizeof(cfg_path), "%s", zt_mode ? "warpmux-zt.toml" : "warpmux.toml");
    }

    wm_identity_t id;
    wm_identity_init(&id);
    bool has_id = false;
    err = wm_config_load(cfg_path, &id, &has_id);
    if (has_id) {
        WM_LOGI("app", "loaded identity %s (device=%s)", cfg_path, id.device_id ? id.device_id : "?");
    }

    int status = EXIT_SUCCESS;
    if (is_masque && !zero_trust) {
        const wm_upstream_t *u = (upstream.kind != WM_UPSTREAM_NONE) ? &upstream : NULL;
        if (!has_id || !id.key_pem || !id.key_pem[0]) {
            WM_LOGI("app", "no MASQUE identity found in %s; registering new WARP MASQUE device...", cfg_path);
            wm_identity_free(&id);
            wm_identity_init(&id);
            wm_error_t rerr = wm_api_register_warp(true, NULL, true, u, &frag_cfg, &id);
            if (rerr.code != WM_OK) {
                WM_LOGE("app", "MASQUE registration failed: %s", rerr.message);
            } else {
                has_id = true;
            }
        }
        if (has_id) {
            wm_error_t cerr = wm_api_ensure_masque_cert(&id, cfg_path, NULL, true, u, &frag_cfg);
            if (cerr.code != WM_OK) {
                WM_LOGE("app", "MASQUE certificate setup failed: %s", cerr.message);
            } else {
                WM_LOGI("app", "MASQUE identity ready in %s (mtls=yes)", cfg_path);
            }
        }
    }

    if (keygen_test) {
        status = run_keygen_test();
    } else if (doh_domain != NULL) {
        status = run_doh_test(doh_domain, &upstream, &frag_cfg);
    } else if (trace_test) {
        status = run_trace_test(&upstream, &frag_cfg);
    } else if (zero_trust) {
        status = run_zero_trust(cfg_path, is_masque, zt_team, zt_cid, zt_csec, zt_token, &upstream, &frag_cfg);
    } else if (register_test) {
        status = run_register_test(cfg_path, &upstream, &frag_cfg);
    } else if (probe_test) {
        status = run_probe_test(&frag_cfg);
    } else if (masque_h2_test) {
        wm_log_set_ctx("h2", "tcp", "CONNECTING");
        status = run_masque_h2_test(&id, has_id, &upstream, &frag_cfg);
    } else if (masque_h3_test) {
        wm_log_set_ctx("h3", "qudp", "CONNECTING");
        status = run_masque_h3_test(&id, has_id, &frag_cfg);
    } else if (wg_test) {
        wm_log_set_ctx("wg", "udp", "CONNECTING");
        status = run_wg_test(&id, &has_id, cfg_path, &upstream, &frag_cfg);
    } else if (strcmp(proto, "wg") == 0) {
        status = run_wg_tunnel(&id, &has_id, cfg_path, rules, &upstream, &frag_cfg);
    } else if (strcmp(proto, "masque") == 0 && h2_mode) {
        wm_log_set_ctx("h2", "tcp", "CONNECTING");
        status = run_masque_h2_tunnel(&id, has_id, rules, &upstream, &frag_cfg);
    } else if (strcmp(proto, "masque") == 0) {
        wm_log_set_ctx("h3", "qudp", "CONNECTING");
        status = run_masque_h3_tunnel(&id, has_id, rules, &upstream, &frag_cfg);
    } else if (serve_only || wm_env_flag("WARPMUX_SERVE")) {
        wm_log_set_ctx("socks5", "tcp", "UP");
        status = run_socks5_serve(rules, &upstream);
    } else {
        WM_LOGI("app", "ready (--wg, --wg-test, --masque --h3, --masque --h2, --serve, --probe-test, --register-test)");
    }

    wm_identity_free(&id);
    wm_routing_free(rules);
    wm_stats_stop_reporter();
    wm_net_cleanup();
    wm_env_clear();
    return status;
}
