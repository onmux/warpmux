#include "warpmux/net.h"
#include "warpmux/crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
typedef CRITICAL_SECTION wm_probe_mu_t;
#define wm_probe_mu_init(m)    InitializeCriticalSection(m)
#define wm_probe_mu_lock(m)    EnterCriticalSection(m)
#define wm_probe_mu_unlock(m)  LeaveCriticalSection(m)
#define wm_probe_mu_destroy(m) DeleteCriticalSection(m)
#else
#include <pthread.h>
typedef pthread_mutex_t wm_probe_mu_t;
#define wm_probe_mu_init(m)    pthread_mutex_init(m, NULL)
#define wm_probe_mu_lock(m)    pthread_mutex_lock(m)
#define wm_probe_mu_unlock(m)  pthread_mutex_unlock(m)
#define wm_probe_mu_destroy(m) pthread_mutex_destroy(m)
#endif

static const char *k_masque_seeds[] = {
    "162.159.198.2",
    "162.159.199.2",
    "162.159.197.2",
    "162.159.198.4",
    "162.159.198.65",
    "162.159.199.151",
    "162.159.198.213",
    "162.159.199.204",
    "162.159.198.1",
    "162.159.197.1"
};

static const char *k_masque_gateways_v4[] = {
    "162.159.198.183", "162.159.198.206", "162.159.198.226", "162.159.198.125",
    "162.159.198.72", "162.159.198.89", "162.159.198.198", "162.159.198.131",
    "162.159.198.245", "162.159.198.114", "162.159.198.31", "162.159.198.60",
    "162.159.198.4", "162.159.198.65", "162.159.198.33", "162.159.198.86",
    "162.159.198.244", "162.159.198.123", "162.159.198.233", "162.159.198.69",
    "162.159.198.255", "162.159.198.176", "162.159.198.186", "162.159.198.63",
    "162.159.198.37", "162.159.198.169", "162.159.198.147", "162.159.198.120",
    "162.159.198.135", "162.159.198.54", "162.159.198.234", "162.159.198.109",
    "162.159.198.175", "162.159.198.231", "162.159.198.219", "162.159.198.216",
    "162.159.198.64", "162.159.198.250", "162.159.198.184", "162.159.198.74",
    "162.159.198.241", "162.159.198.213", "162.159.198.232", "162.159.198.75",
    "162.159.198.77", "162.159.198.172", "162.159.198.145", "162.159.198.36",
    "162.159.198.124", "162.159.198.80", "162.159.198.192", "162.159.198.82",
    "162.159.198.137", "162.159.198.141", "162.159.198.48", "162.159.198.71",
    "162.159.198.227", "162.159.198.207", "162.159.198.49", "162.159.198.178",
    "162.159.198.197", "162.159.198.203", "162.159.198.204", "162.159.198.205",
    "162.159.198.195", "162.159.198.230", "162.159.198.202", "162.159.198.53",
    "162.159.198.79", "162.159.198.58", "162.159.198.35", "162.159.198.239",
    "162.159.198.116", "162.159.198.127", "162.159.198.240", "162.159.199.87",
    "162.159.199.117", "162.159.199.48", "162.159.199.217", "162.159.199.65",
    "162.159.199.198", "162.159.199.47", "162.159.199.103", "162.159.199.133",
    "162.159.199.151", "162.159.199.195", "162.159.199.73", "162.159.199.156",
    "162.159.199.247", "162.159.199.127", "162.159.199.158", "162.159.199.208",
    "162.159.199.82", "162.159.199.213", "162.159.199.70", "162.159.199.243",
    "162.159.199.204", "162.159.199.154", "162.159.199.240", "162.159.199.236",
    "162.159.199.126", "162.159.199.186", "162.159.199.188", "162.159.199.187",
    "162.159.199.124", "162.159.199.43", "162.159.199.102", "162.159.199.60",
    "162.159.199.219", "162.159.199.163", "162.159.199.193", "162.159.199.135",
    "162.159.199.110", "162.159.199.94", "162.159.199.136", "162.159.199.233",
    "162.159.199.77", "162.159.199.241", "162.159.199.223", "162.159.199.120",
    "162.159.199.38", "162.159.199.75", "162.159.199.57", "162.159.199.118",
    "162.159.199.50", "162.159.199.76", "162.159.199.58", "162.159.199.145",
    "162.159.199.81", "162.159.199.54", "162.159.199.234", "162.159.199.157",
    "162.159.199.121", "162.159.199.246", "162.159.199.182", "162.159.199.1",
    "162.159.199.251", "162.159.199.35", "162.159.199.179", "162.159.199.147",
    "162.159.199.137", "162.159.199.49", "162.159.199.138", "162.159.199.116",
    "162.159.199.172", "162.159.199.42", "162.159.199.160", "162.159.199.88",
    "162.159.199.212", "162.159.199.174", "162.159.199.79", "162.159.199.105",
    "162.159.199.130", "162.159.199.252", "162.159.199.238", "162.159.199.248",
    "162.159.199.125", "162.159.199.62", "162.159.199.34", "162.159.199.239",
    "162.159.199.84", "162.159.199.104", "162.159.199.196", "162.159.199.72",
    "162.159.199.97", "162.159.199.74", "162.159.199.229", "162.159.199.159",
    "162.159.199.192", "162.159.199.201", "162.159.199.44", "162.159.199.222",
    "162.159.199.142", "162.159.199.78", "162.159.199.235", "162.159.199.168",
    "162.159.199.162", "162.159.199.39", "162.159.199.209", "162.159.199.111",
    "162.159.199.139", "162.159.199.113", "162.159.199.215", "162.159.199.245",
    "162.159.199.86", "162.159.199.46", "162.159.199.180", "162.159.199.66",
    "162.159.199.173", "162.159.199.53", "162.159.199.216", "162.159.199.237",
    "162.159.199.114", "162.159.199.109", "162.159.199.214", "162.159.199.190",
    "162.159.199.106", "162.159.199.100", "162.159.199.92", "162.159.199.96",
    "162.159.199.61", "162.159.199.108", "162.159.199.64", "162.159.199.101",
    "162.159.199.140", "162.159.199.123", "162.159.199.112", "162.159.199.199",
    "162.159.199.225", "162.159.199.83", "162.159.199.69", "162.159.199.90",
    "162.159.199.153", "162.159.199.115", "162.159.199.149", "162.159.199.36",
    "162.159.199.224", "162.159.199.155", "162.159.199.37", "162.159.199.52",
    "162.159.199.63", "162.159.199.164", "162.159.199.253", "162.159.199.141",
    "162.159.199.242", "162.159.199.89", "162.159.199.67", "162.159.199.185",
    "162.159.199.98", "162.159.199.167", "162.159.199.0", "162.159.199.176",
    "162.159.199.189", "162.159.199.218", "162.159.199.211", "162.159.199.221",
    "162.159.199.220", "162.159.199.231", "162.159.199.230", "162.159.199.206",
    "162.159.199.175", "162.159.199.184", "162.159.199.203", "162.159.199.255",
    "162.159.199.171", "162.159.199.45", "162.159.199.228", "162.159.199.177",
    "162.159.199.165", "162.159.199.122", "162.159.199.99", "162.159.199.183",
    "162.159.199.161", "162.159.199.144", "162.159.199.119", "162.159.199.128",
    "162.159.199.146", "162.159.199.148", "162.159.199.68", "162.159.199.56",
    "162.159.199.95", "162.159.199.55", "162.159.199.197", "162.159.199.41",
    "162.159.199.194", "162.159.199.226", "162.159.199.134", "162.159.199.249",
    "162.159.199.232", "162.159.199.227", "162.159.199.191", "162.159.199.150",
    "162.159.199.170", "162.159.199.202", "162.159.199.169", "162.159.199.207",
    "162.159.199.166", "162.159.199.250", "162.159.199.210", "162.159.199.181",
    "162.159.199.132", "162.159.199.129", "162.159.199.107", "162.159.199.71",
    "162.159.199.152", "162.159.199.91", "162.159.199.131", "162.159.199.205",
    "162.159.199.85", "162.159.199.59", "162.159.199.51", "162.159.199.143",
    "162.159.199.244", "162.159.199.254", "162.159.199.178", "162.159.199.200",
    "162.159.199.93"
};

static const char *k_masque_snis[] = {
    "www.cloudflare.com",
    "blog.cloudflare.com",
    "speed.cloudflare.com",
    "dash.cloudflare.com",
    "cdnjs.cloudflare.com",
    "imagedelivery.net",
    "static.cloudflareinsights.com",
    "developers.cloudflare.com"
};

static const uint16_t k_masque_ports[] = {
    443, 2408, 500, 1701, 4500, 4443, 8443
};

static uint64_t monotonic_ms(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
#endif
}

size_t wm_prober_seeds(const char **out_ips, size_t max_count) {
    size_t total = sizeof(k_masque_seeds) / sizeof(k_masque_seeds[0]);
    size_t n = total < max_count ? total : max_count;
    for (size_t i = 0; i < n; i++) out_ips[i] = k_masque_seeds[i];
    return n;
}

size_t wm_prober_ports(uint16_t *out_ports, size_t max_count) {
    size_t total = sizeof(k_masque_ports) / sizeof(k_masque_ports[0]);
    size_t n = total < max_count ? total : max_count;
    for (size_t i = 0; i < n; i++) out_ports[i] = k_masque_ports[i];
    return n;
}

static bool spki_matches_masque_pins(const uint8_t spki[32]) {
    for (size_t i = 0; i < WM_MASQUE_PINS_LEN; i++) {
        if (memcmp(spki, WM_MASQUE_PINS[i].spki_sha256, 32) == 0) {
            return true;
        }
    }
    return false;
}

wm_probe_res_t wm_prober_one(const char *ip, uint16_t port, const char *sni,
                              bool check_masque_pins, bool insecure,
                              int timeout_ms, const wm_frag_cfg_t *frag) {
    wm_probe_res_t res;
    memset(&res, 0, sizeof(res));
    if (ip == NULL || ip[0] == '\0') return res;
    const char *use_sni = (sni && sni[0]) ? sni : WM_MASQUE_DEFAULT_SNI;
    snprintf(res.ip, sizeof(res.ip), "%s", ip);
    snprintf(res.sni, sizeof(res.sni), "%s", use_sni);
    res.port = port != 0 ? port : 443;

    uint64_t t0 = monotonic_ms();
    wm_tls_cfg_t cfg = {
        .sni        = use_sni,
        .alpn       = "h2",
        .ca_file    = NULL,
        .insecure   = insecure || check_masque_pins,
        .timeout_ms = timeout_ms > 0 ? timeout_ms : 3000,
        .frag       = frag ? *frag : wm_frag_disabled()
    };

    wm_error_t err;
    wm_tls_conn_t *conn = wm_tls_dial(res.ip, res.port, &cfg, &err);
    if (conn == NULL) return res;

    uint64_t t1 = monotonic_ms();
    res.rtt_ms = (uint32_t)(t1 >= t0 ? (t1 - t0) : 0);

    uint8_t spki[32];
    if (wm_tls_peer_spki(conn, spki)) {
        res.pin_matched = spki_matches_masque_pins(spki);
    }
    wm_tls_close(conn);

    if (check_masque_pins && !res.pin_matched) {
        return res;
    }
    res.ok = true;
    return res;
}

wm_error_t wm_prober_fastest(const char *const *ips, size_t ip_count, uint16_t port,
                              const char *sni, bool check_masque_pins, bool insecure,
                              int timeout_ms, const wm_frag_cfg_t *frag,
                              wm_probe_res_t *best_out) {
    if (ips == NULL || ip_count == 0 || best_out == NULL) {
        return wm_errf(WM_ERR_NO_ENDPOINT, "no candidate endpoints");
    }

    bool found = false;
    wm_probe_res_t best;
    memset(&best, 0, sizeof(best));

    for (size_t i = 0; i < ip_count; i++) {
        wm_probe_res_t r = wm_prober_one(ips[i], port, sni, check_masque_pins,
                                         insecure, timeout_ms, frag);
        if (r.ok && (!found || r.rtt_ms < best.rtt_ms)) {
            best = r;
            found = true;
        }
    }

    if (!found) {
        return wm_errf(WM_ERR_NO_ENDPOINT, NULL);
    }
    *best_out = best;
    return wm_err_ok();
}

typedef struct {
    const char         **cands;
    size_t               ncands;
    size_t               next_idx;
    uint16_t             port;
    const char          *fixed_sni;
    bool                 check_pins;
    bool                 insecure;
    int                  timeout_ms;
    const wm_frag_cfg_t *frag;
    wm_probe_res_t      *out_list;
    size_t               max_out;
    size_t               found;
    bool                 stop;
    uint64_t             deadline_ms;
    wm_probe_mu_t        mu;
} scan_ctx_t;

static void scan_worker(scan_ctx_t *ctx) {
    size_t n_snis = sizeof(k_masque_snis) / sizeof(k_masque_snis[0]);
    for (;;) {
        wm_probe_mu_lock(&ctx->mu);
        if (ctx->stop || ctx->next_idx >= ctx->ncands || monotonic_ms() >= ctx->deadline_ms) {
            wm_probe_mu_unlock(&ctx->mu);
            break;
        }
        size_t idx = ctx->next_idx++;
        const char *ip = ctx->cands[idx];
        wm_probe_mu_unlock(&ctx->mu);

        const char *sni = (ctx->fixed_sni && ctx->fixed_sni[0])
            ? ctx->fixed_sni
            : k_masque_snis[idx % n_snis];

        wm_probe_res_t r = wm_prober_one(ip, ctx->port, sni, ctx->check_pins,
                                         ctx->insecure, ctx->timeout_ms, ctx->frag);
        if (r.ok) {
            WM_LOGI("prober", "found MASQUE gateway %s:%u (sni=%s, rtt=%ums, pin=%s)",
                    r.ip, (unsigned)r.port, r.sni, (unsigned)r.rtt_ms,
                    r.pin_matched ? "yes" : "no");
            wm_probe_mu_lock(&ctx->mu);
            if (ctx->found < ctx->max_out) {
                ctx->out_list[ctx->found++] = r;
            }
            if (ctx->found >= ctx->max_out) {
                ctx->stop = true;
            }
            wm_probe_mu_unlock(&ctx->mu);
        }
    }
}

#ifdef _WIN32
static DWORD WINAPI scan_thread_proc(LPVOID arg) {
    scan_worker((scan_ctx_t *)arg);
    return 0;
}
#else
static void *scan_thread_proc(void *arg) {
    scan_worker((scan_ctx_t *)arg);
    return NULL;
}
#endif

size_t wm_prober_scan_masque(uint16_t port, const char *sni,
                             bool check_pins, bool insecure,
                             int timeout_ms, const wm_frag_cfg_t *frag,
                             wm_probe_res_t *out_list, size_t max_out) {
    if (out_list == NULL || max_out == 0) return 0;

    size_t n_gw = sizeof(k_masque_gateways_v4) / sizeof(k_masque_gateways_v4[0]);
    const char **cands = malloc((n_gw + 4) * sizeof(char *));
    if (cands == NULL) return 0;

    size_t ncands = 0;
    cands[ncands++] = "162.159.198.2";
    cands[ncands++] = "162.159.199.2";

    /* Copy and Fisher-Yates shuffle the /24 gateway list so each scan explores fresh IPs */
    size_t base = ncands;
    for (size_t i = 0; i < n_gw; i++) {
        cands[ncands++] = k_masque_gateways_v4[i];
    }
    uint64_t seed = monotonic_ms() ^ ((uint64_t)time(NULL) << 16);
    for (size_t i = ncands - 1; i > base; i--) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        size_t j = base + (size_t)((seed >> 32) % (uint64_t)(i - base + 1));
        const char *tmp = cands[i];
        cands[i] = cands[j];
        cands[j] = tmp;
    }

    scan_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.cands       = cands;
    ctx.ncands      = ncands;
    ctx.port        = port != 0 ? port : 443;
    ctx.fixed_sni   = sni;
    ctx.check_pins  = check_pins;
    ctx.insecure    = insecure;
    ctx.timeout_ms  = timeout_ms > 0 ? timeout_ms : 3000;
    ctx.frag        = frag;
    ctx.out_list    = out_list;
    ctx.max_out     = max_out;
    ctx.deadline_ms = monotonic_ms() + 60000ULL;
    wm_probe_mu_init(&ctx.mu);

    const size_t NTHREADS = 12;
#ifdef _WIN32
    HANDLE ths[12];
    size_t started = 0;
    for (size_t i = 0; i < NTHREADS; i++) {
        HANDLE h = CreateThread(NULL, 0, scan_thread_proc, &ctx, 0, NULL);
        if (h != NULL) ths[started++] = h;
    }
    if (started > 0) {
        WaitForMultipleObjects((DWORD)started, ths, TRUE, INFINITE);
        for (size_t i = 0; i < started; i++) CloseHandle(ths[i]);
    } else {
        scan_worker(&ctx);
    }
#else
    pthread_t ths[12];
    size_t started = 0;
    for (size_t i = 0; i < NTHREADS; i++) {
        if (pthread_create(&ths[started], NULL, scan_thread_proc, &ctx) == 0) started++;
    }
    if (started > 0) {
        for (size_t i = 0; i < started; i++) pthread_join(ths[i], NULL);
    } else {
        scan_worker(&ctx);
    }
#endif

    wm_probe_mu_destroy(&ctx.mu);
    free(cands);

    /* Sort discovered endpoints by RTT ascending */
    for (size_t i = 0; i < ctx.found; i++) {
        for (size_t j = i + 1; j < ctx.found; j++) {
            if (out_list[j].rtt_ms < out_list[i].rtt_ms) {
                wm_probe_res_t tmp = out_list[i];
                out_list[i] = out_list[j];
                out_list[j] = tmp;
            }
        }
    }
    return ctx.found;
}
