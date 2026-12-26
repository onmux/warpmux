#include "warpmux/cli.h"
#include "warpmux/config.h"
#include "warpmux/http.h"
#include "warpmux/net.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *flag;
    const char *env_key;
    const char *fixed_value; /* NULL => takes next argv value */
} cli_opt_t;

static const cli_opt_t CLI_OPTS[] = {
    /* Protocol & transport */
    { "--masque",          "WARPMUX_PROTOCOL",                "masque" },
    { "--h2",              "WARPMUX_MASQUE_HTTP2",            "1" },
    { "--http2",           "WARPMUX_MASQUE_HTTP2",            "1" },
    { "--h3",              "WARPMUX_MASQUE_HTTP2",            "0" },
    { "--quic",            "WARPMUX_MASQUE_HTTP2",            "0" },
    { "--wg",              "WARPMUX_PROTOCOL",                "wg" },
    { "--wireguard",       "WARPMUX_PROTOCOL",                "wg" },
    { "--warp",            "WARPMUX_PROTOCOL",                "wg" },
    { "--protocol",        "WARPMUX_PROTOCOL",                NULL },

    /* Endpoints & scanning */
    { "--peer",            "WARPMUX_PEER",                    NULL },
    { "--wg-peer",         "WARPMUX_WG_PEER",                 NULL },
    { "--masque-peer",     "WARPMUX_MASQUE_PEER",             NULL },
    { "--masque-sni",      "WARPMUX_MASQUE_SNI",              NULL },
    { "--quic-v2",         "WARPMUX_QUIC_V2",                 "1" },
    { "--no-quic-v2",      "WARPMUX_QUIC_V2",                 "0" },
    { "-4",                "WARPMUX_IP",                      "v4" },
    { "-6",                "WARPMUX_IP",                      "v6" },
    { "--dual",            "WARPMUX_IP",                      "both" },
    { "--ip",              "WARPMUX_IP",                      NULL },

    /* Anti-DPI & tuning */
    { "--noize",           "WARPMUX_NOIZE",                   NULL },
    { "--keepalive",       "WARPMUX_WG_KEEPALIVE",            NULL },
    { "--fragment",        "WARPMUX_MASQUE_H2_FRAGMENT",      "1" },
    { "--fragment-sni",    "WARPMUX_MASQUE_H2_FRAGMENT_SNI",  "1" },
    { "--fragment-size",   "WARPMUX_MASQUE_H2_FRAGMENT_SIZE", NULL },
    { "--fragment-delay",  "WARPMUX_MASQUE_H2_FRAGMENT_DELAY",NULL },
    { "--insecure",        "WARPMUX_INSECURE",                "1" },
    { "--tls-verify",      "WARPMUX_TLS_VERIFY",              "1" },

    /* Local proxy & routing */
    { "--bind",            "WARPMUX_SOCKS",                   NULL },
    { "--http-proxy",      "WARPMUX_HTTP_PROXY",              NULL },
    { "--upstream",        "WARPMUX_UPSTREAM",                NULL },
    { "--mark",            "WARPMUX_MARK",                    NULL },
    { "--nat64",           "WARPMUX_NAT64",                   NULL },
    { "--route-block",     "WARPMUX_ROUTE_BLOCK",             NULL },
    { "--route-direct",    "WARPMUX_ROUTE_DIRECT",            NULL },
    { "--serve",           "WARPMUX_SERVE",                   "1" },

    /* Config, stats & logging */
    { "--config",          "WARPMUX_CONFIG",                  NULL },
    { "--masque-config",   "WARPMUX_MASQUE_CONFIG",           NULL },
    { "--stats",           "WARPMUX_STATS",                   "1" },
    { "--stats-secs",      "WARPMUX_STATS_SECS",              NULL },
    { "--log-level",       "WARPMUX_LOG_LEVEL",               NULL },
    { "--verbose",         "WARPMUX_LOG_LEVEL",               "debug" },
};

void wm_cli_about(void) {
    printf("WarpMux %s\n", WARPMUX_VERSION);
    printf("Repository : %s\n", WARPMUX_URL);
    fputs("Language   : C11 (native static build, no GC)\n"
          "\n"
          "About:\n"
          "  WarpMux is a lightweight Cloudflare WARP\n"
          "  client exposing local HTTP (127.0.0.1:8085)\n"
          "  and SOCKS5 (127.0.0.1:8086) proxies without\n"
          "  a TUN driver or admin privileges.\n"
          "\n"
          "Transports:\n"
          "  - MASQUE H2 (default: TCP/TLS + fragment)\n"
          "  - MASQUE H3 (QUIC v1 / UDP, CONNECT-IP)\n"
          "  - WireGuard (UDP, Noise IKpsk2 + Noize)\n"
          "\n"
          "Core libs:\n"
          "  BoringSSL, ngtcp2, nghttp3, nghttp2,\n"
          "  lwIP, cJSON\n",
          stdout);
}

void wm_cli_flags(void) {
    fputs("WarpMux flags:\n"
          "\n"
          "  Protocol:\n"
          "    --masque, --h2, --http2, --h3, --quic,\n"
          "    --wg, --wireguard, --warp, --protocol <n>\n"
          "\n"
          "  Peer & TLS:\n"
          "    --peer, --wg-peer, --masque-peer <ip:port>\n"
          "    --masque-sni <host>, --quic-v2, --no-quic-v2\n"
          "    -4, -6, --dual, --ip <v4|v6|both>\n"
          "\n"
          "  Anti-DPI & Tunnel:\n"
          "    --noize <profile>, --keepalive <secs>\n"
          "    --fragment, --fragment-sni\n"
          "    --fragment-size <n>, --fragment-delay <ms>\n"
          "    --insecure, --tls-verify\n"
          "\n"
          "  Proxy & Routing:\n"
          "    --http-proxy <addr:port|off>\n"
          "    --bind <addr:port>, --upstream <url>\n"
          "    --mark <n>, --nat64 <spec>, --serve\n"
          "    --route-block <list>, --route-direct <list>\n"
          "\n"
          "  Config, Logging & Info:\n"
          "    --config <path>, --masque-config <path>\n"
          "    --stats, --stats-secs <n>\n"
          "    --log-level <lvl>, --verbose\n"
          "    -m/--menu, -v/--version, --about\n"
          "    --flags, -h/--help\n"
          "\n"
          "  Test Modes:\n"
          "    --masque-h2-test, --masque-h3-test\n"
          "    --wg-test, --probe-test, --register-test\n"
          "    --trace-test, --keygen-test\n"
          "    --doh-test <domain>\n",
          stdout);
}

void wm_cli_usage(void) {
    printf("WarpMux %s - C11 Cloudflare WARP client\n%s\n",
           WARPMUX_VERSION, WARPMUX_URL);
    fputs("\n"
        "Connects to Cloudflare WARP over MASQUE (H2\n"
        "TLS default or H3 QUIC) or WireGuard, serving\n"
        "HTTP (127.0.0.1:8085) & SOCKS5 (127.0.0.1:8086).\n"
        "\n"
        "Usage:\n"
        "  warpmux [OPTIONS]\n"
        "  warpmux --menu\n"
        "\n"
        "Examples:\n"
        "  warpmux --masque --h2 --fragment\n"
        "  warpmux --masque --h3\n"
        "  warpmux --wg --noize gfw\n"
        "\n"
        "Protocol:\n"
        "  --masque              MASQUE (default: H2)\n"
        "  --h2, --http2         MASQUE HTTP/2 (TCP/TLS)\n"
        "  --h3, --quic          MASQUE HTTP/3 (QUIC v1)\n"
        "  --wg, --wireguard     WireGuard tunnel (UDP)\n"
        "  --warp                alias for --wg\n"
        "  --protocol <name>     masque | wg\n"
        "\n"
        "Peer & TLS:\n"
        "  --peer <ip:port>      force endpoint\n"
        "  --wg-peer <ip:port>   force WG endpoint\n"
        "  --masque-peer <ip:p>  force MASQUE endpoint\n"
        "  --masque-sni <host>   TLS SNI override\n"
        "  --quic-v2             use QUIC v2\n"
        "  --no-quic-v2          force QUIC v1\n"
        "  -4 / -6 / --dual      IPv4 / IPv6 / both\n"
        "  --ip <v4|v6|both>     explicit IP family\n"
        "\n"
        "Anti-DPI & Tunnel:\n"
        "  --noize <profile>     WG obfuscation (gfw)\n"
        "  --keepalive <secs>    WG keepalive seconds\n"
        "  --fragment            H2 ClientHello fragment\n"
        "  --fragment-sni        split inside SNI field\n"
        "  --fragment-size <n>   chunk size in bytes\n"
        "  --fragment-delay <ms> delay in milliseconds\n"
        "  --insecure            skip TLS verification\n"
        "  --tls-verify          enforce TLS verify\n"
        "\n"
        "Proxy & Routing:\n"
        "  --http-proxy <a:p|off> HTTP (127.0.0.1:8085)\n"
        "  --bind <addr:port>    SOCKS5 (127.0.0.1:8086)\n"
        "  --upstream <url>      upstream socks5/http\n"
        "  --route-block <list>  block rules\n"
        "  --route-direct <list> direct bypass rules\n"
        "  --mark <n>            Linux SO_MARK\n"
        "  --nat64 <spec>        NAT64 prefix\n"
        "  --serve               local proxies only\n"
        "\n"
        "Config, Log & Info:\n"
        "  --config <path>       warpmux.toml\n"
        "  --masque-config <p>   warpmux-masque.toml\n"
        "  --stats               periodic traffic log\n"
        "  --stats-secs <n>      stats interval (60s)\n"
        "  --log-level <lvl>     error|warn|info|debug\n"
        "  --verbose             shortcut for debug\n"
        "  -m, --menu            interactive menu\n"
        "  -v, --version         version number only\n"
        "  --about               project info & repo\n"
        "  --flags               compact flags list\n"
        "  -h, --help, help      this help text\n"
        "\n"
        "Test Modes:\n"
        "  --masque-h2-test      H2 handshake test\n"
        "  --masque-h3-test      H3 handshake test\n"
        "  --wg-test             WG handshake test\n"
        "  --probe-test          scan MASQUE /24 peers\n"
        "  --register-test       register WARP account\n"
        "  --zero-trust, --zt    enroll device via Cloudflare Zero Trust\n"
        "  --zt-team <team>      Zero Trust team name\n"
        "  --zt-client-id <id>   Zero Trust Service Token Client ID\n"
        "  --zt-client-secret <s> Zero Trust Service Token Client Secret\n"
        "  --zt-token <jwt|url>  Zero Trust JWT or com.cloudflare.warp:// URL\n"
        "  --trace-test          fetch /cdn-cgi/trace\n"
        "  --keygen-test         check local keygen\n"
        "  --doh-test <domain>   test DoH resolution\n"
        "\n"
        "Quick Verify:\n"
        "  curl -x http://127.0.0.1:8085 \\\n"
        "    https://www.cloudflare.com/cdn-cgi/trace\n"
        "  curl -x socks5h://127.0.0.1:8086 \\\n"
        "    https://www.cloudflare.com/cdn-cgi/trace\n",
        stdout);
}

static bool menu_read_line(char *buf, size_t cap) {
    if (fgets(buf, (int)cap, stdin) == NULL) return false;
    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
        buf[--len] = '\0';
    }
    return true;
}

static bool menu_is_cmd(const char *s, const char *cmd) {
    while (*s && isspace((unsigned char)*s)) s++;
    while (*s && *cmd) {
        if (tolower((unsigned char)*s) != tolower((unsigned char)*cmd)) return false;
        s++;
        cmd++;
    }
    while (*s && isspace((unsigned char)*s)) s++;
    return (*s == '\0' && *cmd == '\0');
}

/* Returns: 0 = continue, -1 = back, -2 = main menu */
static int menu_nav_check(const char *s) {
    if (menu_is_cmd(s, "0") || menu_is_cmd(s, "back") || menu_is_cmd(s, "b")) return -1;
    if (menu_is_cmd(s, "00") || menu_is_cmd(s, "menu") || menu_is_cmd(s, "m")) return -2;
    return 0;
}

static void menu_pause(void) {
    char tmp[16];
    printf("\nPress Enter...");
    fflush(stdout);
    (void)menu_read_line(tmp, sizeof(tmp));
}

static void menu_env_or(const char *key, const char *def, char *out, size_t cap) {
    if (wm_env_get(key, out, cap) != 0 || out[0] == '\0') {
        snprintf(out, cap, "%s", def);
    }
}

static void menu_trunc(const char *in, char *out, size_t max_vis) {
    size_t len = strlen(in);
    if (len <= max_vis) {
        memcpy(out, in, len + 1);
    } else if (max_vis > 3) {
        memcpy(out, in, max_vis - 3);
        out[max_vis - 3] = '.';
        out[max_vis - 2] = '.';
        out[max_vis - 1] = '.';
        out[max_vis] = '\0';
    } else {
        out[0] = '\0';
    }
}

static bool menu_is_insecure(void) {
    char v[16];
    if (wm_env_get("WARPMUX_INSECURE", v, sizeof(v)) == 0 && v[0] != '\0') {
        if (strcmp(v, "1") == 0 || strcmp(v, "true") == 0 || strcmp(v, "yes") == 0) return true;
        if (strcmp(v, "0") == 0 || strcmp(v, "false") == 0 || strcmp(v, "no") == 0) return false;
    }
    if (wm_env_get("WARPMUX_TLS_VERIFY", v, sizeof(v)) == 0 && v[0] != '\0') {
        if (strcmp(v, "1") == 0 || strcmp(v, "true") == 0 || strcmp(v, "yes") == 0) return false;
        if (strcmp(v, "0") == 0 || strcmp(v, "false") == 0 || strcmp(v, "no") == 0) return true;
    }
    return true;
}

static bool menu_is_h2_default(void) {
    char v[16];
    if (wm_env_get("WARPMUX_MASQUE_HTTP2", v, sizeof(v)) != 0 || v[0] == '\0') {
        return true; /* H2 is default */
    }
    if (strcmp(v, "0") == 0 || strcmp(v, "false") == 0 || strcmp(v, "no") == 0) {
        return false;
    }
    return true;
}

static void menu_prompt_set(const char *label, const char *env_key, const char *cur_hint) {
    char buf[256], short_cur[28];
    menu_trunc(cur_hint, short_cur, 26);
    printf("\n%s (now: %s)\n", label, short_cur);
    printf("Enter=keep, -=clear > ");
    fflush(stdout);
    if (!menu_read_line(buf, sizeof(buf)) || buf[0] == '\0') return;
    if (strcmp(buf, "-") == 0) {
        wm_env_set(env_key, "");
    } else {
        wm_env_set(env_key, buf);
    }
}

static void menu_pick_ip_family(void) {
    char line[32];
    printf("\n--- IP Family ---\n");
    printf("  [1] v4    IPv4 only (default)\n");
    printf("  [2] v6    IPv6 only\n");
    printf("  [3] both  Dual stack\n");
    printf("  [0] Cancel\n");
    printf("Select [0-3]: ");
    fflush(stdout);
    if (!menu_read_line(line, sizeof(line))) return;
    if (menu_nav_check(line) != 0) return;
    switch (atoi(line)) {
        case 1: wm_env_set("WARPMUX_IP", "v4"); break;
        case 2: wm_env_set("WARPMUX_IP", "v6"); break;
        case 3: wm_env_set("WARPMUX_IP", "both"); break;
        default: break;
    }
}

static void menu_pick_noize(void) {
    char line[64], cur[64];
    printf("\n--- Noize Profile ---\n");
    printf("  [1] off     Disabled\n");
    printf("  [2] gfw     Anti-DPI preset\n");
    printf("  [3] custom  Enter name\n");
    printf("  [0] Cancel\n");
    printf("Select [0-3]: ");
    fflush(stdout);
    if (!menu_read_line(line, sizeof(line))) return;
    if (menu_nav_check(line) != 0) return;
    switch (atoi(line)) {
        case 1: wm_env_set("WARPMUX_NOIZE", ""); break;
        case 2: wm_env_set("WARPMUX_NOIZE", "gfw"); break;
        case 3:
            menu_env_or("WARPMUX_NOIZE", "off", cur, sizeof(cur));
            menu_prompt_set("Custom noize profile", "WARPMUX_NOIZE", cur);
            break;
        default: break;
    }
}

static void menu_split_host_port(const char *addr, const char *def_host, const char *def_port,
                                 char *host_out, size_t hcap, char *port_out, size_t pcap) {
    if (!addr || !addr[0] || strcmp(addr, "off") == 0 || strcmp(addr, "none") == 0) {
        snprintf(host_out, hcap, "%s", def_host);
        snprintf(port_out, pcap, "%s", def_port);
        return;
    }
    const char *colon = strrchr(addr, ':');
    if (colon && colon > addr && colon[1] != '\0') {
        size_t hlen = (size_t)(colon - addr);
        if (hlen >= hcap) hlen = hcap - 1;
        memcpy(host_out, addr, hlen);
        host_out[hlen] = '\0';
        snprintf(port_out, pcap, "%s", colon + 1);
    } else {
        snprintf(host_out, hcap, "%.*s", (int)(hcap > 0 ? hcap - 1 : 0), addr);
        snprintf(port_out, pcap, "%s", def_port);
    }
}

static void menu_apply_host_port(const char *env_key, const char *host, const char *port) {
    char buf[160];
    snprintf(buf, sizeof(buf), "%s:%s", host, port);
    wm_env_set(env_key, buf);
}

static void menu_pick_proxy_mode(void) {
    char line[32];
    printf("\n--- Proxy Mode ---\n");
    printf("  [1] mixed   HTTP+SOCKS5 (1 port)\n");
    printf("  [2] http    HTTP only\n");
    printf("  [3] socks5  SOCKS5 only\n");
    printf("  [4] dual    HTTP+SOCKS5 (2 ports)\n");
    printf("  [0] Cancel\n");
    printf("Select [0-4]: ");
    fflush(stdout);
    if (!menu_read_line(line, sizeof(line))) return;
    if (menu_nav_check(line) != 0) return;
    switch (atoi(line)) {
        case 1: wm_env_set("WARPMUX_PROXY_MODE", "mixed");  break;
        case 2: wm_env_set("WARPMUX_PROXY_MODE", "http");   break;
        case 3: wm_env_set("WARPMUX_PROXY_MODE", "socks5"); break;
        case 4: wm_env_set("WARPMUX_PROXY_MODE", "dual");   break;
        default: break;
    }
}

static void menu_pick_log_level(void) {
    char line[32];
    printf("\n--- Log Level ---\n");
    printf("  [1] error\n");
    printf("  [2] warn\n");
    printf("  [3] info (default)\n");
    printf("  [4] debug\n");
    printf("  [5] trace\n");
    printf("  [0] Cancel\n");
    printf("Select [0-5]: ");
    fflush(stdout);
    if (!menu_read_line(line, sizeof(line))) return;
    if (menu_nav_check(line) != 0) return;
    switch (atoi(line)) {
        case 1: wm_env_set("WARPMUX_LOG_LEVEL", "error"); break;
        case 2: wm_env_set("WARPMUX_LOG_LEVEL", "warn"); break;
        case 3: wm_env_set("WARPMUX_LOG_LEVEL", "info"); break;
        case 4: wm_env_set("WARPMUX_LOG_LEVEL", "debug"); break;
        case 5: wm_env_set("WARPMUX_LOG_LEVEL", "trace"); break;
        default: break;
    }
}

static void menu_about_box(void) {
    char haddr[64], saddr[64], sh[24], ss[24];
    menu_env_or("WARPMUX_HTTP_PROXY", "127.0.0.1:8085", haddr, sizeof(haddr));
    menu_env_or("WARPMUX_SOCKS", "127.0.0.1:8086", saddr, sizeof(saddr));
    menu_trunc(haddr, sh, 22);
    menu_trunc(saddr, ss, 22);

    printf("\n================================================\n");
    printf("  About warpmux v%s\n", WARPMUX_VERSION);
    printf("================================================\n");
    printf("  C11 Cloudflare WARP client (no TUN/admin)\n");
    printf("  MASQUE H2/H3 & WireGuard -> HTTP/SOCKS5\n");
    char pmode[16];
    menu_env_or("WARPMUX_PROXY_MODE", "mixed", pmode, sizeof(pmode));
    if (strcmp(pmode, "mixed") == 0) {
        printf("  Mixed  : %s (HTTP+SOCKS5)\n", sh);
    } else if (strcmp(pmode, "http") == 0) {
        printf("  HTTP   : %s\n", sh);
    } else if (strcmp(pmode, "socks5") == 0) {
        printf("  SOCKS5 : %s\n", ss);
    } else {
        printf("  HTTP   : %s\n", sh);
        printf("  SOCKS5 : %s\n", ss);
    }
    printf("  Repo   : github.com/onmux/warpmux\n");
    printf("================================================\n");
    menu_pause();
}

static void menu_reset_defaults(void) {
    wm_env_clear();
    wm_env_set("WARPMUX_PROTOCOL", "masque");
    wm_env_set("WARPMUX_MASQUE_HTTP2", "1");
    wm_env_set("WARPMUX_HTTP_PROXY", "127.0.0.1:8085");
    wm_env_set("WARPMUX_SOCKS", "127.0.0.1:8086");
    wm_env_set("WARPMUX_PROXY_MODE", "mixed");
    wm_env_set("WARPMUX_IP", "v4");
    wm_env_set("WARPMUX_LOG_LEVEL", "info");
    wm_env_set("WARPMUX_ZERO_TRUST", "0");
}

static void menu_print_status_header(bool serve_only) {
    char proto[32], bind[128], haddr[128], peer[128], sni[128], cfg[128], logl[32];
    char noize[64], ipfam[16];
    char s_cfg[36], s_h[36], s_b[36], s_peer[18], s_sni[18], s_nz[12];
    menu_env_or("WARPMUX_PROTOCOL", "masque", proto, sizeof(proto));
    bool is_h2    = menu_is_h2_default();
    bool is_qv2   = wm_env_flag("WARPMUX_QUIC_V2");
    bool is_frag  = wm_env_flag("WARPMUX_MASQUE_H2_FRAGMENT");
    bool is_insec = menu_is_insecure();
    bool is_stat  = wm_env_flag("WARPMUX_STATS");

    const char *mode_lbl = serve_only ? "local-only"
                         : (strcmp(proto, "wg") == 0) ? "wireguard"
                         : is_h2 ? "masque-h2"
                                 : "masque-h3";

    menu_env_or("WARPMUX_HTTP_PROXY", "127.0.0.1:8085", haddr, sizeof(haddr));
    menu_env_or("WARPMUX_SOCKS", "127.0.0.1:8086", bind, sizeof(bind));
    menu_env_or("WARPMUX_PEER", "auto", peer, sizeof(peer));
    if (strcmp(proto, "wg") == 0) {
        char wp[128];
        if (wm_env_get("WARPMUX_WG_PEER", wp, sizeof(wp)) == 0 && wp[0]) {
            snprintf(peer, sizeof(peer), "%s", wp);
        }
    } else {
        char mp[128];
        if (wm_env_get("WARPMUX_MASQUE_PEER", mp, sizeof(mp)) == 0 && mp[0]) {
            snprintf(peer, sizeof(peer), "%s", mp);
        }
    }
    menu_env_or("WARPMUX_MASQUE_SNI", "default", sni, sizeof(sni));
    bool is_zt_mode = wm_env_flag("WARPMUX_ZERO_TRUST");
    if (strcmp(proto, "masque") == 0) {
        menu_env_or("WARPMUX_MASQUE_CONFIG",
                    is_zt_mode ? "warpmux-masque-zt.toml" : "warpmux-masque.toml",
                    cfg, sizeof(cfg));
    } else {
        menu_env_or("WARPMUX_CONFIG",
                    is_zt_mode ? "warpmux-zt.toml" : "warpmux.toml",
                    cfg, sizeof(cfg));
    }
    menu_env_or("WARPMUX_LOG_LEVEL", "info", logl, sizeof(logl));
    menu_env_or("WARPMUX_NOIZE", "off", noize, sizeof(noize));
    menu_env_or("WARPMUX_IP", "v4", ipfam, sizeof(ipfam));

    menu_trunc(cfg, s_cfg, 35);
    menu_trunc(haddr, s_h, 35);
    menu_trunc(bind, s_b, 35);
    menu_trunc(peer, s_peer, 16);
    menu_trunc(sni, s_sni, 16);
    menu_trunc(noize, s_nz, 10);

    printf("\n================================================\n");
    printf("  warpmux v%s - WARP Console\n", WARPMUX_VERSION);
    printf("================================================\n");
    printf("Config   : %s (%s)\n", s_cfg, is_zt_mode ? "Zero Trust" : "Consumer");
    printf("Mode     : %s (%s)\n", mode_lbl, ipfam);
    char pmode[16];
    menu_env_or("WARPMUX_PROXY_MODE", "mixed", pmode, sizeof(pmode));
    if (strcmp(pmode, "mixed") == 0) {
        printf("Mixed    : %s\n", s_h);
    } else if (strcmp(pmode, "http") == 0) {
        printf("HTTP     : %s\n", s_h);
    } else if (strcmp(pmode, "socks5") == 0) {
        printf("SOCKS5   : %s\n", s_b);
    } else {
        printf("HTTP     : %s\n", s_h);
        printf("SOCKS5   : %s\n", s_b);
    }
    printf("Peer/SNI : %s | %s\n", s_peer, s_sni);
    printf("Anti-DPI : frag=%s | nz=%s | q=%s | %s\n",
           is_frag ? "on" : "off", s_nz,
           is_qv2 ? "v2" : "v1", is_insec ? "insec" : "ok");
    printf("Log/Stat : %s | stats=%s\n", logl, is_stat ? "on" : "off");
    printf("------------------------------------------------\n");
}

static void menu_select_mode(bool *serve_only) {
    char line[32];
    printf("\n--- Select Active Mode ---\n");
    printf("(0 or 'back' to return)\n");
    printf("  [1] masque-h2   TCP/TLS (default)\n");
    printf("  [2] masque-h3   QUIC v1 / UDP\n");
    printf("  [3] wireguard   UDP tunnel\n");
    printf("  [4] local-only  Proxies, no tunnel\n");
    printf("  [0] Back to Main Menu\n");
    printf("Select [0-4]: ");
    fflush(stdout);
    if (!menu_read_line(line, sizeof(line))) return;
    if (menu_nav_check(line) != 0) return;
    switch (atoi(line)) {
        case 1:
            if (serve_only) *serve_only = false;
            wm_env_set("WARPMUX_PROTOCOL", "masque");
            wm_env_set("WARPMUX_MASQUE_HTTP2", "1");
            break;
        case 2:
            if (serve_only) *serve_only = false;
            wm_env_set("WARPMUX_PROTOCOL", "masque");
            wm_env_set("WARPMUX_MASQUE_HTTP2", "0");
            break;
        case 3:
            if (serve_only) *serve_only = false;
            wm_env_set("WARPMUX_PROTOCOL", "wg");
            break;
        case 4:
            if (serve_only) *serve_only = true;
            break;
        default:
            break;
    }
}

static void menu_peer_tls(void) {
    char line[32], cur[128], sv[24];
    for (;;) {
        printf("\n--- Peer, SNI & TLS ---\n");
        printf("(0/'back' = return, 00 = menu)\n");

        menu_env_or("WARPMUX_PEER", "auto", cur, sizeof(cur));
        menu_trunc(cur, sv, 22);
        printf("  [1] General Peer  : %s\n", sv);

        menu_env_or("WARPMUX_MASQUE_PEER", "auto", cur, sizeof(cur));
        menu_trunc(cur, sv, 22);
        printf("  [2] MASQUE Peer   : %s\n", sv);

        menu_env_or("WARPMUX_WG_PEER", "auto", cur, sizeof(cur));
        menu_trunc(cur, sv, 22);
        printf("  [3] WG Peer       : %s\n", sv);

        menu_env_or("WARPMUX_MASQUE_SNI", "default", cur, sizeof(cur));
        menu_trunc(cur, sv, 22);
        printf("  [4] MASQUE SNI    : %s\n", sv);

        menu_env_or("WARPMUX_IP", "v4", cur, sizeof(cur));
        menu_trunc(cur, sv, 22);
        printf("  [5] IP Family     : %s\n", sv);

        printf("  [6] QUIC Version  : %s\n",
               wm_env_flag("WARPMUX_QUIC_V2") ? "v2" : "v1");
        printf("  [7] TLS Verify    : %s\n",
               menu_is_insecure() ? "insecure" : "verify");

        menu_env_or("WARPMUX_CONFIG", "warpmux.toml", cur, sizeof(cur));
        menu_trunc(cur, sv, 22);
        printf("  [8] WG Config     : %s\n", sv);

        menu_env_or("WARPMUX_MASQUE_CONFIG", "warpmux-masque.toml", cur, sizeof(cur));
        menu_trunc(cur, sv, 22);
        printf("  [9] MASQUE Config : %s\n", sv);

        printf("  [0] Back to Main Menu\n");
        printf("Select [0-9]: ");
        fflush(stdout);
        if (!menu_read_line(line, sizeof(line))) return;
        if (menu_nav_check(line) != 0) return;
        switch (atoi(line)) {
            case 1:
                menu_env_or("WARPMUX_PEER", "auto", cur, sizeof(cur));
                menu_prompt_set("General peer ip:port", "WARPMUX_PEER", cur);
                break;
            case 2:
                menu_env_or("WARPMUX_MASQUE_PEER", "auto", cur, sizeof(cur));
                menu_prompt_set("MASQUE peer ip:port", "WARPMUX_MASQUE_PEER", cur);
                break;
            case 3:
                menu_env_or("WARPMUX_WG_PEER", "auto", cur, sizeof(cur));
                menu_prompt_set("WG peer ip:port", "WARPMUX_WG_PEER", cur);
                break;
            case 4:
                menu_env_or("WARPMUX_MASQUE_SNI", "default", cur, sizeof(cur));
                menu_prompt_set("MASQUE SNI host", "WARPMUX_MASQUE_SNI", cur);
                break;
            case 5:
                menu_pick_ip_family();
                break;
            case 6:
                wm_env_set("WARPMUX_QUIC_V2", wm_env_flag("WARPMUX_QUIC_V2") ? "0" : "1");
                break;
            case 7:
                if (menu_is_insecure()) {
                    wm_env_set("WARPMUX_INSECURE", "0");
                    wm_env_set("WARPMUX_TLS_VERIFY", "1");
                } else {
                    wm_env_set("WARPMUX_INSECURE", "1");
                    wm_env_set("WARPMUX_TLS_VERIFY", "0");
                }
                break;
            case 8:
                menu_env_or("WARPMUX_CONFIG", "warpmux.toml", cur, sizeof(cur));
                menu_prompt_set("WG config path", "WARPMUX_CONFIG", cur);
                break;
            case 9:
                menu_env_or("WARPMUX_MASQUE_CONFIG", "warpmux-masque.toml", cur, sizeof(cur));
                menu_prompt_set("MASQUE config path", "WARPMUX_MASQUE_CONFIG", cur);
                break;
            default:
                break;
        }
    }
}

static void menu_antidpi(void) {
    char line[32], cur[64], sv[24];
    for (;;) {
        printf("\n--- Anti-DPI & Tunnel ---\n");
        printf("(0/'back' = return, 00 = menu)\n");

        menu_env_or("WARPMUX_NOIZE", "off", cur, sizeof(cur));
        menu_trunc(cur, sv, 20);
        printf("  [1] Noize Profile   : %s\n", sv);

        menu_env_or("WARPMUX_WG_KEEPALIVE", "default", cur, sizeof(cur));
        menu_trunc(cur, sv, 20);
        printf("  [2] WG Keepalive    : %s\n", sv);

        printf("  [3] H2 TLS Frag     : %s\n",
               wm_env_flag("WARPMUX_MASQUE_H2_FRAGMENT") ? "ON" : "OFF");
        printf("  [4] H2 SNI Split    : %s\n",
               wm_env_flag("WARPMUX_MASQUE_H2_FRAGMENT_SNI") ? "ON" : "OFF");

        menu_env_or("WARPMUX_MASQUE_H2_FRAGMENT_SIZE", "auto", cur, sizeof(cur));
        menu_trunc(cur, sv, 20);
        printf("  [5] Frag Size (B)   : %s\n", sv);

        menu_env_or("WARPMUX_MASQUE_H2_FRAGMENT_DELAY", "auto", cur, sizeof(cur));
        menu_trunc(cur, sv, 20);
        printf("  [6] Frag Delay (ms) : %s\n", sv);

        printf("  [0] Back to Main Menu\n");
        printf("Select [0-6]: ");
        fflush(stdout);
        if (!menu_read_line(line, sizeof(line))) return;
        if (menu_nav_check(line) != 0) return;
        switch (atoi(line)) {
            case 1:
                menu_pick_noize();
                break;
            case 2:
                menu_env_or("WARPMUX_WG_KEEPALIVE", "default", cur, sizeof(cur));
                menu_prompt_set("Keepalive (seconds)", "WARPMUX_WG_KEEPALIVE", cur);
                break;
            case 3:
                wm_env_set("WARPMUX_MASQUE_H2_FRAGMENT",
                           wm_env_flag("WARPMUX_MASQUE_H2_FRAGMENT") ? "0" : "1");
                break;
            case 4:
                wm_env_set("WARPMUX_MASQUE_H2_FRAGMENT_SNI",
                           wm_env_flag("WARPMUX_MASQUE_H2_FRAGMENT_SNI") ? "0" : "1");
                break;
            case 5:
                menu_env_or("WARPMUX_MASQUE_H2_FRAGMENT_SIZE", "auto", cur, sizeof(cur));
                menu_prompt_set("Fragment size (bytes)", "WARPMUX_MASQUE_H2_FRAGMENT_SIZE", cur);
                break;
            case 6:
                menu_env_or("WARPMUX_MASQUE_H2_FRAGMENT_DELAY", "auto", cur, sizeof(cur));
                menu_prompt_set("Fragment delay (ms)", "WARPMUX_MASQUE_H2_FRAGMENT_DELAY", cur);
                break;
            default:
                break;
        }
    }
}

static void menu_network_log(void) {
    char line[32], cur[128], sv[24];
    char haddr[128], saddr[128], lhost[64], hport[16], sport[16], inbuf[64];
    for (;;) {
        menu_env_or("WARPMUX_HTTP_PROXY", "127.0.0.1:8085", haddr, sizeof(haddr));
        menu_env_or("WARPMUX_SOCKS", "127.0.0.1:8086", saddr, sizeof(saddr));
        menu_split_host_port(haddr, "127.0.0.1", "8085", lhost, sizeof(lhost), hport, sizeof(hport));
        {
            char shost_tmp[64];
            menu_split_host_port(saddr, lhost, "8086", shost_tmp, sizeof(shost_tmp), sport, sizeof(sport));
        }

        printf("\n--- Network, Ports & Log ---\n");
        printf("(0/'back' = return, 00 = menu)\n");

        menu_trunc(lhost, sv, 16);
        printf("  [1] Listen Host           : %s\n", sv);

        printf("  [2] Mixed / HTTP Port     : %s\n", hport);
        printf("  [3] SOCKS5 Port           : %s\n", sport);

        menu_env_or("WARPMUX_PROXY_MODE", "mixed", cur, sizeof(cur));
        menu_trunc(cur, sv, 16);
        printf("  [4] Proxy Mode            : %s\n", sv);

        menu_env_or("WARPMUX_UPSTREAM", "none", cur, sizeof(cur));
        menu_trunc(cur, sv, 16);
        printf("  [5] Upstream URL          : %s\n", sv);

        menu_env_or("WARPMUX_ROUTE_BLOCK", "none", cur, sizeof(cur));
        menu_trunc(cur, sv, 16);
        printf("  [6] Block Rules           : %s\n", sv);

        menu_env_or("WARPMUX_ROUTE_DIRECT", "none", cur, sizeof(cur));
        menu_trunc(cur, sv, 16);
        printf("  [7] Direct Rules          : %s\n", sv);

        menu_env_or("WARPMUX_NAT64", "auto", cur, sizeof(cur));
        menu_trunc(cur, sv, 16);
        printf("  [8] NAT64 Prefix          : %s\n", sv);

        menu_env_or("WARPMUX_MARK", "none", cur, sizeof(cur));
        menu_trunc(cur, sv, 16);
        printf("  [9] Socket Mark           : %s\n", sv);

        menu_env_or("WARPMUX_LOG_LEVEL", "info", cur, sizeof(cur));
        menu_trunc(cur, sv, 16);
        printf(" [10] Log Level             : %s\n", sv);

        printf(" [11] Stats Log             : %s\n",
               wm_env_flag("WARPMUX_STATS") ? "ON" : "OFF");

        menu_env_or("WARPMUX_STATS_SECS", "60", cur, sizeof(cur));
        menu_trunc(cur, sv, 16);
        printf(" [12] Stats Secs            : %s\n", sv);

        printf("  [0] Back to Main Menu\n");
        printf("Select [0-12]: ");
        fflush(stdout);
        if (!menu_read_line(line, sizeof(line))) return;
        if (menu_nav_check(line) != 0) return;
        switch (atoi(line)) {
            case 1:
                printf("Listen Host [%s]: ", lhost);
                fflush(stdout);
                if (menu_read_line(inbuf, sizeof(inbuf)) && inbuf[0] && menu_nav_check(inbuf) == 0) {
                    menu_apply_host_port("WARPMUX_HTTP_PROXY", inbuf, hport);
                    menu_apply_host_port("WARPMUX_SOCKS", inbuf, sport);
                }
                break;
            case 2:
                printf("Mixed / HTTP Port [%s]: ", hport);
                fflush(stdout);
                if (menu_read_line(inbuf, sizeof(inbuf)) && inbuf[0] && menu_nav_check(inbuf) == 0) {
                    menu_apply_host_port("WARPMUX_HTTP_PROXY", lhost, inbuf);
                }
                break;
            case 3:
                printf("SOCKS5 Port [%s]: ", sport);
                fflush(stdout);
                if (menu_read_line(inbuf, sizeof(inbuf)) && inbuf[0] && menu_nav_check(inbuf) == 0) {
                    menu_apply_host_port("WARPMUX_SOCKS", lhost, inbuf);
                }
                break;
            case 4:
                menu_pick_proxy_mode();
                break;
            case 5:
                menu_env_or("WARPMUX_UPSTREAM", "none", cur, sizeof(cur));
                menu_prompt_set("Upstream proxy URL", "WARPMUX_UPSTREAM", cur);
                break;
            case 6:
                menu_env_or("WARPMUX_ROUTE_BLOCK", "none", cur, sizeof(cur));
                menu_prompt_set("Block rules list", "WARPMUX_ROUTE_BLOCK", cur);
                break;
            case 7:
                menu_env_or("WARPMUX_ROUTE_DIRECT", "none", cur, sizeof(cur));
                menu_prompt_set("Direct bypass list", "WARPMUX_ROUTE_DIRECT", cur);
                break;
            case 8:
                menu_env_or("WARPMUX_NAT64", "auto", cur, sizeof(cur));
                menu_prompt_set("NAT64 prefix", "WARPMUX_NAT64", cur);
                break;
            case 9:
                menu_env_or("WARPMUX_MARK", "none", cur, sizeof(cur));
                menu_prompt_set("Socket mark (Linux)", "WARPMUX_MARK", cur);
                break;
            case 10:
                menu_pick_log_level();
                break;
            case 11:
                wm_env_set("WARPMUX_STATS", wm_env_flag("WARPMUX_STATS") ? "0" : "1");
                break;
            case 12:
                menu_env_or("WARPMUX_STATS_SECS", "60", cur, sizeof(cur));
                menu_prompt_set("Stats interval (secs)", "WARPMUX_STATS_SECS", cur);
                break;
            default:
                break;
        }
    }
}

static int menu_tools(bool *masque_h3_test, bool *masque_h2_test, bool *wg_test,
                      bool *probe_test, bool *register_test, bool *trace_test,
                      bool *keygen_test, bool *zero_trust) {
    char line[32];
    printf("\n--- Tools & Diagnostics ---\n");
    printf("(0 or 'back' to return)\n");
    printf("  [1] Test MASQUE H2  TCP/TLS check\n");
    printf("  [2] Test MASQUE H3  QUIC/UDP check\n");
    printf("  [3] Test WireGuard  UDP check\n");
    printf("  [4] Probe Gateways  Scan /24 peers\n");
    printf("  [5] Register WARP   New identity\n");
    printf("  [6] Trace Check     WARP status\n");
    (void)zero_trust;
    printf("  [7] Keygen Check    Local key test\n");
    printf("  [0] Back to Main Menu\n");
    printf("Select [0-7]: ");
    fflush(stdout);
    if (!menu_read_line(line, sizeof(line))) return 0;
    if (menu_nav_check(line) != 0) return 0;
    switch (atoi(line)) {
        case 1: if (masque_h2_test) *masque_h2_test = true; return 1;
        case 2: if (masque_h3_test) *masque_h3_test = true; return 1;
        case 3: if (wg_test)        *wg_test = true;        return 1;
        case 4: if (probe_test)     *probe_test = true;     return 1;
        case 5: if (register_test)  *register_test = true;  return 1;
        case 6: if (trace_test)     *trace_test = true;     return 1;
        case 7: if (keygen_test)    *keygen_test = true;    return 1;
        default: return 0;
    }
}

static void menu_help(void) {
    char line[32];
    for (;;) {
        printf("\n--- Help & Flags ---\n");
        printf("(0 or 'back' to return)\n");
        printf("  [1] Full Help\n");
        printf("  [2] Compact Flags\n");
        printf("  [0] Back to Main Menu\n");
        printf("Select [0-2]: ");
        fflush(stdout);
        if (!menu_read_line(line, sizeof(line))) return;
        if (menu_nav_check(line) != 0) return;
        int h = atoi(line);
        if (h == 1) { printf("\n"); wm_cli_usage(); menu_pause(); }
        else if (h == 2) { printf("\n"); wm_cli_flags(); menu_pause(); }
    }
}


static void menu_zt_normalize_team(const char *raw, char *out, size_t cap) {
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

static void menu_zt_do_enroll(bool use_service_token, bool is_masque, const char *cfg_path) {
    char team_raw[256] = {0};
    char team[128] = {0};
    char cid[256] = {0};
    char csec[512] = {0};
    char input_buf[4096] = {0};
    char jwt[4096] = {0};

    wm_error_t nerr = wm_net_init();
    if (nerr.code != WM_OK) {
        printf("  Network init error: %s\n", nerr.message);
        menu_pause();
        return;
    }

    if (use_service_token) {
        printf("\n--- Zero Trust: Service Token Enrollment ---\n");
        printf("(Credentials are cleared from memory and never saved or logged.)\n");
        printf("Team name (<team>.cloudflareaccess.com): ");
        fflush(stdout);
        if (!menu_read_line(team_raw, sizeof(team_raw))) return;
        if (menu_nav_check(team_raw) != 0) return;
        menu_zt_normalize_team(team_raw, team, sizeof(team));
        if (team[0] == '\0') {
            printf("  Error: team name cannot be empty.\n");
            menu_pause();
            return;
        }
        printf("CF-Access-Client-Id     : ");
        fflush(stdout);
        if (!menu_read_line(cid, sizeof(cid)) || cid[0] == '\0') {
            printf("  Canceled (empty Client ID).\n");
            goto done;
        }
        printf("CF-Access-Client-Secret : ");
        fflush(stdout);
        if (!menu_read_line(csec, sizeof(csec)) || csec[0] == '\0') {
            printf("  Canceled (empty Client Secret).\n");
            goto done;
        }
        printf("Exchanging Service Token with https://%s.cloudflareaccess.com/warp ...\n", team);
        wm_frag_cfg_t frag = wm_frag_disabled();
        wm_error_t terr = wm_zt_fetch_jwt_service_token(team, cid, csec, true, NULL, &frag, jwt, sizeof(jwt));
        memset(cid, 0, sizeof(cid));
        memset(csec, 0, sizeof(csec));
        if (terr.code != WM_OK) {
            printf("  Error: %s\n", terr.message);
            menu_pause();
            goto done;
        }
    } else {
        printf("\n--- Zero Trust: Access JWT Enrollment ---\n");
        printf("(Token is cleared from memory and never saved or logged.)\n");
        printf("Paste Access JWT token: ");
        fflush(stdout);
        if (!menu_read_line(input_buf, sizeof(input_buf)) || input_buf[0] == '\0') {
            printf("  Canceled (empty token).\n");
            goto done;
        }
        if (menu_nav_check(input_buf) != 0) goto done;
        bool ok = wm_zt_extract_token(input_buf, jwt, sizeof(jwt));
        memset(input_buf, 0, sizeof(input_buf));
        if (!ok) {
            printf("  Error: invalid JWT format (expected 3 dot-separated segments).\n");
            menu_pause();
            goto done;
        }
    }

    wm_identity_t id;
    wm_identity_init(&id);
    wm_frag_cfg_t frag = wm_frag_disabled();
    wm_error_t rerr = wm_api_register_warp_jwt(is_masque, NULL, true, jwt, NULL, &frag, &id);
    memset(jwt, 0, sizeof(jwt));
    if (rerr.code != WM_OK) {
        wm_identity_free(&id);
        printf("  Registration error: %s\n", rerr.message);
        menu_pause();
        goto done;
    }

    if (is_masque && cfg_path && cfg_path[0]) {
        wm_error_t cerr = wm_api_ensure_masque_cert(&id, cfg_path, NULL, true, NULL, &frag);
        if (cerr.code != WM_OK) {
            printf("  Warning: MASQUE certificate setup failed: %s\n", cerr.message);
        }
    }

    printf("\n  Enrolled Zero Trust %s device!\n", is_masque ? "MASQUE" : "WireGuard");
    printf("    device_id : %s\n", id.device_id ? id.device_id : "");
    printf("    ipv4/ipv6 : %s / %s\n", id.ipv4, id.ipv6);
    printf("    endpoint  : %s\n", id.assigned_endpoint ? id.assigned_endpoint : "");
    wm_error_t serr = wm_config_save(cfg_path, &id);
    if (serr.code == WM_OK) {
        printf("    saved     : %s\n", cfg_path);
    } else {
        printf("  Warning: failed to save %s: %s\n", cfg_path, serr.message);
    }
    wm_identity_free(&id);
    menu_pause();

done:
    memset(cid, 0, sizeof(cid));
    memset(csec, 0, sizeof(csec));
    memset(input_buf, 0, sizeof(input_buf));
    memset(jwt, 0, sizeof(jwt));
}

static void menu_zero_trust(void) {
    char line[32];
    for (;;) {
        char proto[32], zt_cfg[256], cons_cfg[256];
        menu_env_or("WARPMUX_PROTOCOL", "masque", proto, sizeof(proto));
        bool is_masque = (strcmp(proto, "masque") == 0);
        bool zt_on = wm_env_flag("WARPMUX_ZERO_TRUST");

        if (is_masque) {
            menu_env_or("WARPMUX_MASQUE_CONFIG", "warpmux-masque-zt.toml", zt_cfg, sizeof(zt_cfg));
            menu_env_or("WARPMUX_MASQUE_CONFIG", "warpmux-masque.toml", cons_cfg, sizeof(cons_cfg));
        } else {
            menu_env_or("WARPMUX_CONFIG", "warpmux-zt.toml", zt_cfg, sizeof(zt_cfg));
            menu_env_or("WARPMUX_CONFIG", "warpmux.toml", cons_cfg, sizeof(cons_cfg));
        }

        wm_identity_t zt_id;
        bool has_zt = false;
        wm_identity_init(&zt_id);
        (void)wm_config_load(zt_cfg, &zt_id, &has_zt);
        bool zt_enrolled = (has_zt && zt_id.device_id && strncmp(zt_id.device_id, "t.", 2) == 0);

        printf("\n--- Zero Trust (Cloudflare Teams) ---\n");
        printf("(0 or 'back' to return)\n");
        printf("  Zero Trust Mode : %s\n", zt_on ? "ON" : "OFF");
        printf("  Target protocol : %s\n", is_masque ? "MASQUE" : "WireGuard");
        printf("  ZT profile      : %s\n", zt_cfg);
        if (has_zt && zt_id.device_id && zt_id.device_id[0]) {
            printf("  ZT identity     : %s (%s)\n", zt_id.device_id, zt_enrolled ? "Zero Trust" : "Consumer");
        } else {
            printf("  ZT identity     : (not enrolled)\n");
        }
        printf("  Consumer file   : %s (preserved)\n", cons_cfg);
        wm_identity_free(&zt_id);

        printf("\n  [1] Toggle Zero Trust Mode    (%s -> %s)\n", zt_on ? "ON" : "OFF", zt_on ? "OFF" : "ON");
        printf("  [2] Enroll with Service Token (Recommended: Client ID + Secret)\n");
        printf("  [3] Enroll with Access JWT    (Direct JWT paste, no browser)\n");
        printf("  [4] Switch Target Protocol    (MASQUE / WireGuard)\n");
        printf("  [5] Setup Guide               (Cloudflare One steps)\n");
        printf("  [0] Back to Main Menu\n");
        printf("Select [0-5]: ");
        fflush(stdout);

        if (!menu_read_line(line, sizeof(line))) return;
        if (menu_nav_check(line) != 0) return;

        switch (atoi(line)) {
            case 1:
                if (zt_on) {
                    wm_env_set("WARPMUX_ZERO_TRUST", "0");
                    printf("  -> Zero Trust Mode is now OFF (using %s).\n", cons_cfg);
                } else {
                    wm_env_set("WARPMUX_ZERO_TRUST", "1");
                    if (!has_zt) {
                        printf("  -> Zero Trust Mode is now ON (not enrolled yet; pick [2] or [3]).\n");
                    } else {
                        printf("  -> Zero Trust Mode is now ON (using %s).\n", zt_cfg);
                    }
                }
                break;
            case 2:
                menu_zt_do_enroll(true, is_masque, zt_cfg);
                wm_env_set("WARPMUX_ZERO_TRUST", "1");
                break;
            case 3:
                menu_zt_do_enroll(false, is_masque, zt_cfg);
                wm_env_set("WARPMUX_ZERO_TRUST", "1");
                break;
            case 4:
                if (is_masque) {
                    wm_env_set("WARPMUX_PROTOCOL", "wg");
                    printf("  -> Target protocol switched to WireGuard.\n");
                } else {
                    wm_env_set("WARPMUX_PROTOCOL", "masque");
                    printf("  -> Target protocol switched to MASQUE.\n");
                }
                break;
            case 5:
                printf("\n--- Cloudflare One Service Token Guide ---\n");
                printf("  1. Access controls -> Service credentials -> Service Tokens\n");
                printf("  2. Create Service Token, copy Client ID and Client Secret.\n");
                printf("  3. Team & Resources -> Devices -> Management -> Device enrollment\n");
                printf("  4. Manage -> Policies -> Add policy:\n");
                printf("       Action  : Service Auth (required; Allow returns HTTP 403)\n");
                printf("       Include : Service Token -> select your token -> Save\n");
                menu_pause();
                break;
            default:
                break;
        }
    }
}

int wm_cli_menu(bool *serve_only,
                bool *masque_h3_test,
                bool *masque_h2_test,
                bool *wg_test,
                bool *probe_test,
                bool *register_test,
                bool *trace_test,
                bool *keygen_test,
                bool *zero_trust) {
    char tmp[64];
    if (wm_env_get("WARPMUX_PROTOCOL", tmp, sizeof(tmp)) != 0 || tmp[0] == '\0') {
        wm_env_set("WARPMUX_PROTOCOL", "masque");
    }
    if (wm_env_get("WARPMUX_MASQUE_HTTP2", tmp, sizeof(tmp)) != 0 || tmp[0] == '\0') {
        wm_env_set("WARPMUX_MASQUE_HTTP2", "1");
    }
    if (wm_env_get("WARPMUX_HTTP_PROXY", tmp, sizeof(tmp)) != 0 || tmp[0] == '\0') {
        wm_env_set("WARPMUX_HTTP_PROXY", "127.0.0.1:8085");
    }
    if (wm_env_get("WARPMUX_SOCKS", tmp, sizeof(tmp)) != 0 || tmp[0] == '\0') {
        wm_env_set("WARPMUX_SOCKS", "127.0.0.1:8086");
    }

    char line[32];
    for (;;) {
        menu_print_status_header(serve_only && *serve_only);
        printf("  [1] Start Tunnel Now\n");
        printf("  [2] Select Active Mode\n");
        printf("  [3] Peer, SNI & TLS Settings\n");
        printf("  [4] Anti-DPI & Tunnel Options\n");
        printf("  [5] Network, Ports & Log Settings\n");
        printf("  [6] Zero Trust (Teams)\n");
        printf("  [7] Tools & Diagnostics\n");
        printf("  [8] Help & Flags Reference\n");
        printf("  [9] About warpmux\n");
        printf("  [R] Reset Settings to Defaults\n");
        printf("  [0] Close\n");
        printf("------------------------------------------------\n");
        printf("Select [0-9, R]: ");
        fflush(stdout);

        if (!menu_read_line(line, sizeof(line))) return 0;
        if (menu_is_cmd(line, "0") || menu_is_cmd(line, "q") || menu_is_cmd(line, "exit")) {
            return 0;
        }
        if (menu_is_cmd(line, "r") || menu_is_cmd(line, "reset")) {
            if (serve_only) *serve_only = false;
            menu_reset_defaults();
            printf("  Reset to defaults.\n");
            continue;
        }
        int choice = atoi(line);

        switch (choice) {
            case 1:
                return 1;
            case 2:
                menu_select_mode(serve_only);
                break;
            case 3:
                menu_peer_tls();
                break;
            case 4:
                menu_antidpi();
                break;
            case 5:
                menu_network_log();
                break;
            case 6:
                menu_zero_trust();
                break;
            case 7:
                if (menu_tools(masque_h3_test, masque_h2_test, wg_test,
                               probe_test, register_test, trace_test, keygen_test, zero_trust)) {
                    return 1;
                }
                break;
            case 8:
                menu_help();
                break;
            case 9:
                menu_about_box();
                break;
            default:
                printf("  Invalid '%s'. Choose 0-9 or R.\n", line);
                break;
        }
    }
}

wm_error_t wm_cli_parse(int argc, const char *const *argv, wm_cli_action_t *out_parsed) {
    if (out_parsed != NULL) {
        *out_parsed = WM_CLI_RUN;
    }

    for (int i = 0; i < argc; i++) {
        const char *arg = argv[i];
        if (arg == NULL) continue;

        if (strcmp(arg, "-v") == 0 || strcmp(arg, "--version") == 0) {
            printf("warpmux %s\n", WARPMUX_VERSION);
            if (out_parsed != NULL) *out_parsed = WM_CLI_EXIT;
            return wm_err_ok();
        }
        if (strcmp(arg, "--about") == 0 || strcmp(arg, "about") == 0) {
            wm_cli_about();
            if (out_parsed != NULL) *out_parsed = WM_CLI_EXIT;
            return wm_err_ok();
        }
        if (strcmp(arg, "--flags") == 0 || strcmp(arg, "flags") == 0) {
            wm_cli_flags();
            if (out_parsed != NULL) *out_parsed = WM_CLI_EXIT;
            return wm_err_ok();
        }
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0 || strcmp(arg, "help") == 0) {
            wm_cli_usage();
            if (out_parsed != NULL) *out_parsed = WM_CLI_EXIT;
            return wm_err_ok();
        }

        bool matched = false;
        size_t count = sizeof(CLI_OPTS) / sizeof(CLI_OPTS[0]);
        for (size_t k = 0; k < count; k++) {
            if (strcmp(arg, CLI_OPTS[k].flag) == 0) {
                if (CLI_OPTS[k].fixed_value != NULL) {
                    wm_env_set(CLI_OPTS[k].env_key, CLI_OPTS[k].fixed_value);
                } else {
                    if (i + 1 >= argc) {
                        return wm_errf(WM_ERR_CLI, "%s requires a value", arg);
                    }
                    wm_env_set(CLI_OPTS[k].env_key, argv[++i]);
                }
                matched = true;
                break;
            }
        }

        if (!matched) {
            return wm_errf(WM_ERR_CLI, "unknown option '%s'", arg);
        }
    }

    return wm_err_ok();
}
