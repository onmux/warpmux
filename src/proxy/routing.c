#include "warpmux/proxy.h"


#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

typedef enum {
    MATCH_DOMAIN_SUFFIX = 0,
    MATCH_DOMAIN_FULL,
    MATCH_DOMAIN_KEYWORD,
    MATCH_NET_V4,
    MATCH_NET_V6,
    MATCH_PORTS,
    MATCH_PRIVATE
} matcher_kind_t;

typedef struct matcher_node {
    matcher_kind_t       kind;
    char                *text;
    uint8_t              addr[16];
    uint8_t              prefix_len;
    uint16_t             port_lo;
    uint16_t             port_hi;
    struct matcher_node *next;
} matcher_node_t;

struct wm_ruleset {
    matcher_node_t *block;
    matcher_node_t *direct;
};

static char *dup_lower(const char *s, size_t len) {
    char *out = malloc(len + 1);
    if (out == NULL) return NULL;
    for (size_t i = 0; i < len; i++) {
        out[i] = (char)tolower((unsigned char)s[i]);
    }
    out[len] = '\0';
    return out;
}

static bool ci_eq(const char *a, const char *b) {
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return false;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static bool parse_ipv4(const char *s, uint8_t out[4]) {
    struct in_addr a;
    if (inet_pton(AF_INET, s, &a) != 1) return false;
    memcpy(out, &a, 4);
    return true;
}

static bool parse_ipv6(const char *s, uint8_t out[16]) {
    struct in6_addr a;
    if (inet_pton(AF_INET6, s, &a) != 1) return false;
    memcpy(out, &a, 16);
    return true;
}

static bool parse_cidr(const char *raw, matcher_kind_t *kind_out, uint8_t addr_out[16], uint8_t *prefix_out) {
    char buf[128];
    size_t len = strlen(raw);
    if (len == 0 || len >= sizeof(buf)) return false;
    memcpy(buf, raw, len + 1);

    char *slash = strchr(buf, '/');
    int prefix = -1;
    if (slash != NULL) {
        *slash = '\0';
        char *end = NULL;
        long p = strtol(slash + 1, &end, 10);
        if (end == slash + 1 || *end != '\0' || p < 0 || p > 128) return false;
        prefix = (int)p;
    }

    if (parse_ipv4(buf, addr_out)) {
        if (prefix < 0) prefix = 32;
        if (prefix > 32) return false;
        *kind_out   = MATCH_NET_V4;
        *prefix_out = (uint8_t)prefix;
        return true;
    }
    if (parse_ipv6(buf, addr_out)) {
        if (prefix < 0) prefix = 128;
        *kind_out   = MATCH_NET_V6;
        *prefix_out = (uint8_t)prefix;
        return true;
    }
    return false;
}

static bool cidr_contains(const uint8_t *net, uint8_t prefix, const uint8_t *ip, size_t bytes) {
    uint8_t full_bytes = prefix / 8;
    uint8_t rem_bits   = prefix % 8;
    if (full_bytes > bytes) return false;
    if (full_bytes > 0 && memcmp(net, ip, full_bytes) != 0) return false;
    if (rem_bits > 0 && full_bytes < bytes) {
        uint8_t mask = (uint8_t)(0xFF << (8 - rem_bits));
        if ((net[full_bytes] & mask) != (ip[full_bytes] & mask)) return false;
    }
    return true;
}

static char *normalize_domain(const char *raw) {
    while (*raw && (isspace((unsigned char)*raw) || *raw == '*' || *raw == '.')) raw++;
    size_t len = strlen(raw);
    while (len > 0 && (isspace((unsigned char)raw[len - 1]) || raw[len - 1] == '.')) len--;
    if (len == 0) return NULL;
    return dup_lower(raw, len);
}

static bool parse_ports(const char *raw, uint16_t *lo_out, uint16_t *hi_out) {
    while (*raw && isspace((unsigned char)*raw)) raw++;
    const char *dash = strchr(raw, '-');
    if (dash != NULL) {
        char *end1 = NULL, *end2 = NULL;
        unsigned long a = strtoul(raw, &end1, 10);
        unsigned long b = strtoul(dash + 1, &end2, 10);
        if (end1 == raw || end2 == dash + 1 || a > 65535UL || b > 65535UL) return false;
        *lo_out = (uint16_t)(a < b ? a : b);
        *hi_out = (uint16_t)(a < b ? b : a);
        return true;
    }
    char *end = NULL;
    unsigned long p = strtoul(raw, &end, 10);
    if (end == raw || p > 65535UL) return false;
    *lo_out = (uint16_t)p;
    *hi_out = (uint16_t)p;
    return true;
}

static matcher_node_t *parse_matcher(const char *entry) {
    while (*entry && isspace((unsigned char)*entry)) entry++;
    size_t len = strlen(entry);
    while (len > 0 && isspace((unsigned char)entry[len - 1])) len--;
    if (len == 0 || entry[0] == '#') return NULL;

    char *trimmed = malloc(len + 1);
    if (trimmed == NULL) return NULL;
    memcpy(trimmed, entry, len);
    trimmed[len] = '\0';

    matcher_node_t *m = calloc(1, sizeof(*m));
    if (m == NULL) {
        free(trimmed);
        return NULL;
    }

    if (parse_cidr(trimmed, &m->kind, m->addr, &m->prefix_len)) {
        free(trimmed);
        return m;
    }

    const char *colon = strchr(trimmed, ':');
    bool has_kind = false;
    if (colon != NULL) {
        has_kind = true;
        for (const char *p = trimmed; p < colon; p++) {
            if (*p == '.' || *p == '/') {
                has_kind = false;
                break;
            }
        }
    }

    if (has_kind) {
        size_t klen = (size_t)(colon - trimmed);
        char *kind = dup_lower(trimmed, klen);
        const char *val = colon + 1;
        while (*val && isspace((unsigned char)*val)) val++;

        if (kind == NULL) {
            free(trimmed);
            free(m);
            return NULL;
        }
        if (strcmp(kind, "domain") == 0 || strcmp(kind, "suffix") == 0) {
            m->kind = MATCH_DOMAIN_SUFFIX;
            m->text = normalize_domain(val);
        } else if (strcmp(kind, "full") == 0 || strcmp(kind, "exact") == 0) {
            m->kind = MATCH_DOMAIN_FULL;
            m->text = normalize_domain(val);
        } else if (strcmp(kind, "keyword") == 0) {
            m->kind = MATCH_DOMAIN_KEYWORD;
            m->text = (*val != '\0') ? dup_lower(val, strlen(val)) : NULL;
        } else if (strcmp(kind, "ip") == 0 || strcmp(kind, "cidr") == 0) {
            if (!parse_cidr(val, &m->kind, m->addr, &m->prefix_len)) {
                free(kind);
                free(trimmed);
                free(m);
                return NULL;
            }
            free(kind);
            free(trimmed);
            return m;
        } else if (strcmp(kind, "port") == 0) {
            if (!parse_ports(val, &m->port_lo, &m->port_hi)) {
                free(kind);
                free(trimmed);
                free(m);
                return NULL;
            }
            m->kind = MATCH_PORTS;
            free(kind);
            free(trimmed);
            return m;
        } else if ((strcmp(kind, "geoip") == 0 || strcmp(kind, "geosite") == 0) &&
                   ci_eq(val, "private")) {
            m->kind = MATCH_PRIVATE;
            free(kind);
            free(trimmed);
            return m;
        } else {
            free(kind);
            free(trimmed);
            free(m);
            return NULL;
        }
        free(kind);
        free(trimmed);
        if (m->text == NULL) {
            free(m);
            return NULL;
        }
        return m;
    }

    if (ci_eq(trimmed, "private")) {
        m->kind = MATCH_PRIVATE;
        free(trimmed);
        return m;
    }

    m->kind = MATCH_DOMAIN_SUFFIX;
    m->text = normalize_domain(trimmed);
    free(trimmed);
    if (m->text == NULL) {
        free(m);
        return NULL;
    }
    return m;
}

static matcher_node_t *parse_list(const char *spec) {
    if (spec == NULL || *spec == '\0') return NULL;
    matcher_node_t *head = NULL;
    matcher_node_t *tail = NULL;

    const char *p = spec;
    while (*p != '\0') {
        while (*p == ',' || *p == ';' || *p == '\n' || *p == '\r') p++;
        if (*p == '\0') break;

        const char *start = p;
        while (*p != '\0' && *p != ',' && *p != ';' && *p != '\n' && *p != '\r') p++;
        size_t len = (size_t)(p - start);
        char *entry = malloc(len + 1);
        if (entry == NULL) break;
        memcpy(entry, start, len);
        entry[len] = '\0';

        matcher_node_t *node = parse_matcher(entry);
        free(entry);
        if (node != NULL) {
            if (tail == NULL) {
                head = tail = node;
            } else {
                tail->next = node;
                tail       = node;
            }
        }
    }
    return head;
}

static void free_list(matcher_node_t *node) {
    while (node != NULL) {
        matcher_node_t *next = node->next;
        free(node->text);
        free(node);
        node = next;
    }
}

bool wm_routing_is_private_ip(const char *ip_str) {
    if (ip_str == NULL) return false;
    uint8_t v4[4];
    if (parse_ipv4(ip_str, v4)) {
        if (v4[0] == 10) return true;
        if (v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31) return true;
        if (v4[0] == 192 && v4[1] == 168) return true;
        if (v4[0] == 127) return true;
        if (v4[0] == 169 && v4[1] == 254) return true;
        if (v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127) return true;
        if (v4[0] == 0 && v4[1] == 0 && v4[2] == 0 && v4[3] == 0) return true;
        if (v4[0] == 255 && v4[1] == 255 && v4[2] == 255 && v4[3] == 255) return true;
        return false;
    }
    uint8_t v6[16];
    if (parse_ipv6(ip_str, v6)) {
        bool all_zero = true;
        for (int i = 0; i < 15; i++) {
            if (v6[i] != 0) all_zero = false;
        }
        if (all_zero && (v6[15] == 0 || v6[15] == 1)) return true; /* :: or ::1 */
        if ((v6[0] & 0xFE) == 0xFC) return true;                   /* fc00::/7 */
        if (v6[0] == 0xFE && (v6[1] & 0xC0) == 0x80) return true;  /* fe80::/10 */
    }
    return false;
}

static bool matcher_matches(const matcher_node_t *m, const char *host, uint16_t port) {
    uint8_t ip4[4], ip6[16];
    bool is_v4 = parse_ipv4(host, ip4);
    bool is_v6 = !is_v4 && parse_ipv6(host, ip6);
    bool is_ip = is_v4 || is_v6;

    switch (m->kind) {
        case MATCH_PORTS:
            return port >= m->port_lo && port <= m->port_hi;
        case MATCH_PRIVATE:
            return is_ip ? wm_routing_is_private_ip(host) : ci_eq(host, "localhost");
        case MATCH_NET_V4:
            return is_v4 && cidr_contains(m->addr, m->prefix_len, ip4, 4);
        case MATCH_NET_V6:
            return is_v6 && cidr_contains(m->addr, m->prefix_len, ip6, 16);
        case MATCH_DOMAIN_SUFFIX: {
            if (is_ip) return false;
            size_t hlen = strlen(host);
            size_t slen = strlen(m->text);
            if (hlen < slen) return false;
            char *lower = dup_lower(host, hlen);
            if (lower == NULL) return false;
            bool ok = (hlen == slen && strcmp(lower, m->text) == 0) ||
                      (hlen > slen && lower[hlen - slen - 1] == '.' &&
                       strcmp(lower + hlen - slen, m->text) == 0);
            free(lower);
            return ok;
        }
        case MATCH_DOMAIN_FULL:
            return !is_ip && ci_eq(host, m->text);
        case MATCH_DOMAIN_KEYWORD: {
            if (is_ip) return false;
            char *lower = dup_lower(host, strlen(host));
            if (lower == NULL) return false;
            bool ok = strstr(lower, m->text) != NULL;
            free(lower);
            return ok;
        }
    }
    return false;
}

wm_ruleset_t *wm_routing_parse(const char *block_spec, const char *direct_spec) {
    wm_ruleset_t *set = calloc(1, sizeof(*set));
    if (set == NULL) return NULL;
    set->block  = parse_list(block_spec);
    set->direct = parse_list(direct_spec);
    return set;
}

wm_ruleset_t *wm_routing_from_env(void) {
    char block[8192]  = {0};
    char direct[8192] = {0};
    wm_env_get("WARPMUX_ROUTE_BLOCK", block, sizeof(block));
    wm_env_get("WARPMUX_ROUTE_DIRECT", direct, sizeof(direct));
    return wm_routing_parse(block, direct);
}

void wm_routing_free(wm_ruleset_t *set) {
    if (set == NULL) return;
    free_list(set->block);
    free_list(set->direct);
    free(set);
}

bool wm_routing_is_empty(const wm_ruleset_t *set) {
    return set == NULL || (set->block == NULL && set->direct == NULL);
}

wm_route_action_t wm_routing_decide(const wm_ruleset_t *set, const char *host, uint16_t port) {
    if (set == NULL || host == NULL) return WM_ROUTE_PROXY;
    for (const matcher_node_t *m = set->block; m != NULL; m = m->next) {
        if (matcher_matches(m, host, port)) return WM_ROUTE_BLOCK;
    }
    for (const matcher_node_t *m = set->direct; m != NULL; m = m->next) {
        if (matcher_matches(m, host, port)) return WM_ROUTE_DIRECT;
    }
    return WM_ROUTE_PROXY;
}

const char *wm_route_action_label(wm_route_action_t action) {
    switch (action) {
        case WM_ROUTE_PROXY:  return "proxy";
        case WM_ROUTE_DIRECT: return "direct";
        case WM_ROUTE_BLOCK:  return "block";
    }
    return "proxy";
}
