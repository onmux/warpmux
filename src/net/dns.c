#include "warpmux/net.h"
#include "warpmux/http.h"


#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#endif

size_t wm_dns_encode_query(uint16_t tx_id, const char *qname, uint16_t qtype,
                           uint8_t *out, size_t out_cap) {
    if (qname == NULL || out == NULL || out_cap < 18) return 0;

    size_t pos = 0;
    out[pos++] = (uint8_t)(tx_id >> 8);
    out[pos++] = (uint8_t)(tx_id & 0xFF);
    out[pos++] = 0x01; out[pos++] = 0x00; /* RD = 1 */
    out[pos++] = 0x00; out[pos++] = 0x01; /* QDCOUNT = 1 */
    out[pos++] = 0x00; out[pos++] = 0x00;
    out[pos++] = 0x00; out[pos++] = 0x00;
    out[pos++] = 0x00; out[pos++] = 0x00;

    const char *p = qname;
    while (*p != '\0') {
        if (*p == '.') {
            p++;
            continue;
        }
        const char *dot = strchr(p, '.');
        size_t llen = dot ? (size_t)(dot - p) : strlen(p);
        if (llen == 0 || llen > 63 || pos + 1 + llen + 5 > out_cap) return 0;
        out[pos++] = (uint8_t)llen;
        memcpy(out + pos, p, llen);
        pos += llen;
        p = dot ? dot + 1 : p + llen;
    }

    if (pos + 5 > out_cap) return 0;
    out[pos++] = 0x00;
    out[pos++] = (uint8_t)(qtype >> 8);
    out[pos++] = (uint8_t)(qtype & 0xFF);
    out[pos++] = 0x00; out[pos++] = 0x01; /* CLASS IN */
    return pos;
}

static bool skip_dns_name(const uint8_t *pkt, size_t len, size_t *pos) {
    size_t p = *pos;
    size_t jumps = 0;
    while (p < len) {
        uint8_t b = pkt[p];
        if (b == 0) {
            *pos = p + 1;
            return true;
        }
        if ((b & 0xC0) == 0xC0) {
            if (p + 2 > len) return false;
            *pos = p + 2;
            return true;
        }
        if ((b & 0xC0) != 0) return false;
        p += 1 + b;
        if (++jumps > 64) return false;
    }
    return false;
}

size_t wm_dns_parse_ips(const uint8_t *pkt, size_t pkt_len, uint16_t expected_tx_id,
                        char out_ips[][64], size_t max_ips) {
    if (pkt == NULL || pkt_len < 12 || max_ips == 0) return 0;

    uint16_t tx = (uint16_t)(((uint16_t)pkt[0] << 8) | pkt[1]);
    if (tx != expected_tx_id) return 0;
    if ((pkt[2] & 0x80) == 0) return 0; /* Must be response */

    uint16_t qdcount = (uint16_t)(((uint16_t)pkt[4] << 8) | pkt[5]);
    uint16_t ancount = (uint16_t)(((uint16_t)pkt[6] << 8) | pkt[7]);

    size_t pos = 12;
    for (uint16_t q = 0; q < qdcount; q++) {
        if (!skip_dns_name(pkt, pkt_len, &pos)) return 0;
        if (pos + 4 > pkt_len) return 0;
        pos += 4;
    }

    size_t found = 0;
    for (uint16_t a = 0; a < ancount && found < max_ips; a++) {
        if (!skip_dns_name(pkt, pkt_len, &pos)) break;
        if (pos + 10 > pkt_len) break;

        uint16_t rtype  = (uint16_t)(((uint16_t)pkt[pos] << 8) | pkt[pos + 1]);
        uint16_t rclass = (uint16_t)(((uint16_t)pkt[pos + 2] << 8) | pkt[pos + 3]);
        uint16_t rdlen  = (uint16_t)(((uint16_t)pkt[pos + 8] << 8) | pkt[pos + 9]);
        pos += 10;
        if (pos + rdlen > pkt_len) break;

        if (rclass == 1 && rtype == WM_DNS_A && rdlen == 4) {
            if (inet_ntop(AF_INET, pkt + pos, out_ips[found], 64) != NULL) {
                found++;
            }
        } else if (rclass == 1 && rtype == WM_DNS_AAAA && rdlen == 16) {
            if (inet_ntop(AF_INET6, pkt + pos, out_ips[found], 64) != NULL) {
                found++;
            }
        }
        pos += rdlen;
    }
    return found;
}

wm_error_t wm_dns_query_udp(const char *server_ip, uint16_t port, const char *qname,
                                uint16_t qtype, int timeout_ms,
                                char out_ips[][64], size_t max_ips, size_t *out_count) {
    if (out_count) *out_count = 0;

    uint16_t tx_id = 0xA351;
    uint8_t query[512];
    size_t qlen = wm_dns_encode_query(tx_id, qname, qtype, query, sizeof(query));
    if (qlen == 0) {
        return wm_errf(WM_ERR_OTHER, "invalid DNS query name '%s'", qname);
    }

    char port_buf[16];
    snprintf(port_buf, sizeof(port_buf), "%u", (unsigned)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_flags    = AI_NUMERICHOST;

    struct addrinfo *res = NULL;
    if (getaddrinfo(server_ip, port_buf, &hints, &res) != 0 || res == NULL) {
        return wm_errf(WM_ERR_IO, "invalid DNS server IP '%s'", server_ip);
    }

    wm_sock_t sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (sock == WM_BAD_SOCK) {
        freeaddrinfo(res);
        return wm_errf(WM_ERR_IO, "UDP socket failed");
    }
    wm_egress_apply(sock);

    int sent = sendto(sock, (const char *)query, (int)qlen, 0, res->ai_addr, (int)res->ai_addrlen);
    freeaddrinfo(res);
    if (sent != (int)qlen) {
        wm_sock_close(sock);
        return wm_errf(WM_ERR_IO, "DNS sendto failed");
    }

#ifdef _WIN32
    WSAPOLLFD pfd = { .fd = sock, .events = POLLIN, .revents = 0 };
    int ready = WSAPoll(&pfd, 1, timeout_ms);
#else
    struct pollfd pfd = { .fd = sock, .events = POLLIN, .revents = 0 };
    int ready = poll(&pfd, 1, timeout_ms);
#endif
    if (ready <= 0) {
        wm_sock_close(sock);
        return wm_errf(WM_ERR_IO, "DNS query timed out");
    }

    uint8_t resp[2048];
    int rlen = recvfrom(sock, (char *)resp, (int)sizeof(resp), 0, NULL, NULL);
    wm_sock_close(sock);
    if (rlen <= 0) {
        return wm_errf(WM_ERR_IO, "DNS recvfrom failed");
    }

    size_t count = wm_dns_parse_ips(resp, (size_t)rlen, tx_id, out_ips, max_ips);
    if (out_count) *out_count = count;
    return wm_err_ok();
}


#include <string.h>

wm_error_t wm_doh_query(const char *connect_host, uint16_t port,
                            const char *host_header, const char *path,
                            const char *qname, uint16_t qtype,
                            bool insecure, int timeout_ms,
                            const wm_upstream_t *upstream,
                            const wm_frag_cfg_t *frag,
                            char out_ips[][64], size_t max_ips, size_t *out_count) {
    if (out_count != NULL) *out_count = 0;
    if (qname == NULL || out_ips == NULL || max_ips == 0 || out_count == NULL) {
        return wm_errf(WM_ERR_API, "invalid DoH parameters");
    }

    uint8_t query[512];
    const uint16_t tx_id = 0x574D; /* "WM" */
    size_t qlen = wm_dns_encode_query(tx_id, qname, qtype, query, sizeof(query));
    if (qlen == 0) {
        return wm_errf(WM_ERR_API, "failed to encode DNS query for '%s'", qname);
    }

    wm_http_req_t req = {
        .method        = "POST",
        .connect_host  = (connect_host && connect_host[0]) ? connect_host : "1.1.1.1",
        .port          = port != 0 ? port : 443,
        .host_header   = (host_header && host_header[0]) ? host_header : "cloudflare-dns.com",
        .sni           = (host_header && host_header[0]) ? host_header : "cloudflare-dns.com",
        .path          = (path && path[0]) ? path : "/dns-query",
        .extra_headers = "Content-Type: application/dns-message\r\n"
                         "Accept: application/dns-message\r\n",
        .body          = query,
        .body_len      = qlen,
        .insecure      = insecure,
        .timeout_ms    = timeout_ms > 0 ? timeout_ms : 8000,
        .upstream      = upstream,
        .frag          = frag ? *frag : wm_frag_disabled()
    };

    wm_http_resp_t resp;
    wm_error_t err = wm_http_request(&req, &resp);
    if (err.code != WM_OK) return err;

    if (resp.status != 200) {
        int st = resp.status;
        wm_http_resp_free(&resp);
        return wm_errf(WM_ERR_API, "DoH HTTP status %d", st);
    }

    *out_count = wm_dns_parse_ips(resp.body, resp.body_len, tx_id, out_ips, max_ips);
    wm_http_resp_free(&resp);
    return wm_err_ok();
}
