#include "warpmux/http.h"
#include "warpmux/crypto.h"
#include "cJSON.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static char *dup_str(const char *s) {
    if (s == NULL) return NULL;
    size_t n = strlen(s);
    char *p = malloc(n + 1);
    if (p != NULL) memcpy(p, s, n + 1);
    return p;
}

static int ci_contains(const char *hay, const char *needle) {
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p != '\0'; p++) {
        size_t i = 0;
        while (i < nlen && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

static int ci_starts_with(const char *s, const char *prefix) {
    size_t n = strlen(prefix);
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '\0' || tolower((unsigned char)s[i]) != tolower((unsigned char)prefix[i])) {
            return 0;
        }
    }
    return 1;
}

static long parse_content_length(const char *headers) {
    const char *p = headers;
    while (p != NULL && *p != '\0') {
        const char *eol = strstr(p, "\r\n");
        size_t line_len = eol ? (size_t)(eol - p) : strlen(p);
        if (line_len >= 15 && ci_starts_with(p, "content-length:")) {
            return strtol(p + 15, NULL, 10);
        }
        p = eol ? eol + 2 : NULL;
    }
    return -1;
}

static bool decode_chunked(const uint8_t *raw, size_t raw_len, uint8_t **out, size_t *out_len) {
    size_t cap = raw_len > 0 ? raw_len : 64;
    uint8_t *buf = malloc(cap + 1);
    if (buf == NULL) return false;

    size_t pos = 0;
    size_t out_pos = 0;

    while (pos < raw_len) {
        size_t line_start = pos;
        while (pos + 1 < raw_len && !(raw[pos] == '\r' && raw[pos + 1] == '\n')) pos++;
        if (pos + 1 >= raw_len) break;

        char hex[32];
        size_t hlen = pos - line_start;
        if (hlen >= sizeof(hex)) {
            free(buf);
            return false;
        }
        memcpy(hex, raw + line_start, hlen);
        hex[hlen] = '\0';

        size_t chunk_sz = (size_t)strtoul(hex, NULL, 16);
        pos += 2;
        if (chunk_sz == 0) break;
        if (pos + chunk_sz > raw_len) chunk_sz = raw_len - pos;

        if (out_pos + chunk_sz + 1 > cap) {
            cap = (out_pos + chunk_sz + 1) * 2;
            uint8_t *nb = realloc(buf, cap);
            if (nb == NULL) {
                free(buf);
                return false;
            }
            buf = nb;
        }
        memcpy(buf + out_pos, raw + pos, chunk_sz);
        out_pos += chunk_sz;
        pos += chunk_sz;
        if (pos + 1 < raw_len && raw[pos] == '\r' && raw[pos + 1] == '\n') pos += 2;
    }

    buf[out_pos] = '\0';
    *out = buf;
    *out_len = out_pos;
    return true;
}

wm_error_t wm_http_request(const wm_http_req_t *req, wm_http_resp_t *resp_out) {
    if (req == NULL || resp_out == NULL || req->host_header == NULL || req->path == NULL) {
        return wm_errf(WM_ERR_API, "invalid HTTP request parameters");
    }
    memset(resp_out, 0, sizeof(*resp_out));

    const char *method = req->method ? req->method : "GET";
    const char *dial_host = (req->connect_host && req->connect_host[0]) ? req->connect_host : req->host_header;
    uint16_t port = req->port != 0 ? req->port : 443;
    int timeout_ms = req->timeout_ms > 0 ? req->timeout_ms : 10000;

    wm_error_t err;
    wm_sock_t sock;
    if (req->upstream != NULL && req->upstream->kind != WM_UPSTREAM_NONE) {
        sock = wm_upstream_dial(req->upstream, dial_host, port, timeout_ms, &err);
    } else {
        sock = wm_tcp_connect(dial_host, port, timeout_ms, &err);
    }
    if (sock == WM_BAD_SOCK) return err;

    wm_tls_cfg_t tcfg = {
        .sni             = (req->sni && req->sni[0]) ? req->sni : req->host_header,
        .alpn            = "http/1.1",
        .ca_file         = NULL,
        .client_cert_pem = NULL,
        .client_key_pem  = NULL,
        .insecure        = req->insecure,
        .timeout_ms      = timeout_ms,
        .frag            = req->frag
    };
    wm_tls_conn_t *tls = wm_tls_wrap(sock, &tcfg, true, &err);
    if (tls == NULL) return err;

    const char *extra_hdrs = req->extra_headers ? req->extra_headers : "";
    size_t hdr_cap = 512 + strlen(method) + strlen(req->path) + strlen(req->host_header) + strlen(extra_hdrs);
    char *hdr_buf = malloc(hdr_cap);
    if (hdr_buf == NULL) {
        wm_tls_close(tls);
        return wm_errf(WM_ERR_API, "out of memory building HTTP headers");
    }
    int hlen;
    if (req->body != NULL && req->body_len > 0) {
        hlen = snprintf(hdr_buf, hdr_cap,
            "%s %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "Connection: close\r\n"
            "Content-Length: %zu\r\n"
            "%s\r\n",
            method, req->path, req->host_header, req->body_len, extra_hdrs);
    } else {
        hlen = snprintf(hdr_buf, hdr_cap,
            "%s %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "Connection: close\r\n"
            "%s\r\n",
            method, req->path, req->host_header, extra_hdrs);
    }
    if (hlen <= 0 || (size_t)hlen >= hdr_cap) {
        memset(hdr_buf, 0, hdr_cap);
        free(hdr_buf);
        wm_tls_close(tls);
        return wm_errf(WM_ERR_API, "HTTP request header exceeds buffer");
    }

    int wrc = wm_tls_write(tls, hdr_buf, (size_t)hlen);
    memset(hdr_buf, 0, hdr_cap);
    free(hdr_buf);
    if (wrc <= 0) {
        wm_tls_close(tls);
        return wm_errf(WM_ERR_API, "failed writing HTTP headers");
    }
    if (req->body != NULL && req->body_len > 0) {
        size_t off = 0;
        while (off < req->body_len) {
            int w = wm_tls_write(tls, req->body + off, req->body_len - off);
            if (w <= 0) {
                wm_tls_close(tls);
                return wm_errf(WM_ERR_API, "failed writing HTTP body");
            }
            off += (size_t)w;
        }
    }

    size_t cap = 4096;
    size_t total = 0;
    uint8_t *raw = malloc(cap);
    if (raw == NULL) {
        wm_tls_close(tls);
        return wm_errf(WM_ERR_API, "out of memory");
    }

    for (;;) {
        if (total + 2048 > cap) {
            if (cap >= 4 * 1024 * 1024) break;
            cap *= 2;
            uint8_t *nb = realloc(raw, cap);
            if (nb == NULL) {
                free(raw);
                wm_tls_close(tls);
                return wm_errf(WM_ERR_API, "out of memory");
            }
            raw = nb;
        }
        int r = wm_tls_read(tls, raw + total, cap - total - 1);
        if (r <= 0) break;
        total += (size_t)r;
    }
    wm_tls_close(tls);
    raw[total] = '\0';

    uint8_t *sep = NULL;
    for (size_t i = 0; i + 3 < total; i++) {
        if (raw[i] == '\r' && raw[i + 1] == '\n' && raw[i + 2] == '\r' && raw[i + 3] == '\n') {
            sep = raw + i;
            break;
        }
    }
    if (sep == NULL) {
        free(raw);
        return wm_errf(WM_ERR_API, "malformed HTTP response");
    }
    *sep = '\0';

    const char *headers = (const char *)raw;
    const char *sp = strchr(headers, ' ');
    if (sp == NULL) {
        free(raw);
        return wm_errf(WM_ERR_API, "missing HTTP status line");
    }
    resp_out->status = atoi(sp + 1);

    /* Capture Location header if present (for non-redirect responses like Zero Trust /warp) */
    const char *hp = headers;
    while (hp != NULL && *hp != '\0') {
        const char *eol = strstr(hp, "\r\n");
        size_t line_len = eol ? (size_t)(eol - hp) : strlen(hp);
        if (line_len >= 9 && ci_starts_with(hp, "location:")) {
            const char *val = hp + 9;
            size_t vlen = line_len - 9;
            while (vlen > 0 && (*val == ' ' || *val == '\t')) { val++; vlen--; }
            while (vlen > 0 && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t')) vlen--;
            resp_out->location = malloc(vlen + 1);
            if (resp_out->location != NULL) {
                memcpy(resp_out->location, val, vlen);
                resp_out->location[vlen] = '\0';
            }
            break;
        }
        hp = eol ? eol + 2 : NULL;
    }

    const uint8_t *body_ptr = sep + 4;
    size_t body_avail = total - (size_t)(body_ptr - raw);

    if (ci_contains(headers, "transfer-encoding:") && ci_contains(headers, "chunked")) {
        if (!decode_chunked(body_ptr, body_avail, &resp_out->body, &resp_out->body_len)) {
            free(raw);
            return wm_errf(WM_ERR_API, "failed decoding chunked body");
        }
    } else {
        long cl = parse_content_length(headers);
        size_t copy_len = (cl >= 0 && (size_t)cl < body_avail) ? (size_t)cl : body_avail;
        resp_out->body = malloc(copy_len + 1);
        if (resp_out->body == NULL) {
            free(raw);
            return wm_errf(WM_ERR_API, "out of memory");
        }
        memcpy(resp_out->body, body_ptr, copy_len);
        resp_out->body[copy_len] = '\0';
        resp_out->body_len = copy_len;
    }

    free(raw);
    return wm_err_ok();
}

void wm_http_resp_free(wm_http_resp_t *resp) {
    if (resp == NULL) return;
    free(resp->location);
    resp->location = NULL;
    free(resp->body);
    resp->body = NULL;
    resp->body_len = 0;
    resp->status = 0;
}

static void iso8601_now(char *out, size_t cap) {
    time_t now = time(NULL);
    struct tm tm_utc;
#ifdef _WIN32
    gmtime_s(&tm_utc, &now);
#else
    gmtime_r(&now, &tm_utc);
#endif
    snprintf(out, cap, "%04d-%02d-%02dT%02d:%02d:%02d.000Z",
             tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
             tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec);
}

static void random_hex(char *out, size_t bytes_len) {
    uint8_t raw[32];
    if (bytes_len > sizeof(raw)) bytes_len = sizeof(raw);
    if (wm_rand_bytes(raw, bytes_len).code != WM_OK) {
        memset(raw, 0x42, bytes_len);
    }
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < bytes_len; i++) {
        out[i * 2]     = hex[raw[i] >> 4];
        out[i * 2 + 1] = hex[raw[i] & 0x0F];
    }
    out[bytes_len * 2] = '\0';
}

wm_error_t wm_api_parse_reg_json(const char *json, bool masque,
                                 const char *wg_priv_b64,
                                 const uint8_t *masque_priv_der, size_t masque_priv_len,
                                 wm_identity_t *out_id) {
    if (json == NULL || out_id == NULL) {
        return wm_errf(WM_ERR_API, "invalid registration JSON input");
    }
    wm_identity_init(out_id);

    cJSON *root = cJSON_Parse(json);
    if (root == NULL) {
        return wm_errf(WM_ERR_API, "failed to parse WARP registration JSON");
    }

    cJSON *jid    = cJSON_GetObjectItemCaseSensitive(root, "id");
    cJSON *jtoken = cJSON_GetObjectItemCaseSensitive(root, "token");
    cJSON *jcfg   = cJSON_GetObjectItemCaseSensitive(root, "config");

    if (!cJSON_IsString(jid) || !cJSON_IsObject(jcfg)) {
        cJSON_Delete(root);
        return wm_errf(WM_ERR_API, "WARP JSON missing 'id' or 'config'");
    }

    cJSON *jiface = cJSON_GetObjectItemCaseSensitive(jcfg, "interface");
    cJSON *jaddrs = cJSON_IsObject(jiface) ? cJSON_GetObjectItemCaseSensitive(jiface, "addresses") : NULL;
    cJSON *jv4    = cJSON_IsObject(jaddrs) ? cJSON_GetObjectItemCaseSensitive(jaddrs, "v4") : NULL;
    cJSON *jv6    = cJSON_IsObject(jaddrs) ? cJSON_GetObjectItemCaseSensitive(jaddrs, "v6") : NULL;
    cJSON *jcid   = cJSON_GetObjectItemCaseSensitive(jcfg, "client_id");
    cJSON *jpeers = cJSON_GetObjectItemCaseSensitive(jcfg, "peers");
    cJSON *jpeer0 = cJSON_IsArray(jpeers) ? cJSON_GetArrayItem(jpeers, 0) : NULL;
    cJSON *jppub  = cJSON_IsObject(jpeer0) ? cJSON_GetObjectItemCaseSensitive(jpeer0, "public_key") : NULL;
    cJSON *jendp  = cJSON_IsObject(jpeer0) ? cJSON_GetObjectItemCaseSensitive(jpeer0, "endpoint") : NULL;
    cJSON *jepv4  = cJSON_IsObject(jendp)  ? cJSON_GetObjectItemCaseSensitive(jendp, "v4") : NULL;
    cJSON *jepv6  = cJSON_IsObject(jendp)  ? cJSON_GetObjectItemCaseSensitive(jendp, "v6") : NULL;

    if (!cJSON_IsString(jv4) || !cJSON_IsString(jv6) || !cJSON_IsString(jppub)) {
        cJSON_Delete(root);
        return wm_errf(WM_ERR_API, "WARP JSON missing addresses or peer public_key");
    }

    out_id->device_id         = dup_str(jid->valuestring);
    out_id->access_token      = cJSON_IsString(jtoken) ? dup_str(jtoken->valuestring) : dup_str("");
    out_id->ipv4              = dup_str(jv4->valuestring);
    out_id->ipv6              = dup_str(jv6->valuestring);
    out_id->assigned_endpoint = cJSON_IsString(jepv4) ? dup_str(jepv4->valuestring)
                              : (cJSON_IsString(jepv6) ? dup_str(jepv6->valuestring) : dup_str(""));

    uint8_t decoded[64];
    size_t dec_len = 0;
    if (wm_b64_decode(jppub->valuestring, decoded, sizeof(decoded), &dec_len) == 0 && dec_len == 32) {
        memcpy(out_id->wg_peer_public_key, decoded, 32);
    }
    if (cJSON_IsString(jcid) &&
        wm_b64_decode(jcid->valuestring, decoded, sizeof(decoded), &dec_len) == 0 && dec_len >= 3) {
        memcpy(out_id->client_id, decoded, 3);
    }
    if (masque && masque_priv_der != NULL && masque_priv_len > 0) {
        size_t b64_cap = ((masque_priv_len + 2) / 3) * 4 + 4;
        out_id->key_pem = malloc(b64_cap);
        if (out_id->key_pem != NULL) {
            wm_b64_encode(masque_priv_der, masque_priv_len, out_id->key_pem, b64_cap);
        }
    } else if (wg_priv_b64 != NULL && wg_priv_b64[0] != '\0') {
        if (wm_b64_decode(wg_priv_b64, decoded, sizeof(decoded), &dec_len) == 0 && dec_len == 32) {
            memcpy(out_id->wg_private_key, decoded, 32);
        }
    }

    cJSON_Delete(root);
    return wm_err_ok();
}

bool wm_zt_extract_token(const char *input, char *out, size_t cap) {
    if (input == NULL || out == NULL || cap < 16) return false;
    out[0] = '\0';

    for (const char *p = input; *p != '\0'; p++) {
        if (*p == '\r' || *p == '\n') return false;
    }

    while (*input != '\0' && isspace((unsigned char)*input)) input++;
    const char *start = input;
    const char *tok_q = strstr(input, "token=");
    if (tok_q != NULL) {
        start = tok_q + 6;
    }

    size_t len = 0;
    while (start[len] != '\0' && start[len] != '&' && start[len] != '#' &&
           !isspace((unsigned char)start[len])) {
        if ((unsigned char)start[len] < 0x21 || (unsigned char)start[len] > 0x7e) {
            return false;
        }
        len++;
    }
    if (len == 0 || len >= cap) return false;

    /* Minimal JWT structure check: exactly 3 non-empty dot-separated segments */
    int dots = 0;
    size_t seg_len = 0;
    for (size_t i = 0; i < len; i++) {
        if (start[i] == '.') {
            if (seg_len == 0) return false;
            dots++;
            seg_len = 0;
        } else {
            seg_len++;
        }
    }
    if (dots != 2 || seg_len == 0) return false;

    memcpy(out, start, len);
    out[len] = '\0';
    return true;
}


static bool zt_has_ctl(const char *s) {
    if (s == NULL) return false;
    for (const char *p = s; *p != '\0'; p++) {
        if ((unsigned char)*p < 0x20 || *p == 0x7f) return true;
    }
    return false;
}

static bool zt_find_callback_token(const char *text, const char *expected_host,
                                   char *out, size_t cap) {
    if (text == NULL || out == NULL || cap < 16) return false;
    const char *p = text;
    while ((p = strstr(p, "com.cloudflare.warp://")) != NULL) {
        if (expected_host != NULL && expected_host[0] != '\0') {
            const char *host_start = p + strlen("com.cloudflare.warp://");
            size_t hlen = strlen(expected_host);
            if (strncmp(host_start, expected_host, hlen) != 0 ||
                (host_start[hlen] != '/' && host_start[hlen] != '?')) {
                p += 22;
                continue;
            }
        }
        const char *end = p;
        while (*end != '\0' && *end != '"' && *end != '\'' && *end != '<' &&
               *end != '>' && !isspace((unsigned char)*end)) {
            end++;
        }
        size_t ulen = (size_t)(end - p);
        char *tmp = malloc(ulen + 1);
        if (tmp == NULL) return false;
        memcpy(tmp, p, ulen);
        tmp[ulen] = '\0';
        bool ok = wm_zt_extract_token(tmp, out, cap);
        memset(tmp, 0, ulen);
        free(tmp);
        if (ok) return true;
        p = end;
    }
    return false;
}

wm_error_t wm_zt_fetch_jwt_service_token(const char *team,
                                         const char *client_id,
                                         const char *client_secret,
                                         bool insecure,
                                         const wm_upstream_t *up,
                                         const wm_frag_cfg_t *frag,
                                         char *jwt_out, size_t jwt_cap) {
    if (team == NULL || team[0] == '\0' ||
        client_id == NULL || client_id[0] == '\0' ||
        client_secret == NULL || client_secret[0] == '\0' ||
        jwt_out == NULL || jwt_cap < 16) {
        return wm_errf(WM_ERR_API, "missing Zero Trust service token parameters");
    }
    if (zt_has_ctl(team) || zt_has_ctl(client_id) || zt_has_ctl(client_secret)) {
        return wm_errf(WM_ERR_API, "invalid control character in Zero Trust credentials");
    }
    jwt_out[0] = '\0';

    char host[256];
    snprintf(host, sizeof(host), "%s.cloudflareaccess.com", team);

    size_t extra_cap = strlen(client_id) + strlen(client_secret) + 160;
    char *extra = malloc(extra_cap);
    if (extra == NULL) return wm_errf(WM_ERR_API, "out of memory");
    snprintf(extra, extra_cap,
        "User-Agent: warpmux/" WARPMUX_VERSION "\r\n"
        "CF-Access-Client-Id: %s\r\n"
        "CF-Access-Client-Secret: %s\r\n"
        "Accept: text/html,application/json\r\n",
        client_id, client_secret);

    wm_http_req_t req = {
        .method        = "GET",
        .connect_host  = host,
        .port          = 443,
        .host_header   = host,
        .sni           = host,
        .path          = "/warp",
        .extra_headers = extra,
        .body          = NULL,
        .body_len      = 0,
        .insecure      = insecure,
        .timeout_ms    = 15000,
        .upstream      = up,
        .frag          = frag ? *frag : wm_frag_disabled()
    };

    wm_http_resp_t resp;
    wm_error_t err = wm_http_request(&req, &resp);
    memset(extra, 0, extra_cap);
    free(extra);
    if (err.code != WM_OK) return err;

    bool found = false;
    if (resp.location != NULL && resp.location[0] != '\0') {
        found = zt_find_callback_token(resp.location, host, jwt_out, jwt_cap);
    }
    if (!found && resp.body != NULL && resp.body_len > 0) {
        found = zt_find_callback_token((const char *)resp.body, host, jwt_out, jwt_cap);
    }

    int status = resp.status;
    if (resp.location != NULL) memset(resp.location, 0, strlen(resp.location));
    if (resp.body != NULL && resp.body_len > 0) memset(resp.body, 0, resp.body_len);
    wm_http_resp_free(&resp);

    if (!found) {
        memset(jwt_out, 0, jwt_cap);
        if (status == 401 || status == 403) {
            return wm_errf(WM_ERR_API, "Zero Trust Service Token rejected (HTTP %d). Check Device enrollment policy uses Service Auth.", status);
        }
        return wm_errf(WM_ERR_API, "Zero Trust /warp did not return a callback JWT (HTTP %d)", status);
    }
    return wm_err_ok();
}

wm_error_t wm_api_register_warp_jwt(bool masque, const char *connect_ip, bool insecure,
                                    const char *cf_access_jwt,
                                    const wm_upstream_t *up, const wm_frag_cfg_t *frag,
                                    wm_identity_t *out_id) {
    if (out_id == NULL) return wm_errf(WM_ERR_API, "out_id is NULL");

    char pub_b64[256] = {0};
    char wg_priv_b64[48] = {0};
    uint8_t der_priv[512];
    size_t der_priv_len = 0;

    wm_error_t err;
    if (masque) {
        err = wm_p256_keygen(der_priv, &der_priv_len, sizeof(der_priv), pub_b64, sizeof(pub_b64));
    } else {
        uint8_t priv[32], pub[32];
        err = wm_x25519_keygen(priv, pub, wg_priv_b64, pub_b64);
    }
    if (err.code != WM_OK) return err;

    char install_id[48], fcm_token[80], tos[48];
    random_hex(install_id, 11);
    random_hex(fcm_token, 24);
    iso8601_now(tos, sizeof(tos));

    cJSON *body = cJSON_CreateObject();
    cJSON_AddStringToObject(body, "key", pub_b64);
    cJSON_AddStringToObject(body, "install_id", install_id);
    cJSON_AddStringToObject(body, "fcm_token", fcm_token);
    cJSON_AddStringToObject(body, "tos", tos);
    cJSON_AddStringToObject(body, "model", WM_DEFAULT_MODEL);
    cJSON_AddStringToObject(body, "serial_number", install_id);
    cJSON_AddStringToObject(body, "locale", WM_DEFAULT_LOCALE);
    if (masque) {
        cJSON_AddStringToObject(body, "key_type", WM_KEY_TYPE_MASQUE);
        cJSON_AddStringToObject(body, "tunnel_type", WM_TUN_TYPE_MASQUE);
    }
    char *json_body = cJSON_PrintUnformatted(body);
    cJSON_Delete(body);
    if (json_body == NULL) return wm_errf(WM_ERR_API, "failed serializing registration JSON");

    size_t jwt_len = 0;
    if (cf_access_jwt != NULL && cf_access_jwt[0] != '\0') {
        jwt_len = strlen(cf_access_jwt);
        for (size_t i = 0; i < jwt_len; i++) {
            if (cf_access_jwt[i] == '\r' || cf_access_jwt[i] == '\n') {
                free(json_body);
                return wm_errf(WM_ERR_API, "invalid control character in Zero Trust token");
            }
        }
    }

    char path[128];
    snprintf(path, sizeof(path), "/%s/reg", WM_API_VERSION);

    size_t extra_cap = 512 + (jwt_len > 0 ? jwt_len + 64 : 0);
    char *extra = malloc(extra_cap);
    if (extra == NULL) {
        free(json_body);
        return wm_errf(WM_ERR_API, "out of memory building registration headers");
    }
    if (jwt_len > 0) {
        snprintf(extra, extra_cap,
            "User-Agent: %s\r\n"
            "CF-Client-Version: %s\r\n"
            "Content-Type: application/json\r\n"
            "Accept: application/json\r\n"
            "Cf-Access-Jwt-Assertion: %s\r\n",
            WM_UA_REGISTER, WM_CF_CLIENT_VERSION, cf_access_jwt);
    } else {
        snprintf(extra, extra_cap,
            "User-Agent: %s\r\n"
            "CF-Client-Version: %s\r\n"
            "Content-Type: application/json\r\n"
            "Accept: application/json\r\n",
            WM_UA_REGISTER, WM_CF_CLIENT_VERSION);
    }

    wm_http_req_t req = {
        .method        = "POST",
        .connect_host  = (connect_ip && connect_ip[0]) ? connect_ip : WM_API_HOST,
        .port          = 443,
        .host_header   = WM_API_HOST,
        .sni           = WM_API_HOST,
        .path          = path,
        .extra_headers = extra,
        .body          = (const uint8_t *)json_body,
        .body_len      = strlen(json_body),
        .insecure      = insecure,
        .timeout_ms    = 10000,
        .upstream      = up,
        .frag          = frag ? *frag : wm_frag_disabled()
    };

    wm_http_resp_t resp;
    err = wm_http_request(&req, &resp);
    memset(extra, 0, extra_cap);
    free(extra);
    free(json_body);
    if (err.code != WM_OK) return err;

    if (resp.status < 200 || resp.status >= 300) {
        int st = resp.status;
        wm_http_resp_free(&resp);
        return wm_errf(WM_ERR_API, "WARP registration returned HTTP %d", st);
    }

    err = wm_api_parse_reg_json((const char *)resp.body, masque, wg_priv_b64,
                                der_priv, der_priv_len, out_id);
    wm_http_resp_free(&resp);
    return err;
}

wm_error_t wm_api_register_warp(bool masque, const char *connect_ip, bool insecure,
                                const wm_upstream_t *up, const wm_frag_cfg_t *frag,
                                wm_identity_t *out_id) {
    return wm_api_register_warp_jwt(masque, connect_ip, insecure, NULL, up, frag, out_id);
}

static void parse_trace_field(const char *body, const char *key, char *out, size_t cap) {
    out[0] = '\0';
    size_t klen = strlen(key);
    const char *p = body;
    while (p != NULL && *p != '\0') {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        if (len > klen + 1 && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            size_t vlen = len - klen - 1;
            while (vlen > 0 && (p[klen + 1 + vlen - 1] == '\r' || p[klen + 1 + vlen - 1] == ' ')) {
                vlen--;
            }
            if (vlen >= cap) vlen = cap - 1;
            memcpy(out, p + klen + 1, vlen);
            out[vlen] = '\0';
            return;
        }
        p = eol ? eol + 1 : NULL;
    }
}

wm_error_t wm_exitloc_fetch(const char *connect_ip, uint16_t port, bool insecure,
                            const wm_upstream_t *up, const wm_frag_cfg_t *frag,
                            wm_trace_t *out) {
    if (out == NULL) return wm_errf(WM_ERR_EXIT_LOC, "trace output pointer is NULL");
    memset(out, 0, sizeof(*out));

    wm_http_req_t req = {
        .method        = "GET",
        .connect_host  = (connect_ip && connect_ip[0]) ? connect_ip : "cloudflare.com",
        .port          = port != 0 ? port : 443,
        .host_header   = "cloudflare.com",
        .sni           = "cloudflare.com",
        .path          = "/cdn-cgi/trace",
        .extra_headers = "User-Agent: warpmux/" WARPMUX_VERSION "\r\n",
        .body          = NULL,
        .body_len      = 0,
        .insecure      = insecure,
        .timeout_ms    = 8000,
        .upstream      = up,
        .frag          = frag ? *frag : wm_frag_disabled()
    };

    wm_http_resp_t resp;
    wm_error_t err = wm_http_request(&req, &resp);
    if (err.code != WM_OK) return err;
    if (resp.status != 200) {
        int st = resp.status;
        wm_http_resp_free(&resp);
        return wm_errf(WM_ERR_EXIT_LOC, "trace returned HTTP %d", st);
    }

    parse_trace_field((const char *)resp.body, "ip",   out->ip,   sizeof(out->ip));
    parse_trace_field((const char *)resp.body, "loc",  out->loc,  sizeof(out->loc));
    parse_trace_field((const char *)resp.body, "colo", out->colo, sizeof(out->colo));
    parse_trace_field((const char *)resp.body, "warp", out->warp, sizeof(out->warp));
    wm_http_resp_free(&resp);
    return wm_err_ok();
}

bool wm_exitloc_matches(const char *spec, const char *loc) {
    if (spec == NULL || spec[0] == '\0') return true;
    if (loc == NULL || loc[0] == '\0') return false;

    bool negate = (spec[0] == '!');
    const char *p = negate ? spec + 1 : spec;

    char upper_loc[16];
    size_t li = 0;
    for (; loc[li] && li + 1 < sizeof(upper_loc); li++) {
        upper_loc[li] = (char)toupper((unsigned char)loc[li]);
    }
    upper_loc[li] = '\0';

    bool found = false;
    while (*p != '\0') {
        while (*p == ',' || *p == ' ' || *p == '\t') p++;
        if (*p == '\0') break;
        const char *end = p;
        while (*end != '\0' && *end != ',') end++;

        char tok[16];
        size_t ti = 0;
        for (const char *q = p; q < end && ti + 1 < sizeof(tok); q++) {
            if (*q != ' ' && *q != '\t') tok[ti++] = (char)toupper((unsigned char)*q);
        }
        tok[ti] = '\0';
        if (strcmp(tok, upper_loc) == 0) {
            found = true;
            break;
        }
        p = (*end == ',') ? end + 1 : end;
    }

    return negate ? !found : found;
}

wm_error_t wm_api_ensure_masque_cert(wm_identity_t *id, const char *cfg_path,
                                     const char *connect_ip, bool insecure,
                                     const wm_upstream_t *up, const wm_frag_cfg_t *frag) {
    (void)connect_ip; (void)insecure; (void)up; (void)frag;
    if (id == NULL) return wm_errf(WM_ERR_API, "identity is NULL");
    if (id->cert_pem != NULL && id->cert_pem[0] != '\0' &&
        id->key_pem != NULL && id->key_pem[0] != '\0') {
        return wm_err_ok();
    }
    if (id->key_pem != NULL && id->key_pem[0] != '\0') {
        char *cpem = NULL, *kpem = NULL;
        wm_error_t err = wm_p256_self_signed_cert(id->key_pem, &cpem, &kpem);
        if (err.code != WM_OK) return err;
        id->cert_pem = cpem;
        if (kpem != NULL) {
            free(id->key_pem);
            id->key_pem = kpem;
        }
        if (cfg_path && cfg_path[0]) {
            (void)wm_config_save(cfg_path, id);
        }
        return wm_err_ok();
    }
    return wm_errf(WM_ERR_API, "missing MASQUE private key; run --register-test");
}
