#include "warpmux/config.h"
#include "warpmux/net.h"


#include <string.h>

static const char B64_TABLE[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

size_t wm_b64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_size) {
    if (out == NULL || out_size == 0) {
        return 0;
    }
    if (in_len == 0) {
        out[0] = '\0';
        return 0;
    }
    if (in == NULL) {
        return 0;
    }

    size_t needed = ((in_len + 2) / 3) * 4 + 1;
    if (out_size < needed) {
        return 0;
    }

    size_t j = 0;
    for (size_t i = 0; i < in_len; i += 3) {
        uint32_t a = in[i];
        uint32_t b = (i + 1 < in_len) ? in[i + 1] : 0;
        uint32_t c = (i + 2 < in_len) ? in[i + 2] : 0;
        uint32_t triple = (a << 16) | (b << 8) | c;

        out[j++] = B64_TABLE[(triple >> 18) & 0x3F];
        out[j++] = B64_TABLE[(triple >> 12) & 0x3F];
        out[j++] = (i + 1 < in_len) ? B64_TABLE[(triple >> 6) & 0x3F] : '=';
        out[j++] = (i + 2 < in_len) ? B64_TABLE[triple & 0x3F] : '=';
    }
    out[j] = '\0';
    return j;
}

static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int wm_b64_decode(const char *in, uint8_t *out, size_t out_cap, size_t *out_len) {
    if (in == NULL || out_len == NULL) {
        return -1;
    }
    size_t len = strlen(in);
    if (len == 0) {
        *out_len = 0;
        return 0;
    }
    if ((len % 4) != 0) {
        return -1;
    }

    size_t pad = 0;
    if (in[len - 1] == '=') pad++;
    if (len >= 2 && in[len - 2] == '=') pad++;

    size_t decoded_len = (len / 4) * 3 - pad;
    if (decoded_len > out_cap || (decoded_len > 0 && out == NULL)) {
        return -1;
    }

    size_t j = 0;
    for (size_t i = 0; i < len; i += 4) {
        int a = b64_val((unsigned char)in[i]);
        int b = b64_val((unsigned char)in[i + 1]);
        if (a < 0 || b < 0) return -1;

        int c = (in[i + 2] == '=') ? 0 : b64_val((unsigned char)in[i + 2]);
        int d = (in[i + 3] == '=') ? 0 : b64_val((unsigned char)in[i + 3]);
        if ((in[i + 2] != '=' && c < 0) || (in[i + 3] != '=' && d < 0)) {
            return -1;
        }
        if (in[i + 2] == '=' && in[i + 3] != '=') {
            return -1;
        }
        if (i + 4 < len && (in[i + 2] == '=' || in[i + 3] == '=')) {
            return -1;
        }

        uint32_t triple = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
                          ((uint32_t)c << 6)  | (uint32_t)d;

        if (j < decoded_len) out[j++] = (uint8_t)((triple >> 16) & 0xFF);
        if (j < decoded_len) out[j++] = (uint8_t)((triple >> 8) & 0xFF);
        if (j < decoded_len) out[j++] = (uint8_t)(triple & 0xFF);
    }

    *out_len = j;
    return 0;
}


#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifdef _WIN32
#include <direct.h>
#include <process.h>
#define getpid _getpid
#else
#include <unistd.h>
#endif

static char *dup_str(const char *s) {
    if (s == NULL) return NULL;
    size_t len = strlen(s);
    char *copy = malloc(len + 1);
    if (copy != NULL) {
        memcpy(copy, s, len + 1);
    }
    return copy;
}

void wm_identity_init(wm_identity_t *id) {
    if (id == NULL) return;
    memset(id, 0, sizeof(*id));
}

void wm_identity_free(wm_identity_t *id) {
    if (id == NULL) return;
    free(id->device_id);
    free(id->access_token);
    free(id->cert_pem);
    free(id->key_pem);
    free(id->ipv4);
    free(id->ipv6);
    free(id->organization);
    free(id->gateway_proxy);
    free(id->assigned_endpoint);
    memset(id, 0, sizeof(*id));
}

static bool file_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}

static char *read_entire_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long sz = ftell(f);
    if (sz < 0) {
        fclose(f);
        return NULL;
    }
    rewind(f);
    char *buf = malloc((size_t)sz + 1);
    if (buf == NULL) {
        fclose(f);
        return NULL;
    }
    size_t n = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[n] = '\0';
    if (out_len != NULL) *out_len = n;
    return buf;
}

static void quarantine_file(const char *path, char *moved_out, size_t moved_size) {
    if (moved_out != NULL && moved_size > 0) moved_out[0] = '\0';
    size_t plen = strlen(path);
    char *target = malloc(plen + 16);
    if (target == NULL) return;
    snprintf(target, plen + 16, "%s.corrupt", path);
    if (rename(path, target) == 0 && moved_out != NULL && moved_size > 0) {
        snprintf(moved_out, moved_size, "%s", target);
    }
    free(target);
}

typedef struct {
    char *device_id;
    char *access_token;
    char *cert_pem;
    char *key_pem;
    uint64_t cert_issued_at;
    char *ipv4;
    char *ipv6;
    char *wg_private_key;
    char *wg_peer_public_key;
    char *client_id;
    char *organization;
    char *gateway_proxy;
    char *assigned_endpoint;
} persisted_fields_t;

static void persisted_free(persisted_fields_t *p) {
    free(p->device_id);
    free(p->access_token);
    free(p->cert_pem);
    free(p->key_pem);
    free(p->ipv4);
    free(p->ipv6);
    free(p->wg_private_key);
    free(p->wg_peer_public_key);
    free(p->client_id);
    free(p->organization);
    free(p->gateway_proxy);
    free(p->assigned_endpoint);
    memset(p, 0, sizeof(*p));
}

static char *parse_toml_string(const char **cursor, bool *ok) {
    const char *p = *cursor;
    *ok = false;

    /* Multiline literal '''...''' */
    if (strncmp(p, "'''", 3) == 0) {
        p += 3;
        if (*p == '\r') p++;
        if (*p == '\n') p++;
        const char *end = strstr(p, "'''");
        if (end == NULL) return NULL;
        size_t len = (size_t)(end - p);
        char *val = malloc(len + 1);
        if (val == NULL) return NULL;
        memcpy(val, p, len);
        val[len] = '\0';
        *cursor = end + 3;
        *ok = true;
        return val;
    }

    /* Multiline basic """...""" */
    if (strncmp(p, "\"\"\"", 3) == 0) {
        p += 3;
        if (*p == '\r') p++;
        if (*p == '\n') p++;
        const char *end = strstr(p, "\"\"\"");
        if (end == NULL) return NULL;
        size_t len = (size_t)(end - p);
        char *val = malloc(len + 1);
        if (val == NULL) return NULL;
        size_t j = 0;
        for (size_t i = 0; i < len; i++) {
            if (p[i] == '\\' && i + 1 < len) {
                char c = p[++i];
                if (c == 'n') val[j++] = '\n';
                else if (c == 'r') val[j++] = '\r';
                else if (c == 't') val[j++] = '\t';
                else val[j++] = c;
            } else {
                val[j++] = p[i];
            }
        }
        val[j] = '\0';
        *cursor = end + 3;
        *ok = true;
        return val;
    }

    /* Single-line basic "..." */
    if (*p == '"') {
        p++;
        const char *start = p;
        size_t cap = 64;
        size_t j = 0;
        char *val = malloc(cap);
        if (val == NULL) return NULL;
        while (*p != '\0' && *p != '"' && *p != '\n' && *p != '\r') {
            if (j + 2 >= cap) {
                cap *= 2;
                char *tmp = realloc(val, cap);
                if (tmp == NULL) {
                    free(val);
                    return NULL;
                }
                val = tmp;
            }
            if (*p == '\\' && p[1] != '\0') {
                p++;
                if (*p == 'n') val[j++] = '\n';
                else if (*p == 'r') val[j++] = '\r';
                else if (*p == 't') val[j++] = '\t';
                else val[j++] = *p;
            } else {
                val[j++] = *p;
            }
            p++;
        }
        (void)start;
        if (*p != '"') {
            free(val);
            return NULL;
        }
        val[j] = '\0';
        *cursor = p + 1;
        *ok = true;
        return val;
    }

    /* Single-line literal '...' */
    if (*p == '\'') {
        p++;
        const char *end = strchr(p, '\'');
        if (end == NULL) return NULL;
        size_t len = (size_t)(end - p);
        char *val = malloc(len + 1);
        if (val == NULL) return NULL;
        memcpy(val, p, len);
        val[len] = '\0';
        *cursor = end + 1;
        *ok = true;
        return val;
    }

    return NULL;
}

static bool assign_persisted_field(persisted_fields_t *p, const char *key,
                                   const char *str_val, uint64_t u64_val, bool is_str) {
    if (strcmp(key, "cert_issued_at") == 0) {
        if (is_str) return false;
        p->cert_issued_at = u64_val;
        return true;
    }
    if (!is_str || str_val == NULL) return false;

    char **dst = NULL;
    if (strcmp(key, "device_id") == 0) dst = &p->device_id;
    else if (strcmp(key, "access_token") == 0) dst = &p->access_token;
    else if (strcmp(key, "cert_pem") == 0) dst = &p->cert_pem;
    else if (strcmp(key, "key_pem") == 0) dst = &p->key_pem;
    else if (strcmp(key, "ipv4") == 0) dst = &p->ipv4;
    else if (strcmp(key, "ipv6") == 0) dst = &p->ipv6;
    else if (strcmp(key, "wg_private_key") == 0) dst = &p->wg_private_key;
    else if (strcmp(key, "wg_peer_public_key") == 0) dst = &p->wg_peer_public_key;
    else if (strcmp(key, "client_id") == 0) dst = &p->client_id;
    else if (strcmp(key, "organization") == 0) dst = &p->organization;
    else if (strcmp(key, "gateway_proxy") == 0) dst = &p->gateway_proxy;
    else if (strcmp(key, "assigned_endpoint") == 0) dst = &p->assigned_endpoint;
    else return true; /* Ignore unknown forward-compatible keys */

    free(*dst);
    *dst = dup_str(str_val);
    return *dst != NULL;
}

static bool parse_persisted_toml(const char *text, persisted_fields_t *out, char *err_msg, size_t err_sz) {
    const char *p = text;
    while (*p != '\0') {
        while (*p != '\0' && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
        if (*p == '\0') break;

        if (*p == '#') {
            while (*p != '\0' && *p != '\n') p++;
            continue;
        }

        const char *key_start = p;
        while (*p != '\0' && (isalnum((unsigned char)*p) || *p == '_' || *p == '-')) p++;
        size_t key_len = (size_t)(p - key_start);
        if (key_len == 0 || key_len >= 64) {
            snprintf(err_msg, err_sz, "invalid TOML key");
            return false;
        }
        char key[64];
        memcpy(key, key_start, key_len);
        key[key_len] = '\0';

        while (*p == ' ' || *p == '\t') p++;
        if (*p != '=') {
            snprintf(err_msg, err_sz, "expected '=' after key '%s'", key);
            return false;
        }
        p++;
        while (*p == ' ' || *p == '\t') p++;

        if (*p == '"' || *p == '\'') {
            bool ok = false;
            char *val = parse_toml_string(&p, &ok);
            if (!ok || val == NULL) {
                free(val);
                snprintf(err_msg, err_sz, "unterminated string for '%s'", key);
                return false;
            }
            bool assigned = assign_persisted_field(out, key, val, 0, true);
            free(val);
            if (!assigned) {
                snprintf(err_msg, err_sz, "unexpected string value for '%s'", key);
                return false;
            }
        } else if (isdigit((unsigned char)*p)) {
            char *end = NULL;
            unsigned long long num = strtoull(p, &end, 10);
            if (end == p) {
                snprintf(err_msg, err_sz, "invalid integer for '%s'", key);
                return false;
            }
            p = end;
            if (!assign_persisted_field(out, key, NULL, (uint64_t)num, false)) {
                snprintf(err_msg, err_sz, "unexpected integer value for '%s'", key);
                return false;
            }
        } else {
            snprintf(err_msg, err_sz, "unsupported value for '%s'", key);
            return false;
        }

        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#') {
            while (*p != '\0' && *p != '\n') p++;
        }
        if (*p != '\0' && *p != '\r' && *p != '\n') {
            snprintf(err_msg, err_sz, "unexpected trailing characters after '%s'", key);
            return false;
        }
    }

    if (!out->device_id || !out->access_token || !out->ipv4 || !out->ipv6 ||
        !out->wg_private_key || !out->wg_peer_public_key) {
        snprintf(err_msg, err_sz, "missing required identity fields");
        return false;
    }
    return true;
}

static bool decode_fixed_b64(const char *field, const char *b64, uint8_t *out, size_t expected,
                             char *err_msg, size_t err_sz) {
    size_t got = 0;
    if (wm_b64_decode(b64, out, expected, &got) != 0) {
        snprintf(err_msg, err_sz, "config field %s is not valid base64", field);
        return false;
    }
    if (got != expected) {
        snprintf(err_msg, err_sz, "config field %s must decode to %zu bytes, found %zu",
                 field, expected, got);
        return false;
    }
    return true;
}

wm_error_t wm_config_load(const char *path, wm_identity_t *out_id, bool *out_found) {
    if (path == NULL || out_id == NULL || out_found == NULL) {
        return wm_errf(WM_ERR_CONFIG, "null argument");
    }
    wm_identity_init(out_id);
    *out_found = false;

    if (!file_exists(path)) {
        return wm_err_ok();
    }

    size_t len = 0;
    char *text = read_entire_file(path, &len);
    if (text == NULL) {
        return wm_errf(WM_ERR_IO, "could not read %s: %s", path, strerror(errno));
    }

    persisted_fields_t p;
    memset(&p, 0, sizeof(p));
    char reason[256] = {0};

    if (!parse_persisted_toml(text, &p, reason, sizeof(reason))) {
        free(text);
        persisted_free(&p);
        char moved[512];
        quarantine_file(path, moved, sizeof(moved));
        if (moved[0] != '\0') {
            return wm_errf(WM_ERR_CONFIG,
                "config parse: %s; the damaged file was moved to %s", reason, moved);
        }
        return wm_errf(WM_ERR_CONFIG, "config parse: %s; delete %s", reason, path);
    }
    free(text);

    if (!decode_fixed_b64("wg_private_key", p.wg_private_key, out_id->wg_private_key, 32, reason, sizeof(reason)) ||
        !decode_fixed_b64("wg_peer_public_key", p.wg_peer_public_key, out_id->wg_peer_public_key, 32, reason, sizeof(reason))) {
        persisted_free(&p);
        wm_identity_free(out_id);
        char moved[512];
        quarantine_file(path, moved, sizeof(moved));
        if (moved[0] != '\0') {
            return wm_errf(WM_ERR_CONFIG,
                "%s; the damaged file was moved to %s", reason, moved);
        }
        return wm_errf(WM_ERR_CONFIG, "%s; delete %s", reason, path);
    }

    if (p.client_id != NULL && p.client_id[0] != '\0') {
        size_t got = 0;
        if (wm_b64_decode(p.client_id, out_id->client_id, 3, &got) != 0 || got != 3) {
            memset(out_id->client_id, 0, 3);
        }
    }

    out_id->device_id         = dup_str(p.device_id);
    out_id->access_token      = dup_str(p.access_token);
    out_id->cert_pem          = dup_str(p.cert_pem ? p.cert_pem : "");
    out_id->key_pem           = dup_str(p.key_pem ? p.key_pem : "");
    out_id->cert_issued_at    = p.cert_issued_at;
    out_id->ipv4              = dup_str(p.ipv4);
    out_id->ipv6              = dup_str(p.ipv6);
    out_id->organization      = dup_str(p.organization ? p.organization : "");
    out_id->gateway_proxy     = dup_str(p.gateway_proxy ? p.gateway_proxy : "");
    out_id->assigned_endpoint = dup_str(p.assigned_endpoint ? p.assigned_endpoint : "");
    out_id->refused           = false;

    persisted_free(&p);
    *out_found = true;
    return wm_err_ok();
}

static void write_toml_escaped(FILE *f, const char *key, const char *val) {
    fprintf(f, "%s = \"", key);
    if (val != NULL) {
        for (const char *p = val; *p != '\0'; p++) {
            if (*p == '"' || *p == '\\') {
                fputc('\\', f);
                fputc(*p, f);
            } else if (*p == '\n') {
                fputs("\\n", f);
            } else if (*p == '\r') {
                fputs("\\r", f);
            } else if (*p == '\t') {
                fputs("\\t", f);
            } else {
                fputc(*p, f);
            }
        }
    }
    fputs("\"\n", f);
}

wm_error_t wm_config_save(const char *path, const wm_identity_t *id) {
    if (path == NULL || id == NULL) {
        return wm_errf(WM_ERR_CONFIG, "null argument");
    }

    char wg_priv_b64[64];
    char wg_peer_b64[64];
    char client_id_b64[16];
    wm_b64_encode(id->wg_private_key, 32, wg_priv_b64, sizeof(wg_priv_b64));
    wm_b64_encode(id->wg_peer_public_key, 32, wg_peer_b64, sizeof(wg_peer_b64));
    wm_b64_encode(id->client_id, 3, client_id_b64, sizeof(client_id_b64));

    size_t plen = strlen(path);
    char *tmp_path = malloc(plen + 32);
    if (tmp_path == NULL) {
        return wm_errf(WM_ERR_CONFIG, "out of memory");
    }
    snprintf(tmp_path, plen + 32, "%s.%d.tmp", path, (int)getpid());

    FILE *f = fopen(tmp_path, "wb");
    if (f == NULL) {
        int err = errno;
        free(tmp_path);
        return wm_errf(WM_ERR_IO, "could not create %s: %s", path, strerror(err));
    }

    write_toml_escaped(f, "device_id", id->device_id);
    write_toml_escaped(f, "access_token", id->access_token);
    write_toml_escaped(f, "cert_pem", id->cert_pem);
    write_toml_escaped(f, "key_pem", id->key_pem);
    fprintf(f, "cert_issued_at = %llu\n", (unsigned long long)id->cert_issued_at);
    write_toml_escaped(f, "ipv4", id->ipv4);
    write_toml_escaped(f, "ipv6", id->ipv6);
    write_toml_escaped(f, "wg_private_key", wg_priv_b64);
    write_toml_escaped(f, "wg_peer_public_key", wg_peer_b64);
    write_toml_escaped(f, "client_id", client_id_b64);
    write_toml_escaped(f, "organization", id->organization);
    write_toml_escaped(f, "gateway_proxy", id->gateway_proxy);
    write_toml_escaped(f, "assigned_endpoint", id->assigned_endpoint);

    if (fflush(f) != 0 || fclose(f) != 0) {
        remove(tmp_path);
        free(tmp_path);
        return wm_errf(WM_ERR_IO, "failed writing %s", path);
    }

#ifndef _WIN32
    chmod(tmp_path, 0600);
#endif

#ifdef _WIN32
    remove(path);
#endif
    if (rename(tmp_path, path) != 0) {
        int err = errno;
        remove(tmp_path);
        free(tmp_path);
        return wm_errf(WM_ERR_IO, "failed replacing %s: %s", path, strerror(err));
    }

    free(tmp_path);
    return wm_err_ok();
}


#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void copy_str(char *dst, size_t dst_sz, const char *src) {
    if (dst == NULL || dst_sz == 0) return;
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    snprintf(dst, dst_sz, "%s", src);
}

static bool extract_toml_str_line(const char *line, const char *key, char *out, size_t out_sz) {
    while (*line == ' ' || *line == '\t') line++;
    size_t klen = strlen(key);
    if (strncmp(line, key, klen) != 0) return false;
    const char *p = line + klen;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '=') return false;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '"') return false;
    p++;
    const char *end = strchr(p, '"');
    if (end == NULL) return false;
    size_t len = (size_t)(end - p);
    if (len >= out_sz) len = out_sz - 1;
    memcpy(out, p, len);
    out[len] = '\0';
    return true;
}

bool wm_lastconn_load(const char *path, wm_lastconn_t *out) {
    if (path == NULL || out == NULL) return false;
    memset(out, 0, sizeof(*out));

    FILE *f = fopen(path, "rb");
    if (f == NULL) return false;

    char line[512];
    bool in_recent = false;
    while (fgets(line, sizeof(line), f) != NULL) {
        if (in_recent) {
            const char *p = line;
            while (*p == ' ' || *p == '\t') p++;
            if (*p == ']') {
                in_recent = false;
                continue;
            }
            const char *q1 = strchr(p, '"');
            if (q1 != NULL) {
                const char *q2 = strchr(q1 + 1, '"');
                if (q2 != NULL && out->recent_count < WM_LASTCONN_CAP) {
                    size_t len = (size_t)(q2 - (q1 + 1));
                    if (len >= sizeof(out->recent[0])) len = sizeof(out->recent[0]) - 1;
                    memcpy(out->recent[out->recent_count], q1 + 1, len);
                    out->recent[out->recent_count][len] = '\0';
                    out->recent_count++;
                }
            }
            continue;
        }

        if (extract_toml_str_line(line, "peer", out->peer, sizeof(out->peer))) continue;
        if (extract_toml_str_line(line, "profile", out->profile, sizeof(out->profile))) continue;
        if (extract_toml_str_line(line, "carrier", out->carrier, sizeof(out->carrier))) continue;
        if (extract_toml_str_line(line, "sni", out->sni, sizeof(out->sni))) continue;
        if (extract_toml_str_line(line, "opener", out->opener, sizeof(out->opener))) continue;

        const char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (strncmp(p, "recent", 6) == 0 && strchr(p, '[') != NULL) {
            /* Handle single-line recent = ["a", "b"] or multi-line */
            const char *cur = strchr(p, '[');
            const char *close_br = strchr(cur, ']');
            if (close_br != NULL) {
                while (cur < close_br) {
                    const char *q1 = strchr(cur, '"');
                    if (!q1 || q1 >= close_br) break;
                    const char *q2 = strchr(q1 + 1, '"');
                    if (!q2 || q2 >= close_br) break;
                    if (out->recent_count < WM_LASTCONN_CAP) {
                        size_t len = (size_t)(q2 - (q1 + 1));
                        if (len >= sizeof(out->recent[0])) len = sizeof(out->recent[0]) - 1;
                        memcpy(out->recent[out->recent_count], q1 + 1, len);
                        out->recent[out->recent_count][len] = '\0';
                        out->recent_count++;
                    }
                    cur = q2 + 1;
                }
            } else {
                in_recent = true;
            }
        }
    }

    fclose(f);
    return out->peer[0] != '\0';
}

bool wm_lastconn_save(const char *path, const char *peer, const char *profile,
                             const char *carrier, const char *sni, const char *opener) {
    if (path == NULL || peer == NULL) return false;

    wm_lastconn_t prev;
    bool has_prev = wm_lastconn_load(path, &prev);

    wm_lastconn_t next;
    memset(&next, 0, sizeof(next));
    copy_str(next.peer, sizeof(next.peer), peer);
    copy_str(next.profile, sizeof(next.profile), profile);
    copy_str(next.carrier, sizeof(next.carrier), carrier);
    copy_str(next.sni, sizeof(next.sni), sni);
    copy_str(next.opener, sizeof(next.opener), opener);

    copy_str(next.recent[0], sizeof(next.recent[0]), peer);
    next.recent_count = 1;

    if (has_prev && (prev.carrier[0] == '\0' || (carrier != NULL && strcmp(prev.carrier, carrier) == 0))) {
        for (size_t i = 0; i < prev.recent_count && next.recent_count < WM_LASTCONN_CAP; i++) {
            if (strcmp(prev.recent[i], peer) != 0) {
                copy_str(next.recent[next.recent_count], sizeof(next.recent[0]), prev.recent[i]);
                next.recent_count++;
            }
        }
    }

    FILE *f = fopen(path, "wb");
    if (f == NULL) return false;

    fprintf(f, "peer = \"%s\"\n", next.peer);
    fprintf(f, "profile = \"%s\"\n", next.profile);
    fprintf(f, "carrier = \"%s\"\n", next.carrier);
    fprintf(f, "recent = [\n");
    for (size_t i = 0; i < next.recent_count; i++) {
        fprintf(f, "    \"%s\",\n", next.recent[i]);
    }
    fprintf(f, "]\n");
    fprintf(f, "sni = \"%s\"\n", next.sni);
    fprintf(f, "opener = \"%s\"\n", next.opener);

    fclose(f);
    return true;
}



size_t wm_lastconn_peers(const wm_lastconn_t *cached, const char *carrier,
                                char out_peers[][128], size_t max_peers) {
    if (cached == NULL || max_peers == 0) return 0;
    if (cached->carrier[0] != '\0' && carrier != NULL && strcmp(cached->carrier, carrier) != 0) {
        return 0;
    }

    size_t count = 0;
    for (size_t pass = 0; pass < 1 + cached->recent_count && count < max_peers; pass++) {
        const char *raw = (pass == 0) ? cached->peer : cached->recent[pass - 1];
        char host[128];
        uint16_t port = 0;
        if (!wm_parse_host_port(raw, host, sizeof(host), &port)) continue;

        bool dup = false;
        for (size_t j = 0; j < count; j++) {
            if (strcmp(out_peers[j], raw) == 0) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            copy_str(out_peers[count], 128, raw);
            count++;
        }
    }
    return count;
}
