#ifndef WARPMUX_CORE_H
#define WARPMUX_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define WARPMUX_VERSION "1.1.0"
#define WARPMUX_URL "https://github.com/onmux/warpmux"

/* Cloudflare WARP / MASQUE endpoints and protocol constants */
#define WM_API_HOST           "api.devices.cloudflare.com"
#define WM_API_FALLBACK_HOST  "api.cloudflareclient.com"
#define WM_API_VERSION        "v0a4471"
#define WM_MASQUE_CONNECT_SNI "consumer-masque.cloudflareclient.com"
#define WM_MASQUE_DEFAULT_SNI "www.cloudflare.com"
#define WM_MASQUE_CONNECT_URI "https://cloudflareaccess.com"
#define WM_UA_REGISTER        "WARP for Android"
#define WM_CF_CLIENT_VERSION  "a-6.35-4471"
#define WM_DEFAULT_MODEL      "PC"
#define WM_DEFAULT_LOCALE     "en_US"
#define WM_KEY_TYPE_MASQUE    "secp256r1"
#define WM_TUN_TYPE_MASQUE    "masque"
#define WM_QUIC_PORT          443

typedef struct {
    const char *name;
    uint8_t     spki_sha256[32];
} wm_spki_pin_t;

extern const wm_spki_pin_t WM_MASQUE_PINS[3];
extern const size_t        WM_MASQUE_PINS_LEN;

/* Error codes and structured error container */
typedef enum {
    WM_OK = 0,
    WM_ERR_IO,
    WM_ERR_CLI,
    WM_ERR_CONFIG,
    WM_ERR_API,
    WM_ERR_TLS,
    WM_ERR_QUIC,
    WM_ERR_MASQUE,
    WM_ERR_WIREGUARD,
    WM_ERR_SOCKS,
    WM_ERR_UPSTREAM,
    WM_ERR_NO_ENDPOINT,
    WM_ERR_EXIT_LOC,
    WM_ERR_CANCELLED,
    WM_ERR_OTHER
} wm_err_code_t;

typedef struct {
    wm_err_code_t code;
    char          message[512];
} wm_error_t;

wm_error_t wm_err_ok(void);
wm_error_t wm_errf(wm_err_code_t code, const char *fmt, ...);
void       wm_err_format(const wm_error_t *err, char *buf, size_t cap);

/* Thread-safe runtime settings shadow store (overrides process env) */
int  wm_env_get(const char *key, char *buf, size_t cap);
int  wm_env_set(const char *key, const char *val);
int  wm_env_unset(const char *key);
void wm_env_clear(void);
bool wm_env_flag(const char *key);

/* Structured logging */
typedef enum {
    WM_LOG_ERROR = 0,
    WM_LOG_WARN,
    WM_LOG_INFO,
    WM_LOG_DEBUG,
    WM_LOG_TRACE
} wm_log_level_t;

void wm_log_init(void);
void wm_log_set_level(wm_log_level_t lvl);
void wm_log_set_ctx(const char *mode, const char *proto, const char *state);
void wm_log_write(wm_log_level_t lvl, const char *tag, const char *fmt, ...);

#define WM_LOGE(tag, ...) wm_log_write(WM_LOG_ERROR, tag, __VA_ARGS__)
#define WM_LOGW(tag, ...) wm_log_write(WM_LOG_WARN,  tag, __VA_ARGS__)
#define WM_LOGI(tag, ...) wm_log_write(WM_LOG_INFO,  tag, __VA_ARGS__)
#define WM_LOGD(tag, ...) wm_log_write(WM_LOG_DEBUG, tag, __VA_ARGS__)

/* Atomic traffic counters */
typedef struct {
    uint64_t tx_bytes;
    uint64_t rx_bytes;
    uint64_t uptime_secs;
} wm_stats_snapshot_t;

void                wm_stats_init(void);
void                wm_stats_start_reporter(void);
void                wm_stats_stop_reporter(void);
void                wm_stats_add_tx(uint64_t n);
void                wm_stats_add_rx(uint64_t n);
bool                wm_stats_enabled(void);
wm_stats_snapshot_t wm_stats_snapshot(void);
void                wm_stats_fmt_bytes(uint64_t bytes, char *buf, size_t cap);
void                wm_stats_fmt_uptime(uint64_t secs, char *buf, size_t cap);

#endif /* WARPMUX_CORE_H */
