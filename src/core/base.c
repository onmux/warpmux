#include "warpmux/core.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <pthread.h>
#include <stdatomic.h>
#endif

/* ---- Static Constants ---- */

const wm_spki_pin_t WM_MASQUE_PINS[3] = {
    {
        "masque-primary",
        { 0xeb, 0x59, 0x1b, 0x36, 0xab, 0x26, 0xba, 0x61, 0x7e, 0x98, 0x37, 0x19, 0x18, 0xc1, 0x0b, 0xcd,
          0xea, 0xe3, 0x74, 0x2d, 0xb6, 0xe7, 0x65, 0x43, 0xf9, 0x4b, 0xe5, 0x24, 0xdc, 0xe1, 0xd5, 0x55 }
    },
    {
        "masque-secondary",
        { 0x2a, 0x38, 0xb6, 0x9b, 0x25, 0x66, 0x96, 0xc0, 0x9a, 0x11, 0xfb, 0xf1, 0x47, 0x4f, 0xe3, 0x90,
          0x23, 0x63, 0x63, 0x3a, 0xb0, 0x0d, 0xd9, 0xc2, 0x97, 0xb2, 0xde, 0x64, 0x9b, 0x72, 0xd7, 0x2e }
    },
    {
        "cloudflareaccess-we1",
        { 0x3f, 0xbb, 0x1d, 0x74, 0x52, 0xd3, 0x2b, 0x38, 0x81, 0xeb, 0x4b, 0x5d, 0x48, 0x42, 0x14, 0x45,
          0xb6, 0xb9, 0xd8, 0xf5, 0x22, 0x59, 0x59, 0xf0, 0x33, 0x53, 0x2d, 0x50, 0x26, 0x37, 0xb0, 0x40 }
    }
};

const size_t WM_MASQUE_PINS_LEN = 3;

/* ---- Errors ---- */

wm_error_t wm_err_ok(void) {
    wm_error_t e;
    e.code = WM_OK;
    e.message[0] = '\0';
    return e;
}

wm_error_t wm_errf(wm_err_code_t code, const char *fmt, ...) {
    wm_error_t e;
    e.code = code;
    e.message[0] = '\0';
    if (fmt != NULL) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(e.message, sizeof(e.message), fmt, ap);
        va_end(ap);
    }
    return e;
}

static const char *err_prefix(wm_err_code_t code) {
    switch (code) {
        case WM_ERR_IO:          return "io";
        case WM_ERR_CLI:         return "cli";
        case WM_ERR_CONFIG:      return "config";
        case WM_ERR_API:         return "api";
        case WM_ERR_TLS:         return "tls";
        case WM_ERR_QUIC:        return "quic";
        case WM_ERR_MASQUE:      return "masque";
        case WM_ERR_WIREGUARD:   return "wireguard";
        case WM_ERR_SOCKS:       return "socks";
        case WM_ERR_UPSTREAM:    return "upstream";
        case WM_ERR_NO_ENDPOINT: return "prober";
        case WM_ERR_EXIT_LOC:    return "exit-loc";
        case WM_ERR_CANCELLED:   return "cancelled";
        default:                 return NULL;
    }
}

void wm_err_format(const wm_error_t *err, char *buf, size_t cap) {
    if (buf == NULL || cap == 0) return;
    if (err == NULL || err->code == WM_OK) {
        snprintf(buf, cap, "ok");
        return;
    }
    const char *pfx = err_prefix(err->code);
    const char *msg = err->message[0] ? err->message
                    : (err->code == WM_ERR_NO_ENDPOINT ? "no clean endpoint found" : "unknown error");
    if (pfx != NULL) {
        snprintf(buf, cap, "%s: %s", pfx, msg);
    } else {
        snprintf(buf, cap, "%s", msg);
    }
}

/* ---- Settings Shadow Store ---- */

#define WM_ENV_MAX 128

typedef struct {
    char *key;
    char *val;
    bool  removed;
} wm_env_entry_t;

static wm_env_entry_t g_env[WM_ENV_MAX];
static size_t         g_env_len = 0;

#ifdef _WIN32
static SRWLOCK g_env_lock = SRWLOCK_INIT;
#define ENV_RDLOCK() AcquireSRWLockShared(&g_env_lock)
#define ENV_RDUNLOCK() ReleaseSRWLockShared(&g_env_lock)
#define ENV_WRLOCK() AcquireSRWLockExclusive(&g_env_lock)
#define ENV_WRUNLOCK() ReleaseSRWLockExclusive(&g_env_lock)
#else
static pthread_rwlock_t g_env_lock = PTHREAD_RWLOCK_INITIALIZER;
#define ENV_RDLOCK() pthread_rwlock_rdlock(&g_env_lock)
#define ENV_RDUNLOCK() pthread_rwlock_unlock(&g_env_lock)
#define ENV_WRLOCK() pthread_rwlock_wrlock(&g_env_lock)
#define ENV_WRUNLOCK() pthread_rwlock_unlock(&g_env_lock)
#endif

static char *dup_str(const char *s) {
    if (s == NULL) return NULL;
    size_t n = strlen(s);
    char *p = malloc(n + 1);
    if (p) memcpy(p, s, n + 1);
    return p;
}

int wm_env_get(const char *key, char *buf, size_t cap) {
    if (key == NULL || buf == NULL || cap == 0) return -1;
    buf[0] = '\0';

    ENV_RDLOCK();
    for (size_t i = 0; i < g_env_len; i++) {
        if (strcmp(g_env[i].key, key) == 0) {
            if (g_env[i].removed) {
                ENV_RDUNLOCK();
                return -1;
            }
            snprintf(buf, cap, "%s", g_env[i].val ? g_env[i].val : "");
            ENV_RDUNLOCK();
            return 0;
        }
    }
    ENV_RDUNLOCK();

    const char *sys = getenv(key);
    if (sys != NULL) {
        snprintf(buf, cap, "%s", sys);
        return 0;
    }
    return -1;
}

int wm_env_set(const char *key, const char *val) {
    if (key == NULL || val == NULL) return -1;
    ENV_WRLOCK();
    for (size_t i = 0; i < g_env_len; i++) {
        if (strcmp(g_env[i].key, key) == 0) {
            free(g_env[i].val);
            g_env[i].val = dup_str(val);
            g_env[i].removed = false;
            ENV_WRUNLOCK();
            return g_env[i].val ? 0 : -1;
        }
    }
    if (g_env_len >= WM_ENV_MAX) {
        ENV_WRUNLOCK();
        return -1;
    }
    g_env[g_env_len].key = dup_str(key);
    g_env[g_env_len].val = dup_str(val);
    g_env[g_env_len].removed = false;
    g_env_len++;
    ENV_WRUNLOCK();
    return 0;
}

int wm_env_unset(const char *key) {
    if (key == NULL) return -1;
    ENV_WRLOCK();
    for (size_t i = 0; i < g_env_len; i++) {
        if (strcmp(g_env[i].key, key) == 0) {
            free(g_env[i].val);
            g_env[i].val = NULL;
            g_env[i].removed = true;
            ENV_WRUNLOCK();
            return 0;
        }
    }
    if (g_env_len < WM_ENV_MAX) {
        g_env[g_env_len].key = dup_str(key);
        g_env[g_env_len].val = NULL;
        g_env[g_env_len].removed = true;
        g_env_len++;
    }
    ENV_WRUNLOCK();
    return 0;
}

void wm_env_clear(void) {
    ENV_WRLOCK();
    for (size_t i = 0; i < g_env_len; i++) {
        free(g_env[i].key);
        free(g_env[i].val);
    }
    g_env_len = 0;
    ENV_WRUNLOCK();
}

bool wm_env_flag(const char *key) {
    char buf[64];
    if (wm_env_get(key, buf, sizeof(buf)) != 0) return false;
    char *p = buf;
    while (*p == ' ' || *p == '\t') p++;
    size_t len = strlen(p);
    while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t')) p[--len] = '\0';
    for (size_t i = 0; i < len; i++) p[i] = (char)tolower((unsigned char)p[i]);
    return strcmp(p, "1") == 0 || strcmp(p, "true") == 0 ||
           strcmp(p, "yes") == 0 || strcmp(p, "on") == 0;
}

/* ---- Logging ---- */

static wm_log_level_t g_log_level = WM_LOG_INFO;
#ifdef _WIN32
static CRITICAL_SECTION g_log_cs;
static volatile LONG    g_log_cs_init = 0;
#else
static pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;
#endif

void wm_log_init(void) {
#ifdef _WIN32
    if (InterlockedCompareExchange(&g_log_cs_init, 1, 0) == 0) {
        InitializeCriticalSection(&g_log_cs);
    }
#endif
    char buf[32];
    if (wm_env_get("WARPMUX_LOG_LEVEL", buf, sizeof(buf)) == 0) {
        for (size_t i = 0; buf[i]; i++) buf[i] = (char)tolower((unsigned char)buf[i]);
        if (strcmp(buf, "error") == 0) g_log_level = WM_LOG_ERROR;
        else if (strcmp(buf, "warn") == 0) g_log_level = WM_LOG_WARN;
        else if (strcmp(buf, "debug") == 0) g_log_level = WM_LOG_DEBUG;
        else if (strcmp(buf, "trace") == 0) g_log_level = WM_LOG_TRACE;
        else g_log_level = WM_LOG_INFO;
    }
}

void wm_log_set_level(wm_log_level_t lvl) { g_log_level = lvl; }

static char g_log_mode[16]  = "init";
static char g_log_proto[16] = "-";
static char g_log_state[20] = "READY";

void wm_log_set_ctx(const char *mode, const char *proto, const char *state) {
#ifdef _WIN32
    if (g_log_cs_init) EnterCriticalSection(&g_log_cs);
#else
    pthread_mutex_lock(&g_log_mu);
#endif
    if (mode  != NULL && mode[0]  != '\0') snprintf(g_log_mode,  sizeof(g_log_mode),  "%s", mode);
    if (proto != NULL && proto[0] != '\0') snprintf(g_log_proto, sizeof(g_log_proto), "%s", proto);
    if (state != NULL && state[0] != '\0') snprintf(g_log_state, sizeof(g_log_state), "%s", state);
#ifdef _WIN32
    if (g_log_cs_init) LeaveCriticalSection(&g_log_cs);
#else
    pthread_mutex_unlock(&g_log_mu);
#endif
}

static const char *lvl_str(wm_log_level_t lvl) {
    switch (lvl) {
        case WM_LOG_ERROR: return "ERR";
        case WM_LOG_WARN:  return "WRN";
        case WM_LOG_INFO:  return "INF";
        case WM_LOG_DEBUG: return "DBG";
        case WM_LOG_TRACE: return "TRC";
    }
    return "INF";
}

void wm_log_write(wm_log_level_t lvl, const char *tag, const char *fmt, ...) {
    if (lvl > g_log_level) return;

#ifdef _WIN32
    SYSTEMTIME st;
    GetSystemTime(&st);
    char ts[64];
    snprintf(ts, sizeof(ts), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    if (g_log_cs_init) EnterCriticalSection(&g_log_cs);
#else
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    struct tm tm_utc;
    gmtime_r(&now.tv_sec, &tm_utc);
    char ts[64];
    snprintf(ts, sizeof(ts), "%04d-%02d-%02dT%02d:%02d:%02d.%03ldZ",
             tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
             tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec, now.tv_nsec / 1000000L);
    pthread_mutex_lock(&g_log_mu);
#endif

    fprintf(stderr, "%s | %s | %-9s | [%s/%s|%s] ", ts, lvl_str(lvl), tag ? tag : "warpmux", g_log_mode, g_log_proto, g_log_state);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);

#ifdef _WIN32
    if (g_log_cs_init) LeaveCriticalSection(&g_log_cs);
#else
    pthread_mutex_unlock(&g_log_mu);
#endif
}

/* ---- Traffic Stats ---- */

#ifdef _WIN32
static volatile LONG64 g_tx = 0;
static volatile LONG64 g_rx = 0;
static volatile LONG   g_stats_on = 0;
static volatile LONG   g_stats_stop = 0;
static HANDLE          g_stats_th = NULL;
static ULONGLONG       g_start_ms = 0;
#else
static atomic_uint_fast64_t g_tx = 0;
static atomic_uint_fast64_t g_rx = 0;
static atomic_bool          g_stats_on = false;
static atomic_bool          g_stats_stop = false;
static pthread_t            g_stats_th;
static bool                 g_stats_th_active = false;
static time_t               g_start_sec = 0;
#endif

void wm_stats_init(void) {
    bool en = wm_env_flag("WARPMUX_STATS");
#ifdef _WIN32
    InterlockedExchange64(&g_tx, 0);
    InterlockedExchange64(&g_rx, 0);
    InterlockedExchange(&g_stats_on, en ? 1 : 0);
    g_start_ms = GetTickCount64();
#else
    atomic_store(&g_tx, 0);
    atomic_store(&g_rx, 0);
    atomic_store(&g_stats_on, en);
    g_start_sec = time(NULL);
#endif
}

bool wm_stats_enabled(void) {
#ifdef _WIN32
    return InterlockedCompareExchange(&g_stats_on, 0, 0) != 0;
#else
    return atomic_load(&g_stats_on);
#endif
}

void wm_stats_add_tx(uint64_t n) {
    if (!wm_stats_enabled()) return;
#ifdef _WIN32
    InterlockedExchangeAdd64(&g_tx, (LONG64)n);
#else
    atomic_fetch_add(&g_tx, n);
#endif
}

void wm_stats_add_rx(uint64_t n) {
    if (!wm_stats_enabled()) return;
#ifdef _WIN32
    InterlockedExchangeAdd64(&g_rx, (LONG64)n);
#else
    atomic_fetch_add(&g_rx, n);
#endif
}

wm_stats_snapshot_t wm_stats_snapshot(void) {
    wm_stats_snapshot_t s;
#ifdef _WIN32
    s.tx_bytes = (uint64_t)InterlockedCompareExchange64(&g_tx, 0, 0);
    s.rx_bytes = (uint64_t)InterlockedCompareExchange64(&g_rx, 0, 0);
    s.uptime_secs = g_start_ms ? (GetTickCount64() - g_start_ms) / 1000ULL : 0;
#else
    s.tx_bytes = (uint64_t)atomic_load(&g_tx);
    s.rx_bytes = (uint64_t)atomic_load(&g_rx);
    s.uptime_secs = g_start_sec ? (uint64_t)(time(NULL) - g_start_sec) : 0;
#endif
    return s;
}

void wm_stats_fmt_bytes(uint64_t bytes, char *buf, size_t cap) {
    if (bytes < 1024ULL) {
        snprintf(buf, cap, "%llu B", (unsigned long long)bytes);
    } else if (bytes < 1024ULL * 1024ULL) {
        snprintf(buf, cap, "%.1f KiB", (double)bytes / 1024.0);
    } else if (bytes < 1024ULL * 1024ULL * 1024ULL) {
        snprintf(buf, cap, "%.1f MiB", (double)bytes / (1024.0 * 1024.0));
    } else {
        snprintf(buf, cap, "%.1f GiB", (double)bytes / (1024.0 * 1024.0 * 1024.0));
    }
}

void wm_stats_fmt_uptime(uint64_t secs, char *buf, size_t cap) {
    uint64_t days = secs / 86400ULL;
    uint64_t hrs  = (secs % 86400ULL) / 3600ULL;
    uint64_t mins = (secs % 3600ULL) / 60ULL;
    uint64_t rem  = secs % 60ULL;
    if (days > 0) {
        snprintf(buf, cap, "%llud %02llu:%02llu:%02llu",
                 (unsigned long long)days, (unsigned long long)hrs,
                 (unsigned long long)mins, (unsigned long long)rem);
    } else {
        snprintf(buf, cap, "%02llu:%02llu:%02llu",
                 (unsigned long long)hrs, (unsigned long long)mins, (unsigned long long)rem);
    }
}

static int stats_interval_secs(void) {
    char buf[32];
    if (wm_env_get("WARPMUX_STATS_SECS", buf, sizeof(buf)) == 0 && buf[0] != '\0') {
        int v = atoi(buf);
        if (v >= 1 && v <= 86400) return v;
    }
    return 60;
}

#ifdef _WIN32
static DWORD WINAPI stats_reporter(LPVOID arg) {
    (void)arg;
    while (InterlockedCompareExchange(&g_stats_stop, 0, 0) == 0) {
        int iv = stats_interval_secs();
        for (int i = 0; i < iv && InterlockedCompareExchange(&g_stats_stop, 0, 0) == 0; i++) Sleep(1000);
        if (InterlockedCompareExchange(&g_stats_stop, 0, 0) != 0) break;
        wm_stats_snapshot_t s = wm_stats_snapshot();
        char tx[32], rx[32], up[32];
        wm_stats_fmt_bytes(s.tx_bytes, tx, sizeof(tx));
        wm_stats_fmt_bytes(s.rx_bytes, rx, sizeof(rx));
        wm_stats_fmt_uptime(s.uptime_secs, up, sizeof(up));
        WM_LOGI("stats", "up=%s tx=%s rx=%s", up, tx, rx);
    }
    return 0;
}
#else
static void *stats_reporter(void *arg) {
    (void)arg;
    while (!atomic_load(&g_stats_stop)) {
        int iv = stats_interval_secs();
        for (int i = 0; i < iv && !atomic_load(&g_stats_stop); i++) {
            nanosleep(&(struct timespec){1, 0}, NULL);
        }
        if (atomic_load(&g_stats_stop)) break;
        wm_stats_snapshot_t s = wm_stats_snapshot();
        char tx[32], rx[32], up[32];
        wm_stats_fmt_bytes(s.tx_bytes, tx, sizeof(tx));
        wm_stats_fmt_bytes(s.rx_bytes, rx, sizeof(rx));
        wm_stats_fmt_uptime(s.uptime_secs, up, sizeof(up));
        WM_LOGI("stats", "up=%s tx=%s rx=%s", up, tx, rx);
    }
    return NULL;
}
#endif

void wm_stats_start_reporter(void) {
    if (!wm_stats_enabled()) return;
#ifdef _WIN32
    InterlockedExchange(&g_stats_stop, 0);
    if (g_stats_th == NULL) g_stats_th = CreateThread(NULL, 0, stats_reporter, NULL, 0, NULL);
#else
    atomic_store(&g_stats_stop, false);
    if (!g_stats_th_active && pthread_create(&g_stats_th, NULL, stats_reporter, NULL) == 0) {
        g_stats_th_active = true;
    }
#endif
}

void wm_stats_stop_reporter(void) {
#ifdef _WIN32
    if (g_stats_th != NULL) {
        InterlockedExchange(&g_stats_stop, 1);
        WaitForSingleObject(g_stats_th, INFINITE);
        CloseHandle(g_stats_th);
        g_stats_th = NULL;
    }
#else
    if (g_stats_th_active) {
        atomic_store(&g_stats_stop, true);
        pthread_join(g_stats_th, NULL);
        g_stats_th_active = false;
    }
#endif
}
