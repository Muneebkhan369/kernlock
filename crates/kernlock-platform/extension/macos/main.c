/**
 * KernLock Security - Apple EndpointSecurity (ESF) System Extension Client
 *
 * es_new_client subscription, AUTH_EXEC/AUTH_OPEN handling, length-safe
 * token parsing, deadline enforcement, IPC verdict dispatch, and ES
 * health reporting (subscription state, last-event age, startup and
 * subscription errors) to the daemon via heartbeat protocol v1.
 *
 * Honesty contract: this client only ever reports status "active"
 * while it holds a live ES subscription. Startup/subscribe failures
 * are reported to the daemon (not just stderr) before exiting, a
 * shutdown signal unsubscribes and reports, and malformed daemon
 * verdicts are communication errors — never parsed by substring and
 * never treated as "allow" by the parser itself (the caller's
 * mode-dependent fallback decides).
 *
 * Runtime note: creating an ES client requires the Apple-granted
 * com.apple.developer.endpoint-security.client entitlement, system
 * extension approval, and Full Disk Access on a real Mac. CI compiles
 * this file with -Werror; it never runs es_new_client.
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <stdatomic.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/syslimits.h>
#include <mach/mach_time.h>
#include <dispatch/dispatch.h>
#include <EndpointSecurity/EndpointSecurity.h>
#include <bsm/libbsm.h>

#define KERNLOCK_DAEMON_SOCKET_PATH "/var/run/kernlock/kernlock.sock"
#define KERNLOCK_DAEMON_SOCKET_FALLBACK_SUFFIX "/.local/share/kernlock/kernlock.sock"
/* Must match CFBundleShortVersionString in the dext Info.plist;
 * enforced by scripts/check-macos-plists.py. */
#define KERNLOCK_EXTENSION_VERSION "1.0.0"
#define KERNLOCK_HEARTBEAT_PROTOCOL_VERSION 1
/* CS_CDHASH_LEN; spelled out to avoid depending on cs_blobs.h. */
#define KERNLOCK_CDHASH_LEN 20

typedef enum {
    MODE_AUDIT = 0,
    MODE_PROTECTION = 1,
    MODE_STRICT = 2
} kernlock_mode_t;

typedef enum {
    SUBSCRIPTION_STARTING = 0,
    SUBSCRIPTION_SUBSCRIBED = 1,
    SUBSCRIPTION_UNSUBSCRIBED = 2,
    SUBSCRIPTION_FAILED = 3
} subscription_state_t;

static es_client_t *g_client = NULL;
static _Atomic int g_current_mode = MODE_PROTECTION;
static _Atomic int g_subscription_state = SUBSCRIPTION_STARTING;
/* Monotonic seconds of the last ES event; 0 = no event yet. */
static _Atomic uint64_t g_last_event_mono_secs = 0;
static _Atomic uint64_t g_event_count = 0;
static _Atomic uint64_t g_next_message_id = 1;
static dispatch_source_t g_heartbeat_timer = NULL;
static dispatch_source_t g_sigterm_source = NULL;
static dispatch_source_t g_sigint_source = NULL;

static const es_event_type_t g_subscribed_events[] = {
    ES_EVENT_TYPE_AUTH_EXEC,
    ES_EVENT_TYPE_AUTH_OPEN
};
static const size_t g_subscribed_event_count =
    sizeof(g_subscribed_events) / sizeof(g_subscribed_events[0]);

static uint64_t monotonic_secs(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec;
}

static const char *subscription_state_string(void) {
    switch (atomic_load(&g_subscription_state)) {
        case SUBSCRIPTION_SUBSCRIBED: return "subscribed";
        case SUBSCRIPTION_UNSUBSCRIBED: return "unsubscribed";
        case SUBSCRIPTION_FAILED: return "failed";
        case SUBSCRIPTION_STARTING:
        default: return "starting";
    }
}

static void json_escape(const char *src, char *dest, size_t dest_size) {
    if (!src || !dest || dest_size == 0) return;
    size_t d = 0;
    for (size_t s = 0; src[s] != '\0' && d + 6 < dest_size; s++) {
        unsigned char c = (unsigned char)src[s];
        if (c == '"') {
            dest[d++] = '\\';
            dest[d++] = '"';
        } else if (c == '\\') {
            dest[d++] = '\\';
            dest[d++] = '\\';
        } else if (c == '\n') {
            dest[d++] = '\\';
            dest[d++] = 'n';
        } else if (c == '\r') {
            dest[d++] = '\\';
            dest[d++] = 'r';
        } else if (c == '\t') {
            dest[d++] = '\\';
            dest[d++] = 't';
        } else if (c < 32) {
            d += (size_t)snprintf(&dest[d], dest_size - d, "\\u%04x", c);
        } else {
            dest[d++] = (char)c;
        }
    }
    dest[d] = '\0';
}

/* Connect to the daemon socket, trying the primary path, then
 * $KERNLOCK_SOCKET_PATH, then the per-user data-dir fallback.
 * A fresh socket is created per path: re-connect()ing a socket whose
 * previous connect failed is not portable. */
static int connect_daemon_socket_once(void) {
    const char *paths[3];
    char fallback_path[PATH_MAX];
    paths[0] = KERNLOCK_DAEMON_SOCKET_PATH;
    paths[1] = getenv("KERNLOCK_SOCKET_PATH");
    const char *home = getenv("HOME");
    if (home != NULL) {
        snprintf(fallback_path, sizeof(fallback_path), "%s%s", home,
                 KERNLOCK_DAEMON_SOCKET_FALLBACK_SUFFIX);
        paths[2] = fallback_path;
    } else {
        paths[2] = NULL;
    }
    for (int i = 0; i < 3; i++) {
        if (paths[i] == NULL || paths[i][0] == '\0') continue;
        if (strlen(paths[i]) >= sizeof(((struct sockaddr_un *)0)->sun_path)) continue;
        int sock = socket(AF_UNIX, SOCK_STREAM, 0);
        if (sock < 0) continue;
        struct timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = 250000;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        strncpy(addr.sun_path, paths[i], sizeof(addr.sun_path) - 1);
        if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) == 0) return sock;
        close(sock);
    }
    return -1;
}

/* Connect with bounded exponential backoff (100ms, 200ms, 400ms, ...
 * capped at 2s per sleep). Used for heartbeats/status reports, where
 * a short delay is harmless. Verdict queries deliberately do NOT
 * retry: they run against the ES message deadline. */
static int connect_daemon_socket_backoff(int max_attempts) {
    for (int attempt = 0; attempt < max_attempts; attempt++) {
        int sock = connect_daemon_socket_once();
        if (sock >= 0) return sock;
        if (attempt + 1 < max_attempts) {
            long delay_ms = 100L << attempt;
            if (delay_ms > 2000L) delay_ms = 2000L;
            struct timespec ts;
            ts.tv_sec = delay_ms / 1000;
            ts.tv_nsec = (delay_ms % 1000) * 1000000L;
            nanosleep(&ts, NULL);
        }
    }
    return -1;
}

static int write_all(int sock, const char *buf, size_t len) {
    size_t written = 0;
    while (written < len) {
        ssize_t w = write(sock, buf + written, len - written);
        if (w <= 0) return -1;
        written += (size_t)w;
    }
    return 0;
}

/* Best-effort status/heartbeat report to the daemon, protocol v1:
 * status, subscription state, last-event age (null until the first
 * ES event), event count, extension version, and last error. The
 * daemon downgrades any "active" claim that lacks a live
 * subscription; this client additionally never sends "active"
 * unless subscribed (see send_daemon_heartbeat). */
static void send_daemon_status(const char *status, const char *error, int max_attempts) {
    int sock = connect_daemon_socket_backoff(max_attempts);
    if (sock < 0) return;

    uint64_t last_event = atomic_load(&g_last_event_mono_secs);
    char last_event_age[32];
    if (last_event == 0) {
        snprintf(last_event_age, sizeof(last_event_age), "null");
    } else {
        uint64_t now = monotonic_secs();
        uint64_t age = now > last_event ? now - last_event : 0;
        snprintf(last_event_age, sizeof(last_event_age), "%llu",
                 (unsigned long long)age);
    }
    char escaped_error[512];
    char error_field[560];
    if (error != NULL && error[0] != '\0') {
        json_escape(error, escaped_error, sizeof(escaped_error));
        snprintf(error_field, sizeof(error_field), "\"%s\"", escaped_error);
    } else {
        snprintf(error_field, sizeof(error_field), "null");
    }

    char msg[1024];
    int n = snprintf(msg, sizeof(msg),
             "{\"action\":\"heartbeat\",\"client\":\"endpoint_security\",\"pid\":%d,"
             "\"status\":\"%s\",\"subscription_state\":\"%s\","
             "\"last_event_age_secs\":%s,\"event_count\":%llu,"
             "\"extension_version\":\"%s\",\"protocol_version\":%d,\"error\":%s}\n",
             getpid(), status, subscription_state_string(), last_event_age,
             (unsigned long long)atomic_load(&g_event_count),
             KERNLOCK_EXTENSION_VERSION, KERNLOCK_HEARTBEAT_PROTOCOL_VERSION,
             error_field);
    if (n > 0 && (size_t)n < sizeof(msg)) {
        (void)write_all(sock, msg, (size_t)n);
        char resp[128];
        ssize_t r = read(sock, resp, sizeof(resp) - 1);
        (void)r;
    }
    close(sock);
}

static void send_daemon_heartbeat(void) {
    if (atomic_load(&g_subscription_state) == SUBSCRIPTION_SUBSCRIBED) {
        send_daemon_status("active", NULL, 3);
    } else {
        send_daemon_status("degraded", "es_not_subscribed", 3);
    }
}

/**
 * Length-safe extraction of es_string_token_t into a null-terminated buffer.
 * Note: es_string_token_t.data is NOT guaranteed to be null-terminated by ESF.
 */
static void extract_token_string(const es_string_token_t *token, char *out_buf, size_t max_size) {
    if (token == NULL || token->data == NULL || max_size == 0) {
        if (max_size > 0) out_buf[0] = '\0';
        return;
    }
    size_t copy_len = token->length < (max_size - 1) ? token->length : (max_size - 1);
    memcpy(out_buf, token->data, copy_len);
    out_buf[copy_len] = '\0';
}

/* Hex cdhash of a process, or empty string if all-zero/unavailable. */
static void extract_cdhash_hex(const es_process_t *process, char *out, size_t out_size) {
    if (out_size == 0) return;
    out[0] = '\0';
    if (process == NULL || out_size < KERNLOCK_CDHASH_LEN * 2 + 1) return;
    int all_zero = 1;
    for (int i = 0; i < KERNLOCK_CDHASH_LEN; i++) {
        if (process->cdhash[i] != 0) all_zero = 0;
    }
    if (all_zero) return;
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < KERNLOCK_CDHASH_LEN; i++) {
        out[i * 2] = hex[(process->cdhash[i] >> 4) & 0xF];
        out[i * 2 + 1] = hex[process->cdhash[i] & 0xF];
    }
    out[KERNLOCK_CDHASH_LEN * 2] = '\0';
}

/* Milliseconds remaining before message->deadline, or -1 if unknown. */
static long long deadline_remaining_ms(const es_message_t *message) {
    if (message == NULL || message->deadline == 0) return -1;
    uint64_t current = mach_absolute_time();
    if (current >= message->deadline) return 0;
    mach_timebase_info_data_t timebase;
    mach_timebase_info(&timebase);
    unsigned __int128 diff_ns =
        (unsigned __int128)(message->deadline - current) * timebase.numer / timebase.denom;
    return (long long)(diff_ns / 1000000U);
}

static int is_deadline_imminent(const es_message_t *message) {
    long long remaining = deadline_remaining_ms(message);
    return remaining >= 0 && remaining < 50;
}

/* ---- Strict JSON verdict parsing (no substring matching) ----
 * The daemon reply must be exactly one flat JSON object. Rules:
 *  - "verdict" is required and must be "allow", "block", or "deny";
 *  - "mode", if present, must be "audit", "protection", or "strict";
 *  - "message_id", if an expected id is given, must be present and
 *    equal (a verdict for another request is not a verdict);
 *  - duplicate keys, nested objects/arrays, trailing garbage, and
 *    unterminated strings are malformed.
 * A verdict string buried inside another field therefore cannot
 * influence the result. Returns 1=block, 0=allow, -1=malformed.
 * Mirrors parse_daemon_verdict() in macos.rs (unit-tested there). */
typedef struct {
    const char *p;
} json_cursor_t;

static void json_skip_ws(json_cursor_t *c) {
    while (*c->p == ' ' || *c->p == '\t' || *c->p == '\n' || *c->p == '\r') c->p++;
}

/* Parse a JSON string into out (unescaping the simple escapes the
 * daemon can emit; \u is rejected — the daemon never sends it). */
static int json_parse_string(json_cursor_t *c, char *out, size_t out_size) {
    if (*c->p != '"') return -1;
    c->p++;
    size_t d = 0;
    for (;;) {
        unsigned char ch = (unsigned char)*c->p;
        if (ch == '\0') return -1;
        if (ch == '"') {
            c->p++;
            break;
        }
        if (ch < 32) return -1;
        if (ch == '\\') {
            c->p++;
            switch (*c->p) {
                case '"': ch = '"'; break;
                case '\\': ch = '\\'; break;
                case '/': ch = '/'; break;
                case 'b': ch = '\b'; break;
                case 'f': ch = '\f'; break;
                case 'n': ch = '\n'; break;
                case 'r': ch = '\r'; break;
                case 't': ch = '\t'; break;
                default: return -1;
            }
            c->p++;
        } else {
            c->p++;
        }
        if (d + 1 >= out_size) return -1;
        out[d++] = (char)ch;
    }
    out[d] = '\0';
    return 0;
}

/* Parse and discard a flat scalar value; if it is an unsigned integer,
 * store it in *uint_out (has_uint set). Strings go to str_out. */
static int json_parse_scalar(json_cursor_t *c, char *str_out, size_t str_size,
                             int *is_string, uint64_t *uint_out, int *has_uint) {
    *is_string = 0;
    *has_uint = 0;
    json_skip_ws(c);
    if (*c->p == '"') {
        *is_string = 1;
        return json_parse_string(c, str_out, str_size);
    }
    if (*c->p >= '0' && *c->p <= '9') {
        uint64_t value = 0;
        while (*c->p >= '0' && *c->p <= '9') {
            uint64_t digit = (uint64_t)(*c->p - '0');
            if (value > (UINT64_MAX - digit) / 10) return -1;
            value = value * 10 + digit;
            c->p++;
        }
        /* Fractions/exponents are not part of this protocol. */
        if (*c->p == '.' || *c->p == 'e' || *c->p == 'E') return -1;
        *uint_out = value;
        *has_uint = 1;
        return 0;
    }
    if (strncmp(c->p, "true", 4) == 0) { c->p += 4; return 0; }
    if (strncmp(c->p, "false", 5) == 0) { c->p += 5; return 0; }
    if (strncmp(c->p, "null", 4) == 0) { c->p += 4; return 0; }
    return -1;
}

static int parse_daemon_verdict(const char *frame, uint64_t expected_message_id,
                                int *mode_out, int *has_mode_out) {
    json_cursor_t c;
    c.p = frame;
    *has_mode_out = 0;
    int verdict = -1;
    int seen_verdict = 0, seen_mode = 0, seen_message_id = 0;
    uint64_t message_id = 0;

    json_skip_ws(&c);
    if (*c.p != '{') return -1;
    c.p++;
    json_skip_ws(&c);
    if (*c.p == '}') {
        c.p++;
    } else {
        for (;;) {
            char key[64];
            json_skip_ws(&c);
            if (json_parse_string(&c, key, sizeof(key)) != 0) return -1;
            json_skip_ws(&c);
            if (*c.p != ':') return -1;
            c.p++;
            char value_str[128];
            int is_string = 0, has_uint = 0;
            uint64_t value_uint = 0;
            if (json_parse_scalar(&c, value_str, sizeof(value_str),
                                  &is_string, &value_uint, &has_uint) != 0) {
                return -1;
            }
            if (strcmp(key, "verdict") == 0) {
                if (seen_verdict || !is_string) return -1;
                seen_verdict = 1;
                if (strcmp(value_str, "block") == 0 || strcmp(value_str, "deny") == 0) {
                    verdict = 1;
                } else if (strcmp(value_str, "allow") == 0) {
                    verdict = 0;
                } else {
                    return -1;
                }
            } else if (strcmp(key, "mode") == 0) {
                if (seen_mode || !is_string) return -1;
                seen_mode = 1;
                if (strcmp(value_str, "strict") == 0) {
                    *mode_out = MODE_STRICT;
                } else if (strcmp(value_str, "protection") == 0) {
                    *mode_out = MODE_PROTECTION;
                } else if (strcmp(value_str, "audit") == 0) {
                    *mode_out = MODE_AUDIT;
                } else {
                    return -1;
                }
                *has_mode_out = 1;
            } else if (strcmp(key, "message_id") == 0) {
                if (seen_message_id || !has_uint) return -1;
                seen_message_id = 1;
                message_id = value_uint;
            }
            /* Unknown keys with flat scalar values are ignored. */
            json_skip_ws(&c);
            if (*c.p == ',') {
                c.p++;
                continue;
            }
            if (*c.p == '}') {
                c.p++;
                break;
            }
            return -1;
        }
    }
    json_skip_ws(&c);
    if (*c.p != '\0') return -1; /* trailing garbage */
    if (!seen_verdict) return -1;
    if (expected_message_id != 0 &&
        (!seen_message_id || message_id != expected_message_id)) {
        return -1;
    }
    return verdict;
}

typedef struct {
    const char *path;
    pid_t pid;
    pid_t ppid;
    int is_exec;
    const char *cdhash;      /* hex, may be "" */
    const char *team_id;     /* may be "" */
    const char *signing_id;  /* may be "" */
    uint64_t message_id;
    long long deadline_remaining_ms; /* -1 = unknown */
} verdict_query_t;

/**
 * Query the daemon for a verdict. Returns 1=block, 0=allow,
 * -1=communication error / malformed response. Single attempt only:
 * the ES deadline does not allow reconnect backoff here.
 */
static int query_daemon_verdict(const verdict_query_t *query) {
    int sock = connect_daemon_socket_once();
    if (sock < 0) return -1;

    char escaped_path[2048];
    char escaped_cdhash[256];
    char escaped_team[256];
    char escaped_signing[512];
    json_escape(query->path, escaped_path, sizeof(escaped_path));
    json_escape(query->cdhash, escaped_cdhash, sizeof(escaped_cdhash));
    json_escape(query->team_id, escaped_team, sizeof(escaped_team));
    json_escape(query->signing_id, escaped_signing, sizeof(escaped_signing));

    char deadline_field[32];
    if (query->deadline_remaining_ms >= 0) {
        snprintf(deadline_field, sizeof(deadline_field), "%lld",
                 query->deadline_remaining_ms);
    } else {
        snprintf(deadline_field, sizeof(deadline_field), "null");
    }

    /* Daemon rejects frames over 4096 bytes; stay strictly inside. */
    char request_json[4096];
    int n = snprintf(request_json, sizeof(request_json),
             "{\"action\":\"eval_es\",\"path\":\"%s\",\"pid\":%d,\"ppid\":%d,"
             "\"is_exec\":%s,\"cdhash\":\"%s\",\"team_id\":\"%s\","
             "\"signing_id\":\"%s\",\"message_id\":%llu,"
             "\"deadline_remaining_ms\":%s}\n",
             escaped_path, query->pid, query->ppid,
             query->is_exec ? "true" : "false",
             escaped_cdhash, escaped_team, escaped_signing,
             (unsigned long long)query->message_id, deadline_field);
    if (n <= 0 || (size_t)n >= sizeof(request_json)) {
        close(sock);
        return -1;
    }
    if (write_all(sock, request_json, (size_t)n) != 0) {
        close(sock);
        return -1;
    }

    char response_buf[1024];
    size_t total_read = 0;
    while (total_read < sizeof(response_buf) - 1) {
        ssize_t r = read(sock, response_buf + total_read,
                         sizeof(response_buf) - 1 - total_read);
        if (r <= 0) break;
        total_read += (size_t)r;
        if (memchr(response_buf, '\n', total_read) != NULL) break;
    }
    close(sock);
    if (total_read == 0) return -1;
    response_buf[total_read] = '\0';

    int mode = MODE_PROTECTION;
    int has_mode = 0;
    int verdict = parse_daemon_verdict(response_buf, query->message_id,
                                       &mode, &has_mode);
    if (verdict < 0) {
        fprintf(stderr, "[KernLock ES] Malformed or mismatched daemon response\n");
        return -1;
    }
    if (has_mode) atomic_store(&g_current_mode, mode);
    return verdict;
}

static es_auth_result_t fallback_result(void) {
    return atomic_load(&g_current_mode) == MODE_STRICT
               ? ES_AUTH_RESULT_DENY
               : ES_AUTH_RESULT_ALLOW;
}

static void note_es_event(void) {
    atomic_store(&g_last_event_mono_secs, monotonic_secs());
    atomic_fetch_add(&g_event_count, 1);
}

/**
 * Handle ES_EVENT_TYPE_AUTH_EXEC
 */
static void handle_auth_exec(es_client_t *client, const es_message_t *message) {
    if (message == NULL || client == NULL) return;
    note_es_event();

    if (is_deadline_imminent(message)) {
        es_respond_auth_result(client, message, fallback_result(), false);
        return;
    }

    const es_process_t *target_process = message->event.exec.target;
    if (target_process == NULL || target_process->executable == NULL) {
        es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
        return;
    }

    /* Apple platform binaries are trusted and cached. */
    if (target_process->is_platform_binary) {
        es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, true);
        return;
    }

    char executable_path[PATH_MAX];
    extract_token_string(&target_process->executable->path,
                         executable_path, sizeof(executable_path));
    char cdhash[KERNLOCK_CDHASH_LEN * 2 + 1];
    extract_cdhash_hex(target_process, cdhash, sizeof(cdhash));
    char team_id[128];
    extract_token_string(&target_process->team_id, team_id, sizeof(team_id));
    char signing_id[256];
    extract_token_string(&target_process->signing_id, signing_id, sizeof(signing_id));

    if (atomic_load(&g_current_mode) == MODE_AUDIT) {
        es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
        return;
    }

    verdict_query_t query;
    query.path = executable_path;
    query.pid = audit_token_to_pid(target_process->audit_token);
    query.ppid = target_process->ppid;
    query.is_exec = 1;
    query.cdhash = cdhash;
    query.team_id = team_id;
    query.signing_id = signing_id;
    query.message_id = atomic_fetch_add(&g_next_message_id, 1);
    query.deadline_remaining_ms = deadline_remaining_ms(message);

    int verdict = query_daemon_verdict(&query);
    if (verdict == 1) {
        printf("[KernLock ES] BLOCKED execution: %s (PID: %d, PPID: %d)\n",
               executable_path, query.pid, query.ppid);
        es_respond_auth_result(client, message, ES_AUTH_RESULT_DENY, false);
    } else if (verdict == 0) {
        /* cache=false: a file modified after this allow must be
         * re-checked, not auto-allowed by ES caching. */
        es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
    } else {
        es_respond_auth_result(client, message, fallback_result(), false);
    }
}

/**
 * Handle ES_EVENT_TYPE_AUTH_OPEN
 */
static void handle_auth_open(es_client_t *client, const es_message_t *message) {
    if (message == NULL || client == NULL) return;
    note_es_event();

    if (is_deadline_imminent(message)) {
        es_respond_auth_result(client, message, fallback_result(), false);
        return;
    }

    if (message->process != NULL && message->process->is_platform_binary) {
        es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, true);
        return;
    }

    if (message->process == NULL) {
        /* No attributing process: never dereference it (previously a
         * NULL deref crashed the root ES client). */
        es_respond_auth_result(client, message, fallback_result(), false);
        return;
    }

    if (message->event.open.file == NULL) {
        es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
        return;
    }

    char file_path[PATH_MAX];
    extract_token_string(&message->event.open.file->path,
                         file_path, sizeof(file_path));
    char cdhash[KERNLOCK_CDHASH_LEN * 2 + 1];
    extract_cdhash_hex(message->process, cdhash, sizeof(cdhash));
    char team_id[128];
    extract_token_string(&message->process->team_id, team_id, sizeof(team_id));
    char signing_id[256];
    extract_token_string(&message->process->signing_id, signing_id, sizeof(signing_id));

    if (atomic_load(&g_current_mode) == MODE_AUDIT) {
        es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
        return;
    }

    verdict_query_t query;
    query.path = file_path;
    query.pid = audit_token_to_pid(message->process->audit_token);
    query.ppid = message->process->ppid;
    query.is_exec = 0;
    query.cdhash = cdhash;
    query.team_id = team_id;
    query.signing_id = signing_id;
    query.message_id = atomic_fetch_add(&g_next_message_id, 1);
    query.deadline_remaining_ms = deadline_remaining_ms(message);

    int verdict = query_daemon_verdict(&query);
    if (verdict == 1) {
        printf("[KernLock ES] BLOCKED file open: %s (PID: %d)\n",
               file_path, query.pid);
        es_respond_auth_result(client, message, ES_AUTH_RESULT_DENY, false);
    } else if (verdict == 0) {
        es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
    } else {
        es_respond_auth_result(client, message, fallback_result(), false);
    }
}

static void start_heartbeat_timer(void) {
    dispatch_queue_t queue =
        dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0);
    g_heartbeat_timer =
        dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, queue);
    if (g_heartbeat_timer != NULL) {
        dispatch_source_set_timer(g_heartbeat_timer,
                                  dispatch_time(DISPATCH_TIME_NOW, 0),
                                  5ULL * NSEC_PER_SEC,
                                  500ULL * NSEC_PER_MSEC);
        dispatch_source_set_event_handler(g_heartbeat_timer, ^{
            send_daemon_heartbeat();
        });
        dispatch_resume(g_heartbeat_timer);
    }
}

/* Clean shutdown on SIGTERM/SIGINT (launchd stops system extensions
 * with SIGTERM): unsubscribe, tell the daemon, delete the client.
 * Runs on the main queue via dispatch sources, so it cannot race the
 * ES handler block the way a raw signal handler could. */
static void shutdown_cleanly(const char *reason) {
    if (g_heartbeat_timer != NULL) {
        dispatch_source_cancel(g_heartbeat_timer);
        g_heartbeat_timer = NULL;
    }
    if (g_client != NULL) {
        if (atomic_load(&g_subscription_state) == SUBSCRIPTION_SUBSCRIBED) {
            es_unsubscribe(g_client, g_subscribed_events,
                           g_subscribed_event_count);
        }
        atomic_store(&g_subscription_state, SUBSCRIPTION_UNSUBSCRIBED);
        /* Single attempt: do not delay shutdown on reconnect backoff. */
        send_daemon_status("failed", reason, 1);
        es_delete_client(g_client);
        g_client = NULL;
    } else {
        atomic_store(&g_subscription_state, SUBSCRIPTION_UNSUBSCRIBED);
        send_daemon_status("failed", reason, 1);
    }
    exit(0);
}

static dispatch_source_t install_signal_source(int sig, const char *reason) {
    signal(sig, SIG_IGN);
    dispatch_source_t source = dispatch_source_create(
        DISPATCH_SOURCE_TYPE_SIGNAL, (uintptr_t)sig, 0, dispatch_get_main_queue());
    if (source != NULL) {
        dispatch_source_set_event_handler(source, ^{
            shutdown_cleanly(reason);
        });
        dispatch_resume(source);
    }
    return source;
}

int main(int argc, const char *argv[]) {
    (void)argc;
    (void)argv;
    signal(SIGPIPE, SIG_IGN);
    printf("[KernLock ES] Initializing Apple EndpointSecurity client...\n");

    g_sigterm_source = install_signal_source(SIGTERM, "shutdown_sigterm");
    g_sigint_source = install_signal_source(SIGINT, "shutdown_sigint");

    /* Announce startup so the daemon shows Degraded/starting instead
     * of NotInstalled while es_new_client runs. Best-effort: the
     * daemon may not be listening yet. */
    send_daemon_status("degraded", "starting", 3);

    es_new_client_result_t result = es_new_client(&g_client, ^(es_client_t *client, const es_message_t *message) {
        switch (message->event_type) {
            case ES_EVENT_TYPE_AUTH_EXEC:
                handle_auth_exec(client, message);
                break;
            case ES_EVENT_TYPE_AUTH_OPEN:
                handle_auth_open(client, message);
                break;
            default:
                break;
        }
    });

    if (result != ES_NEW_CLIENT_RESULT_SUCCESS) {
        atomic_store(&g_subscription_state, SUBSCRIPTION_FAILED);
        const char *status = "failed";
        char error[128];
        snprintf(error, sizeof(error), "es_new_client_failed_%d", (int)result);
        if (result == ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED) {
            fprintf(stderr, "[KernLock ES] Lacks Full Disk Access or System Extension authorization.\n");
            status = "not_permitted";
        } else if (result == ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED) {
            fprintf(stderr, "[KernLock ES] Lacks 'com.apple.developer.endpoint-security.client' entitlement.\n");
            status = "not_entitled";
        } else if (result == ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED) {
            fprintf(stderr, "[KernLock ES] Must be run as root (superuser).\n");
            status = "not_permitted";
        } else if (result == ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS) {
            fprintf(stderr, "[KernLock ES] Too many EndpointSecurity clients.\n");
        }
        /* Report before exiting so the daemon distinguishes the cause
         * instead of staying NotInstalled/Degraded forever. */
        send_daemon_status(status, error, 3);
        return 1;
    }

    if (es_subscribe(g_client, g_subscribed_events, g_subscribed_event_count)
            != ES_RETURN_SUCCESS) {
        atomic_store(&g_subscription_state, SUBSCRIPTION_FAILED);
        fprintf(stderr, "[KernLock ES] Failed to subscribe to ES events.\n");
        send_daemon_status("failed", "es_subscribe_failed", 3);
        es_delete_client(g_client);
        g_client = NULL;
        return 1;
    }
    atomic_store(&g_subscription_state, SUBSCRIPTION_SUBSCRIBED);

    printf("[KernLock ES] Subscribed to AUTH_EXEC/AUTH_OPEN; heartbeat active.\n");
    start_heartbeat_timer();
    dispatch_main();
    return 0;
}
