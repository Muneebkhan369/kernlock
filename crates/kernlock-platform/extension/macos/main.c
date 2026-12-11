/**
 * KernLock Security - Apple EndpointSecurity (ESF) System Extension Client
 * Implementation: es_new_client subscription, AUTH_EXEC and AUTH_OPEN callback handling,
 * length-safe token parsing, deadline enforcement, and IPC verdict dispatch.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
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

/* Connect to the daemon socket, trying the primary path, then
 * $KERNLOCK_SOCKET_PATH, then the per-user data-dir fallback.
 * The daemon falls back to <data_dir>/kernlock.sock when it cannot
 * create /var/run/kernlock (non-root); without this, extension and
 * daemon could listen/connect on different paths with no error. */
static int connect_daemon_socket(void) {
    int sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sock < 0) return -1;
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 250000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));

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
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        strncpy(addr.sun_path, paths[i], sizeof(addr.sun_path) - 1);
        if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) == 0) return sock;
    }
    close(sock);
    return -1;
}

/* Best-effort status report to the daemon (e.g. ES client creation
 * failure). The daemon maps status to NotEntitled/NotPermitted/Failed
 * instead of staying NotInstalled forever. */
static void send_daemon_status(const char *status) {
    int sock = connect_daemon_socket();
    if (sock < 0) return;
    char msg[256];
    snprintf(msg, sizeof(msg),
             "{\"action\":\"heartbeat\",\"client\":\"endpoint_security\",\"pid\":%d,\"status\":\"%s\"}\n",
             getpid(), status);
    ssize_t w = write(sock, msg, strlen(msg));
    (void)w;
    close(sock);
}

// Operational mode (can be updated via daemon IPC)
typedef enum {
    MODE_AUDIT = 0,
    MODE_PROTECTION = 1,
    MODE_STRICT = 2
} kernlock_mode_t;

static es_client_t *g_client = NULL;
static kernlock_mode_t g_current_mode = MODE_PROTECTION;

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

/**
 * Query KernLock user-mode daemon via Unix Domain Socket for verdict.
 * Returns:
 *   1 = Block / Deny
 *   0 = Allow
 *  -1 = Communication error / Daemon unreachable
 */
static int query_daemon_verdict(const char *path, pid_t pid, pid_t ppid, int is_exec) {
    int sock = connect_daemon_socket();
    if (sock < 0) {
        return -1;
    }

    // Escape path safely into JSON string
    char escaped_path[1024];
    json_escape(path, escaped_path, sizeof(escaped_path));

    // Format bounded query JSON (max 2048 bytes)
    char request_json[2048];
    snprintf(request_json, sizeof(request_json),
             "{\"action\":\"eval_es\",\"path\":\"%s\",\"pid\":%d,\"ppid\":%d,\"is_exec\":%s}\n",
             escaped_path, pid, ppid, is_exec ? "true" : "false");

    // Write full request with retry
    size_t total_written = 0;
    size_t req_len = strlen(request_json);
    while (total_written < req_len) {
        ssize_t w = write(sock, request_json + total_written, req_len - total_written);
        if (w <= 0) {
            close(sock);
            return -1;
        }
        total_written += (size_t)w;
    }

    // Read full response up to newline or EOF
    char response_buf[512];
    size_t total_read = 0;
    while (total_read < sizeof(response_buf) - 1) {
        ssize_t r = read(sock, response_buf + total_read, sizeof(response_buf) - 1 - total_read);
        if (r <= 0) {
            break;
        }
        total_read += (size_t)r;
        if (memchr(response_buf, '\n', total_read) != NULL) {
            break;
        }
    }
    close(sock);

    if (total_read == 0) {
        return -1;
    }

    response_buf[total_read] = '\0';

    // Synchronize current mode with daemon response
    if (strstr(response_buf, "\"mode\":\"strict\"") != NULL) {
        g_current_mode = MODE_STRICT;
    } else if (strstr(response_buf, "\"mode\":\"protection\"") != NULL) {
        g_current_mode = MODE_PROTECTION;
    } else if (strstr(response_buf, "\"mode\":\"audit\"") != NULL) {
        g_current_mode = MODE_AUDIT;
    }

    // Validate response payload: never treat malformed or unknown responses as clean
    int has_block = (strstr(response_buf, "\"verdict\":\"block\"") != NULL ||
                     strstr(response_buf, "\"verdict\":\"deny\"") != NULL);
    int has_allow = (strstr(response_buf, "\"verdict\":\"allow\"") != NULL);

    if (has_block) {
        return 1;
    } else if (has_allow) {
        return 0;
    } else {
        // Unknown, truncated or malformed response: treat as communication error
        fprintf(stderr, "[KernLock ES] Malformed or unrecognized daemon response: %s\n", response_buf);
        return -1;
    }
}

/**
 * Check if the deadline for this message is imminent.
 * Returns true if less than 50ms remains before message->deadline.
 */
static int is_deadline_imminent(const es_message_t *message) {
    if (message == NULL || message->deadline == 0) {
        return 0;
    }

    uint64_t current = mach_absolute_time();
    mach_timebase_info_data_t timebase;
    mach_timebase_info(&timebase);

    // Convert nanoseconds margin (50ms = 50,000,000 ns) to Mach absolute time units
    uint64_t margin_mach = (50000000ULL * timebase.denom) / timebase.numer;

    if (current + margin_mach >= message->deadline) {
        return 1;
    }
    return 0;
}

/**
 * Send periodic heartbeat to user-mode daemon to confirm native client health.
 */
static void send_daemon_heartbeat(void) {
    int sock = connect_daemon_socket();
    if (sock < 0) return;

    char heartbeat_json[256];
    snprintf(heartbeat_json, sizeof(heartbeat_json),
             "{\"action\":\"heartbeat\",\"client\":\"endpoint_security\",\"pid\":%d,\"status\":\"active\"}\n",
             getpid());

    ssize_t w = write(sock, heartbeat_json, strlen(heartbeat_json));
    (void)w;
    char resp[128];
    ssize_t r = read(sock, resp, sizeof(resp) - 1);
    (void)r;
    close(sock);
}

static void start_heartbeat_timer(void) {
    dispatch_queue_t queue = dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0);
    dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, queue);
    if (timer != NULL) {
        // Fire immediately, then every 5 seconds
        dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 0), 5ULL * NSEC_PER_SEC, 500ULL * NSEC_PER_MSEC);
        dispatch_source_set_event_handler(timer, ^{
            send_daemon_heartbeat();
        });
        dispatch_resume(timer);
    }
}

/**
 * Handle ES_EVENT_TYPE_AUTH_EXEC
 */
static void handle_auth_exec(es_client_t *client, const es_message_t *message) {
    if (message == NULL || client == NULL) return;

    // Check deadline expiration
    if (is_deadline_imminent(message)) {
        // Protection mode fails open, Strict mode fails closed
        es_auth_result_t fallback = (g_current_mode == MODE_STRICT) ? ES_AUTH_RESULT_DENY : ES_AUTH_RESULT_ALLOW;
        es_respond_auth_result(client, message, fallback, false);
        return;
    }

    const es_process_t *target_process = message->event.exec.target;
    if (target_process == NULL || target_process->executable == NULL) {
        es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
        return;
    }

    // Apple platform binaries are trusted and cached
    if (target_process->is_platform_binary) {
        es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, true);
        return;
    }

    char executable_path[PATH_MAX];
    extract_token_string(&target_process->executable->path, executable_path, sizeof(executable_path));

    pid_t pid = audit_token_to_pid(target_process->audit_token);
    pid_t ppid = target_process->ppid;

    if (g_current_mode == MODE_AUDIT) {
        // In Audit mode, observe and allow
        es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
        return;
    }

    int verdict = query_daemon_verdict(executable_path, pid, ppid, 1);

    if (verdict == 1) {
        // Block execution attempt
        printf("[KernLock ES] BLOCKED execution: %s (PID: %d, PPID: %d)\n", executable_path, pid, ppid);
        es_respond_auth_result(client, message, ES_AUTH_RESULT_DENY, false);
    } else if (verdict == 0) {
        // Clean binary verified. cache=false: a file modified after this
        // allow must be re-checked, not auto-allowed by ES caching.
        es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
    } else {
        // Daemon unreachable / timeout fallback
        es_auth_result_t fallback = (g_current_mode == MODE_STRICT) ? ES_AUTH_RESULT_DENY : ES_AUTH_RESULT_ALLOW;
        es_respond_auth_result(client, message, fallback, false);
    }
}

/**
 * Handle ES_EVENT_TYPE_AUTH_OPEN
 */
static void handle_auth_open(es_client_t *client, const es_message_t *message) {
    if (message == NULL || client == NULL) return;

    if (is_deadline_imminent(message)) {
        es_auth_result_t fallback = (g_current_mode == MODE_STRICT) ? ES_AUTH_RESULT_DENY : ES_AUTH_RESULT_ALLOW;
        es_respond_auth_result(client, message, fallback, false);
        return;
    }

    if (message->process != NULL && message->process->is_platform_binary) {
        es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, true);
        return;
    }

    if (message->process == NULL) {
        // No attributing process: cannot validate the opener. Never
        // dereference message->process below (previously a NULL deref
        // crashed the root ES client). Fail closed in Strict mode.
        es_auth_result_t fallback = (g_current_mode == MODE_STRICT) ? ES_AUTH_RESULT_DENY : ES_AUTH_RESULT_ALLOW;
        es_respond_auth_result(client, message, fallback, false);
        return;
    }

    if (message->event.open.file == NULL) {
        es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
        return;
    }

    char file_path[PATH_MAX];
    extract_token_string(&message->event.open.file->path, file_path, sizeof(file_path));

    pid_t pid = audit_token_to_pid(message->process->audit_token);
    pid_t ppid = message->process->ppid;

    if (g_current_mode == MODE_AUDIT) {
        es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
        return;
    }

    int verdict = query_daemon_verdict(file_path, pid, ppid, 0);

    if (verdict == 1) {
        printf("[KernLock ES] BLOCKED file open: %s (PID: %d)\n", file_path, pid);
        es_respond_auth_result(client, message, ES_AUTH_RESULT_DENY, false);
    } else if (verdict == 0) {
        // cache=false: re-check on every open; a cached allow would
        // survive a file modification after this check.
        es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
    } else {
        // Daemon unreachable or malformed response -> policy fallback
        es_auth_result_t fallback = (g_current_mode == MODE_STRICT) ? ES_AUTH_RESULT_DENY : ES_AUTH_RESULT_ALLOW;
        es_respond_auth_result(client, message, fallback, false);
    }
}

int main(int argc, const char * argv[]) {
    (void)argc;
    (void)argv;
    printf("[KernLock ES] Initializing Apple EndpointSecurity client...\n");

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
        fprintf(stderr, "[KernLock ES] Failed to create EndpointSecurity client (Error code: %d)\n", result);
        const char *status = "failed";
        if (result == ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED) {
            fprintf(stderr, "[KernLock ES] Error: Application lacks Full Disk Access or System Extension authorization.\n");
            status = "not_permitted";
        } else if (result == ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED) {
            fprintf(stderr, "[KernLock ES] Error: Application lacks 'com.apple.developer.endpoint-security.client' entitlement.\n");
            status = "not_entitled";
        } else if (result == ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED) {
            fprintf(stderr, "[KernLock ES] Error: Must be run as root (superuser).\n");
            status = "not_permitted";
        }
        // Report to the daemon before exiting so it does not stay
        // NotInstalled forever and can distinguish the failure cause.
        send_daemon_status(status);
        return 1;
    }

    // Subscribe to pre-execution and pre-open authorization events
    es_event_type_t events[] = {
        ES_EVENT_TYPE_AUTH_EXEC,
        ES_EVENT_TYPE_AUTH_OPEN
    };

    if (es_subscribe(g_client, events, sizeof(events) / sizeof(events[0])) != ES_RETURN_SUCCESS) {
        fprintf(stderr, "[KernLock ES] Failed to subscribe to ES events.\n");
        send_daemon_status("failed");
        es_delete_client(g_client);
        return 1;
    }

    printf("[KernLock ES] Client active and monitoring execution and file open authorization events.\n");
    start_heartbeat_timer();
    dispatch_main();
    return 0;
}
