/*
 * Q-Veil Whisper — Native Linux Desktop Shell (GTK3 + WebKit2GTK)
 *
 * Picks an ephemeral free loopback port, generates a 256-bit random auth token
 * from /dev/urandom, spawns `qveil-whisper -no-open -listen 127.0.0.1:<port>`
 * with QVEIL_WHISPER_TOKEN=<token>, polls until listening, loads
 * `http://127.0.0.1:<port>/?token=<token>` in a native GTK3/WebKit2GTK window,
 * handles microphone permission (localhost-only), attachment downloads into
 * ~/Downloads without overwriting, and external link routing via xdg-open /
 * gtk_show_uri_on_window. Terminates the child daemon cleanly on exit.
 *
 * Build:
 *   cc -O2 -Wall -Wextra -o qveil-whisper-gtk qveil-whisper-gtk.c \
 *     $(pkg-config --cflags --libs gtk+-3.0 webkit2gtk-4.1)
 *   (or webkit2gtk-4.0 on older Debian/Ubuntu)
 */

#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <sys/prctl.h>
#endif

#include <glib-unix.h>
#include <gtk/gtk.h>
#include <webkit2/webkit2.h>

#define WHISPER_HOST        "127.0.0.1"
#define WHISPER_DEFAULT_PORT 9098
#define WINDOW_TITLE        "Q-Veil Whisper"
#define WINDOW_WIDTH        1120
#define WINDOW_HEIGHT       760
#define POLL_INTERVAL_MS    60
#define POLL_MAX_ATTEMPTS   200 /* 12 seconds */
#define TOKEN_BYTES         32

static pid_t g_child_pid = -1;
static volatile sig_atomic_t g_terminating = 0;
static GtkWidget *g_window = NULL;
static uint16_t g_listen_port = WHISPER_DEFAULT_PORT;
static char g_listen_addr[32] = "127.0.0.1:9098";
static char g_whisper_token[TOKEN_BYTES * 2 + 1];
static char g_bootstrap_url[192];

typedef struct {
    WebKitWebView *web_view;
    int attempts;
} PollState;

static void sleep_ms(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
        /* retry remaining time */
    }
}

static bool ascii_contains_ci(const char *haystack, const char *needle) {
    if (haystack == NULL || needle == NULL || needle[0] == '\0') {
        return false;
    }
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p != '\0'; p++) {
        size_t i = 0;
        while (i < nlen && p[i] != '\0' &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) {
            return true;
        }
    }
    return false;
}

static uint16_t find_free_loopback_port(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return WHISPER_DEFAULT_PORT;
    }

    int reuse = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(0);
    if (inet_pton(AF_INET, WHISPER_HOST, &addr.sin_addr) != 1) {
        close(fd);
        return WHISPER_DEFAULT_PORT;
    }

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return WHISPER_DEFAULT_PORT;
    }

    struct sockaddr_in bound;
    socklen_t len = sizeof(bound);
    memset(&bound, 0, sizeof(bound));
    if (getsockname(fd, (struct sockaddr *)&bound, &len) != 0) {
        close(fd);
        return WHISPER_DEFAULT_PORT;
    }

    uint16_t port = ntohs(bound.sin_port);
    close(fd);
    return port != 0 ? port : WHISPER_DEFAULT_PORT;
}

static bool generate_hex_token(char *out_hex, size_t byte_len) {
    unsigned char buf[TOKEN_BYTES];
    if (byte_len > sizeof(buf)) {
        return false;
    }

    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        return false;
    }

    size_t got = 0;
    while (got < byte_len) {
        ssize_t n = read(fd, buf + got, byte_len - got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return false;
        }
        if (n == 0) {
            close(fd);
            return false;
        }
        got += (size_t)n;
    }
    close(fd);

    static const char hex_chars[] = "0123456789abcdef";
    for (size_t i = 0; i < byte_len; i++) {
        out_hex[i * 2] = hex_chars[(buf[i] >> 4) & 0x0f];
        out_hex[i * 2 + 1] = hex_chars[buf[i] & 0x0f];
    }
    out_hex[byte_len * 2] = '\0';
    return true;
}

static bool has_origin_prefix(const char *uri, const char *prefix) {
    size_t len = strlen(prefix);
    if (strncmp(uri, prefix, len) != 0) {
        return false;
    }
    char next = uri[len];
    return next == '\0' || next == '/' || next == '?' || next == '#';
}

static bool is_local_whisper_uri(const char *uri) {
    if (uri == NULL || uri[0] == '\0') {
        return false;
    }
    if (strncmp(uri, "about:", 6) == 0 ||
        strncmp(uri, "data:", 5) == 0 ||
        strncmp(uri, "blob:", 5) == 0) {
        return true;
    }

    char p1[64], p2[64], p3[64];
    snprintf(p1, sizeof(p1), "http://127.0.0.1:%u", (unsigned)g_listen_port);
    snprintf(p2, sizeof(p2), "http://localhost:%u", (unsigned)g_listen_port);
    snprintf(p3, sizeof(p3), "http://[::1]:%u", (unsigned)g_listen_port);
    return has_origin_prefix(uri, p1) ||
           has_origin_prefix(uri, p2) ||
           has_origin_prefix(uri, p3);
}

static void open_external_url(const char *uri) {
    if (uri == NULL) {
        return;
    }
    if (strncmp(uri, "https://", 8) != 0 &&
        strncmp(uri, "http://", 7) != 0 &&
        strncmp(uri, "mailto:", 7) != 0) {
        return;
    }

    GError *err = NULL;
    GtkWindow *parent = g_window != NULL ? GTK_WINDOW(g_window) : NULL;
    if (gtk_show_uri_on_window(parent, uri, GDK_CURRENT_TIME, &err)) {
        return;
    }
    if (err != NULL) {
        g_error_free(err);
    }

    gchar *argv[] = { (gchar *)"xdg-open", (gchar *)uri, NULL };
    g_spawn_async(NULL, argv, NULL, G_SPAWN_SEARCH_PATH, NULL, NULL, NULL, NULL);
}

static bool is_server_ready(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return false;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(g_listen_port);
    if (inet_pton(AF_INET, WHISPER_HOST, &addr.sin_addr) != 1) {
        close(fd);
        return false;
    }

    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 100000; /* 100ms */
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    close(fd);
    return rc == 0;
}

static void stop_daemon(void) {
    if (g_child_pid <= 0) {
        return;
    }

    pid_t pid = g_child_pid;
    g_child_pid = -1;

    int status = 0;
    if (waitpid(pid, &status, WNOHANG) == pid) {
        return;
    }

    kill(pid, SIGTERM);
    for (int i = 0; i < 30; i++) {
        if (waitpid(pid, &status, WNOHANG) == pid) {
            return;
        }
        sleep_ms(50);
    }

    kill(pid, SIGKILL);
    waitpid(pid, &status, 0);
}

static gboolean on_unix_signal(gpointer user_data) {
    (void)user_data;
    g_terminating = 1;
    stop_daemon();
    gtk_main_quit();
    return G_SOURCE_REMOVE;
}

static const char *resolve_whisper_bin(void) {
    const char *env_bin = getenv("QVEIL_WHISPER_BIN");
    if (env_bin != NULL && env_bin[0] != '\0' && access(env_bin, X_OK) == 0) {
        return env_bin;
    }
    if (access("/usr/local/bin/qveil-whisper", X_OK) == 0) {
        return "/usr/local/bin/qveil-whisper";
    }
    if (access("/usr/bin/qveil-whisper", X_OK) == 0) {
        return "/usr/bin/qveil-whisper";
    }
    return "qveil-whisper";
}

static bool spawn_daemon(void) {
    const char *bin = resolve_whisper_bin();
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return false;
    }

    if (pid == 0) {
#ifdef __linux__
        prctl(PR_SET_PDEATHSIG, SIGTERM);
#endif
        if (g_whisper_token[0] != '\0') {
            setenv("QVEIL_WHISPER_TOKEN", g_whisper_token, 1);
        }
        char *argv[] = {
            (char *)bin,
            "-no-open",
            "-listen",
            g_listen_addr,
            NULL
        };
        execvp(bin, argv);
        fprintf(stderr, "qveil-whisper-gtk: failed to exec %s: %s\n", bin, strerror(errno));
        _exit(127);
    }

    g_child_pid = pid;
    return true;
}

static void show_error_page(WebKitWebView *web_view, const char *detail) {
    gchar *escaped = g_markup_escape_text(detail != NULL ? detail : "", -1);
    char html[1536];
    snprintf(
        html,
        sizeof(html),
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<style>body{margin:0;height:100vh;display:flex;align-items:center;"
        "justify-content:center;background:#0b0f17;color:#e5edf7;"
        "font-family:system-ui,-apple-system,sans-serif;}"
        ".card{max-width:460px;padding:28px;border-radius:14px;"
        "background:#131a27;border:1px solid #263248;}"
        "h1{margin:0 0 10px;font-size:18px;color:#f87171;}"
        "p{margin:0;font-size:14px;line-height:1.5;color:#cbd5e1;}</style></head>"
        "<body><div class='card'><h1>Q-Veil Whisper failed to start</h1>"
        "<p>%s</p></div></body></html>",
        escaped
    );
    g_free(escaped);
    webkit_web_view_load_html(web_view, html, NULL);
}

static gboolean on_permission_request(
    WebKitWebView *web_view,
    WebKitPermissionRequest *request,
    gpointer user_data
) {
    (void)user_data;
    if (WEBKIT_IS_USER_MEDIA_PERMISSION_REQUEST(request)) {
        const gchar *uri = webkit_web_view_get_uri(web_view);
        WebKitUserMediaPermissionRequest *um = WEBKIT_USER_MEDIA_PERMISSION_REQUEST(request);
        bool local_origin = is_local_whisper_uri(uri);
        bool media_capture = webkit_user_media_permission_is_for_audio_device(um) ||
                             webkit_user_media_permission_is_for_video_device(um);
        if (local_origin && media_capture) {
            webkit_permission_request_allow(request);
            return TRUE;
        }
    }
    webkit_permission_request_deny(request);
    return TRUE;
}

static void sanitize_notify_text(const char *src, char *dst, size_t dst_size, const char *fallback) {
    if (dst == NULL || dst_size == 0) {
        return;
    }
    const char *in = (src != NULL && src[0] != '\0') ? src : fallback;
    if (in == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t out_idx = 0;
    for (size_t i = 0; in[i] != '\0' && out_idx + 1 < dst_size; i++) {
        unsigned char ch = (unsigned char)in[i];
        if (ch < 0x20 || ch == 0x7f) {
            dst[out_idx++] = ' ';
        } else {
            dst[out_idx++] = (char)ch;
        }
    }
    dst[out_idx] = '\0';
    if (out_idx == 0 && fallback != NULL) {
        snprintf(dst, dst_size, "%s", fallback);
    }
}

static void dispatch_linux_notification(const char *title, const char *body, bool is_call) {
    char safe_title[129];
    char safe_body[257];
    sanitize_notify_text(title, safe_title, sizeof(safe_title), "Q-Veil Whisper");
    sanitize_notify_text(
        body,
        safe_body,
        sizeof(safe_body),
        is_call ? "Incoming encrypted Whisper call" : "New encrypted Whisper message"
    );

    gchar *argv[] = {
        (gchar *)"notify-send",
        (gchar *)"--app-name=Q-Veil Whisper",
        (gchar *)"--urgency",
        (gchar *)(is_call ? "critical" : "normal"),
        (gchar *)"--",
        (gchar *)safe_title,
        (gchar *)safe_body,
        NULL
    };
    g_spawn_async(NULL, argv, NULL, G_SPAWN_SEARCH_PATH, NULL, NULL, NULL, NULL);
}

static void on_whisper_notify_message(
    WebKitUserContentManager *manager,
    WebKitJavascriptResult *js_result,
    gpointer user_data
) {
    (void)manager;
    (void)user_data;
    if (js_result == NULL) {
        return;
    }

    gchar *title_str = NULL;
    gchar *body_str = NULL;
    bool is_call = false;

    JSCValue *val = webkit_javascript_result_get_js_value(js_result);
    if (val != NULL && jsc_value_is_object(val)) {
        JSCValue *v_title = jsc_value_object_get_property(val, "title");
        if (v_title != NULL) {
            if (jsc_value_is_string(v_title)) {
                title_str = jsc_value_to_string(v_title);
            }
            g_object_unref(v_title);
        }
        JSCValue *v_body = jsc_value_object_get_property(val, "body");
        if (v_body != NULL) {
            if (jsc_value_is_string(v_body)) {
                body_str = jsc_value_to_string(v_body);
            }
            g_object_unref(v_body);
        }
        JSCValue *v_call = jsc_value_object_get_property(val, "isCall");
        if (v_call != NULL) {
            if (jsc_value_is_boolean(v_call)) {
                is_call = jsc_value_to_boolean(v_call) ? true : false;
            }
            g_object_unref(v_call);
        }
    }

    bool window_inactive = (g_window == NULL) || !gtk_window_is_active(GTK_WINDOW(g_window));
    if (window_inactive || is_call) {
        if (g_window != NULL && window_inactive) {
            gtk_window_set_urgency_hint(GTK_WINDOW(g_window), TRUE);
        }
        dispatch_linux_notification(title_str, body_str, is_call);
    }

    g_free(title_str);
    g_free(body_str);
}

static gboolean on_window_focus_in(GtkWidget *widget, GdkEventFocus *event, gpointer user_data) {
    (void)event;
    (void)user_data;
    if (widget != NULL) {
        gtk_window_set_urgency_hint(GTK_WINDOW(widget), FALSE);
    }
    return FALSE;
}

static gchar *sanitize_filename(const gchar *suggested) {
    if (suggested == NULL || suggested[0] == '\0') {
        return g_strdup("whisper-attachment");
    }
    gchar *base = g_path_get_basename(suggested);
    if (base == NULL || base[0] == '\0' || strcmp(base, ".") == 0 ||
        strcmp(base, "..") == 0 || base[0] == '.') {
        g_free(base);
        return g_strdup("whisper-attachment");
    }
    for (gchar *p = base; *p != '\0'; p++) {
        if (*p == '/' || *p == '\\' || (unsigned char)*p < 0x20) {
            *p = '_';
        }
    }
    return base;
}

static gboolean on_download_decide_destination(
    WebKitDownload *download,
    const gchar *suggested_filename,
    gpointer user_data
) {
    (void)user_data;
    const gchar *xdg_dl = g_get_user_special_dir(G_USER_DIRECTORY_DOWNLOAD);
    gchar *dl_dir = NULL;
    if (xdg_dl != NULL && xdg_dl[0] != '\0') {
        dl_dir = g_strdup(xdg_dl);
    } else {
        dl_dir = g_build_filename(g_get_home_dir(), "Downloads", NULL);
    }
    g_mkdir_with_parents(dl_dir, 0755);

    gchar *clean_name = sanitize_filename(suggested_filename);
    gchar *dest_path = g_build_filename(dl_dir, clean_name, NULL);

    if (g_file_test(dest_path, G_FILE_TEST_EXISTS)) {
        const gchar *dot = strrchr(clean_name, '.');
        gchar *stem = NULL;
        const gchar *ext = "";
        if (dot != NULL && dot != clean_name) {
            stem = g_strndup(clean_name, (gsize)(dot - clean_name));
            ext = dot;
        } else {
            stem = g_strdup(clean_name);
        }

        for (int i = 1; i <= 9999; i++) {
            gchar *candidate_name = g_strdup_printf("%s (%d)%s", stem, i, ext);
            gchar *candidate_path = g_build_filename(dl_dir, candidate_name, NULL);
            g_free(candidate_name);
            if (!g_file_test(candidate_path, G_FILE_TEST_EXISTS)) {
                g_free(dest_path);
                dest_path = candidate_path;
                break;
            }
            g_free(candidate_path);
        }
        g_free(stem);
    }

    webkit_download_set_allow_overwrite(download, FALSE);
    gchar *dest_uri = g_filename_to_uri(dest_path, NULL, NULL);
    if (dest_uri != NULL) {
        webkit_download_set_destination(download, dest_uri);
        g_free(dest_uri);
    }

    g_free(dest_path);
    g_free(clean_name);
    g_free(dl_dir);
    return TRUE;
}

static void on_download_started(
    WebKitWebContext *context,
    WebKitDownload *download,
    gpointer user_data
) {
    (void)context;
    (void)user_data;
    g_signal_connect(download, "decide-destination", G_CALLBACK(on_download_decide_destination), NULL);
}

static gboolean on_decide_policy(
    WebKitWebView *web_view,
    WebKitPolicyDecision *decision,
    WebKitPolicyDecisionType decision_type,
    gpointer user_data
) {
    (void)user_data;

    switch (decision_type) {
    case WEBKIT_POLICY_DECISION_TYPE_NAVIGATION_ACTION:
    case WEBKIT_POLICY_DECISION_TYPE_NEW_WINDOW_ACTION: {
        WebKitNavigationPolicyDecision *nav_dec = WEBKIT_NAVIGATION_POLICY_DECISION(decision);
        WebKitNavigationAction *action = webkit_navigation_policy_decision_get_navigation_action(nav_dec);
        WebKitURIRequest *req = webkit_navigation_action_get_request(action);
        const gchar *uri = req != NULL ? webkit_uri_request_get_uri(req) : NULL;

        if (uri != NULL && !is_local_whisper_uri(uri)) {
            open_external_url(uri);
            webkit_policy_decision_ignore(decision);
            return TRUE;
        }
        if (decision_type == WEBKIT_POLICY_DECISION_TYPE_NEW_WINDOW_ACTION && uri != NULL) {
            webkit_web_view_load_uri(web_view, uri);
            webkit_policy_decision_ignore(decision);
            return TRUE;
        }
        return FALSE;
    }

    case WEBKIT_POLICY_DECISION_TYPE_RESPONSE: {
        WebKitResponsePolicyDecision *resp_dec = WEBKIT_RESPONSE_POLICY_DECISION(decision);
        WebKitURIResponse *resp = webkit_response_policy_decision_get_response(resp_dec);
        bool is_attachment = false;
        if (resp != NULL) {
            SoupMessageHeaders *hdrs = webkit_uri_response_get_http_headers(resp);
            if (hdrs != NULL) {
                const char *disp = soup_message_headers_get_one(hdrs, "Content-Disposition");
                if (disp != NULL && ascii_contains_ci(disp, "attachment")) {
                    is_attachment = true;
                }
            }
        }
        if (is_attachment || !webkit_response_policy_decision_is_mime_type_supported(resp_dec)) {
            webkit_policy_decision_download(decision);
            return TRUE;
        }
        return FALSE;
    }

    default:
        return FALSE;
    }
}

static gboolean poll_server_ready(gpointer user_data) {
    PollState *state = (PollState *)user_data;

    if (g_terminating) {
        g_free(state);
        return G_SOURCE_REMOVE;
    }

    if (is_server_ready()) {
        webkit_web_view_load_uri(state->web_view, g_bootstrap_url);
        g_free(state);
        return G_SOURCE_REMOVE;
    }

    if (g_child_pid > 0) {
        int status = 0;
        pid_t rc = waitpid(g_child_pid, &status, WNOHANG);
        if (rc == g_child_pid) {
            g_child_pid = -1;
            char msg[256];
            snprintf(
                msg,
                sizeof(msg),
                "The local qveil-whisper daemon exited before listening on %s.",
                g_listen_addr
            );
            show_error_page(state->web_view, msg);
            g_free(state);
            return G_SOURCE_REMOVE;
        }
    }

    state->attempts++;
    if (state->attempts >= POLL_MAX_ATTEMPTS) {
        char msg[256];
        snprintf(
            msg,
            sizeof(msg),
            "Timed out waiting for qveil-whisper on http://%s.",
            g_listen_addr
        );
        show_error_page(state->web_view, msg);
        g_free(state);
        return G_SOURCE_REMOVE;
    }

    return G_SOURCE_CONTINUE;
}

static void on_window_destroy(GtkWidget *widget, gpointer user_data) {
    (void)widget;
    (void)user_data;
    g_terminating = 1;
    stop_daemon();
    gtk_main_quit();
}

int main(int argc, char **argv) {
    gtk_init(&argc, &argv);

    atexit(stop_daemon);

    g_unix_signal_add(SIGINT, on_unix_signal, NULL);
    g_unix_signal_add(SIGTERM, on_unix_signal, NULL);

    g_listen_port = find_free_loopback_port();
    snprintf(g_listen_addr, sizeof(g_listen_addr), "%s:%u", WHISPER_HOST, (unsigned)g_listen_port);

    bool token_ok = generate_hex_token(g_whisper_token, TOKEN_BYTES);
    if (token_ok) {
        snprintf(
            g_bootstrap_url,
            sizeof(g_bootstrap_url),
            "http://%s/?token=%s",
            g_listen_addr,
            g_whisper_token
        );
    } else {
        g_whisper_token[0] = '\0';
        snprintf(g_bootstrap_url, sizeof(g_bootstrap_url), "http://%s/", g_listen_addr);
    }

    bool spawned = token_ok && spawn_daemon();

    g_window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_title(GTK_WINDOW(g_window), WINDOW_TITLE);
    gtk_window_set_default_size(GTK_WINDOW(g_window), WINDOW_WIDTH, WINDOW_HEIGHT);
    gtk_window_set_position(GTK_WINDOW(g_window), GTK_WIN_POS_CENTER);

    GtkWidget *web_view_widget = webkit_web_view_new();
    WebKitWebView *web_view = WEBKIT_WEB_VIEW(web_view_widget);

    WebKitSettings *settings = webkit_web_view_get_settings(web_view);
    webkit_settings_set_enable_javascript(settings, TRUE);
    webkit_settings_set_enable_smooth_scrolling(settings, TRUE);
    webkit_settings_set_enable_media_stream(settings, TRUE);
    const char *debug_env = getenv("QVEIL_DEBUG");
    const char *devtools_env = getenv("QVEIL_DEVTOOLS");
    bool enable_dev = (debug_env != NULL && strcmp(debug_env, "1") == 0) ||
                      (devtools_env != NULL && strcmp(devtools_env, "1") == 0);
    webkit_settings_set_enable_developer_extras(settings, enable_dev ? TRUE : FALSE);

    WebKitUserContentManager *ucm = webkit_web_view_get_user_content_manager(web_view);
    if (ucm != NULL) {
        webkit_user_content_manager_register_script_message_handler(ucm, "qveilNotify");
        g_signal_connect(ucm, "script-message-received::qveilNotify", G_CALLBACK(on_whisper_notify_message), NULL);
    }

    WebKitWebContext *ctx = webkit_web_view_get_context(web_view);
    g_signal_connect(ctx, "download-started", G_CALLBACK(on_download_started), NULL);
    g_signal_connect(web_view, "permission-request", G_CALLBACK(on_permission_request), NULL);
    g_signal_connect(web_view, "decide-policy", G_CALLBACK(on_decide_policy), NULL);

    gtk_container_add(GTK_CONTAINER(g_window), web_view_widget);
    g_signal_connect(g_window, "focus-in-event", G_CALLBACK(on_window_focus_in), NULL);
    g_signal_connect(g_window, "destroy", G_CALLBACK(on_window_destroy), NULL);

    if (!token_ok) {
        show_error_page(
            web_view,
            "Failed to generate a secure local session token from /dev/urandom."
        );
    } else if (!spawned) {
        show_error_page(
            web_view,
            "Unable to spawn the qveil-whisper daemon. Verify /usr/local/bin/qveil-whisper is installed."
        );
    } else if (is_server_ready()) {
        webkit_web_view_load_uri(web_view, g_bootstrap_url);
    } else {
        webkit_web_view_load_html(
            web_view,
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<style>body{margin:0;height:100vh;display:flex;align-items:center;"
            "justify-content:center;background:#0b0f17;color:#94a3b8;"
            "font-family:system-ui,-apple-system,sans-serif;font-size:14px;}</style></head>"
            "<body>Starting Q-Veil Whisper&hellip;</body></html>",
            NULL
        );
        PollState *state = g_new0(PollState, 1);
        state->web_view = web_view;
        state->attempts = 0;
        g_timeout_add(POLL_INTERVAL_MS, poll_server_ready, state);
    }

    gtk_widget_show_all(g_window);
    gtk_main();

    stop_daemon();
    return 0;
}
