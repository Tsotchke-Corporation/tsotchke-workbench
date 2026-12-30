/*
 * Q-Veil Whisper — Native Linux Desktop Shell (GTK3 + WebKit2GTK)
 *
 * Spawns `qveil-whisper -no-open -listen 127.0.0.1:9098` (unless already
 * listening), polls 127.0.0.1:9098 until ready, opens a dedicated 1120x760
 * native window titled "Q-Veil Whisper", and terminates the child daemon
 * cleanly on window close or termination signal.
 *
 * Build:
 *   cc -O2 -Wall -Wextra -o qveil-whisper-gtk qveil-whisper-gtk.c \
 *     $(pkg-config --cflags --libs gtk+-3.0 webkit2gtk-4.1)
 *   (or webkit2gtk-4.0 on older Debian/Ubuntu)
 */

#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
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
#define WHISPER_PORT        9098
#define WHISPER_LISTEN_ADDR "127.0.0.1:9098"
#define WHISPER_URL         "http://127.0.0.1:9098"
#define WINDOW_TITLE        "Q-Veil Whisper"
#define WINDOW_WIDTH        1120
#define WINDOW_HEIGHT       760
#define POLL_INTERVAL_MS    60
#define POLL_MAX_ATTEMPTS   200 /* 12 seconds */

static pid_t g_child_pid = -1;
static volatile sig_atomic_t g_terminating = 0;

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

static bool is_server_ready(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return false;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(WHISPER_PORT);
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

static bool spawn_daemon_if_needed(void) {
    if (is_server_ready()) {
        return true;
    }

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
        char *argv[] = {
            (char *)bin,
            "-no-open",
            "-listen",
            WHISPER_LISTEN_ADDR,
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
    char html[1024];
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
        detail
    );
    webkit_web_view_load_html(web_view, html, NULL);
}

static gboolean poll_server_ready(gpointer user_data) {
    PollState *state = (PollState *)user_data;

    if (g_terminating) {
        g_free(state);
        return G_SOURCE_REMOVE;
    }

    if (is_server_ready()) {
        webkit_web_view_load_uri(state->web_view, WHISPER_URL);
        g_free(state);
        return G_SOURCE_REMOVE;
    }

    if (g_child_pid > 0) {
        int status = 0;
        pid_t rc = waitpid(g_child_pid, &status, WNOHANG);
        if (rc == g_child_pid) {
            g_child_pid = -1;
            show_error_page(
                state->web_view,
                "The local qveil-whisper daemon exited before listening on 127.0.0.1:9098."
            );
            g_free(state);
            return G_SOURCE_REMOVE;
        }
    }

    state->attempts++;
    if (state->attempts >= POLL_MAX_ATTEMPTS) {
        show_error_page(
            state->web_view,
            "Timed out waiting for qveil-whisper on http://127.0.0.1:9098."
        );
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

    bool spawned = spawn_daemon_if_needed();

    GtkWidget *window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_title(GTK_WINDOW(window), WINDOW_TITLE);
    gtk_window_set_default_size(GTK_WINDOW(window), WINDOW_WIDTH, WINDOW_HEIGHT);
    gtk_window_set_position(GTK_WINDOW(window), GTK_WIN_POS_CENTER);

    GtkWidget *web_view_widget = webkit_web_view_new();
    WebKitWebView *web_view = WEBKIT_WEB_VIEW(web_view_widget);

    WebKitSettings *settings = webkit_web_view_get_settings(web_view);
    webkit_settings_set_enable_javascript(settings, TRUE);
    webkit_settings_set_enable_smooth_scrolling(settings, TRUE);
    const char *devtools = getenv("QVEIL_DEVTOOLS");
    if (devtools != NULL && strcmp(devtools, "1") == 0) {
        webkit_settings_set_enable_developer_extras(settings, TRUE);
    }

    gtk_container_add(GTK_CONTAINER(window), web_view_widget);
    g_signal_connect(window, "destroy", G_CALLBACK(on_window_destroy), NULL);

    if (!spawned) {
        show_error_page(
            web_view,
            "Unable to spawn the qveil-whisper daemon. Verify /usr/local/bin/qveil-whisper is installed."
        );
    } else if (is_server_ready()) {
        webkit_web_view_load_uri(web_view, WHISPER_URL);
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

    gtk_widget_show_all(window);
    gtk_main();

    stop_daemon();
    return 0;
}
