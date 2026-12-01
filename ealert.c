/*
 * Receive DX alerts from WSJT-X multicast group and send alerts of band activity.
 * Uses msmtp to send email or gajim-remote to send XMPP messages.
 *
 * Provides a simple GTK4 GUI for turning alerts on/off.
 */

#include <arpa/inet.h>
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <gtk/gtk.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define EMAIL "eloranta@aa6kj.hopto.org"
#define XMPP_NAME "jussi"
#define XMPP_HOST "aa6kj.hopto.org"

#define MCAST_GRP "224.0.0.1"
#define PORT 2237

#define GAJIM  // Comment out to use msmtp email instead of Gajim XMPP

#define MSMTP "/usr/bin/msmtp"
#define GAJIM_REMOTE "/usr/bin/gajim-remote"

#define WSJTX_MAGIC 0xadbccbdaU
#define WSJTX_MSG_DECODE 2
#define MAX_PACKET_SIZE 1024
#define MAX_DECODE_LEN 256

static bool active = false;
static GtkWidget *button = NULL;
static int sock_fd = -1;

/* Safe big-endian unaligned readers for Qt QDataStream */
static bool read_u32(const uint8_t **ptr, const uint8_t *end, uint32_t *out) {
    if ((size_t)(end - *ptr) < sizeof(uint32_t)) return false;
    uint32_t val;
    memcpy(&val, *ptr, sizeof(val));
    *out = ntohl(val);
    *ptr += sizeof(uint32_t);
    return true;
}

static bool read_i32(const uint8_t **ptr, const uint8_t *end, int32_t *out) {
    uint32_t uval;
    if (!read_u32(ptr, end, &uval)) return false;
    *out = (int32_t)uval;
    return true;
}

static bool read_u8(const uint8_t **ptr, const uint8_t *end, uint8_t *out) {
    if (end - *ptr < 1) return false;
    *out = **ptr;
    *ptr += 1;
    return true;
}

static bool skip_bytes(const uint8_t **ptr, const uint8_t *end, size_t count) {
    if ((size_t)(end - *ptr) < count) return false;
    *ptr += count;
    return true;
}

/* Read a Qt QDataStream UTF-8 string (32-bit length prefix + non-null-terminated bytes) */
static bool read_qstring(const uint8_t **ptr, const uint8_t *end, char *buf, size_t buf_size) {
    uint32_t len;
    if (!read_u32(ptr, end, &len)) return false;

    /* 0xFFFFFFFF indicates a null QString in Qt */
    if (len == 0xFFFFFFFFU) {
        if (buf && buf_size > 0) buf[0] = '\0';
        return true;
    }

    if ((size_t)(end - *ptr) < len) return false;

    if (buf && buf_size > 0) {
        size_t copy_len = (len < buf_size - 1) ? len : (buf_size - 1);
        memcpy(buf, *ptr, copy_len);
        buf[copy_len] = '\0';
    }

    *ptr += len;
    return true;
}

/* Parse WSJT-X Type 2 (Decode) payload safely */
static bool parse_decode_msg(const uint8_t *payload, size_t len, char *out_msg, size_t out_size) {
    const uint8_t *ptr = payload;
    const uint8_t *end = payload + len;

    uint8_t is_new = 0;
    uint32_t time_ms = 0;
    int32_t snr = 0;
    uint32_t delta_freq = 0;
    char mode[32] = {0};

    if (!read_u8(&ptr, end, &is_new)) return false;
    if (!read_u32(&ptr, end, &time_ms)) return false;
    if (!read_i32(&ptr, end, &snr)) return false;
    if (!skip_bytes(&ptr, end, sizeof(double))) return false; // Delta time (double)
    if (!read_u32(&ptr, end, &delta_freq)) return false;
    if (!read_qstring(&ptr, end, mode, sizeof(mode))) return false;
    if (!read_qstring(&ptr, end, out_msg, out_size)) return false;

    /* Filter out non-standard messages that bypass WSJT-X filters */
    if (strstr(out_msg, "TNX") != NULL || strstr(out_msg, " 73") != NULL) {
        return false;
    }

    return out_msg[0] != '\0';
}

/* Dispatch alert asynchronously without invoking a shell */
static void send_alert(const char *msg) {
    GError *err = NULL;

#ifdef GAJIM
    const gchar *argv[] = {
        GAJIM_REMOTE,
        "send_chat_message",
        XMPP_NAME,
        msg,
        XMPP_HOST,
        NULL
    };

    if (!g_spawn_async(NULL, (gchar **)argv, NULL, G_SPAWN_DEFAULT, NULL, NULL, NULL, &err)) {
        g_warning("Failed to launch gajim-remote: %s", err->message);
        g_error_free(err);
    }
#else
    const gchar *argv[] = {
        MSMTP,
        EMAIL,
        NULL
    };
    gint stdin_fd = -1;

    if (!g_spawn_async_with_pipes(NULL, (gchar **)argv, NULL, G_SPAWN_DEFAULT,
                                  NULL, NULL, NULL, &stdin_fd, NULL, NULL, &err)) {
        g_warning("Failed to launch msmtp: %s", err->message);
        g_error_free(err);
        return;
    }

    if (stdin_fd >= 0) {
        gchar *email_body = g_strdup_printf("Subject: WSJT-X DX Alert\n\n%s\n", msg);
        ssize_t written = write(stdin_fd, email_body, strlen(email_body));
        (void)written;
        g_free(email_body);
        close(stdin_fd);
    }
#endif
}

/* GLib GIOChannel callback triggered only when UDP data arrives */
static gboolean on_udp_packet(GIOChannel *source, GIOCondition condition, gpointer data) {
    (void)source;
    (void)data;

    if (condition & (G_IO_ERR | G_IO_HUP | G_IO_NVAL)) {
        g_warning("UDP socket error condition");
        return TRUE;
    }

    uint8_t buf[MAX_PACKET_SIZE];
    ssize_t len = recvfrom(sock_fd, buf, sizeof(buf), 0, NULL, NULL);
    if (len <= 0) {
        return TRUE;
    }

    if (!active) {
        return TRUE;
    }

    const uint8_t *ptr = buf;
    const uint8_t *end = buf + len;

    uint32_t magic = 0;
    uint32_t schema_version = 0;
    uint32_t msg_type = 0;

    if (!read_u32(&ptr, end, &magic) || magic != WSJTX_MAGIC) return TRUE;
    if (!read_u32(&ptr, end, &schema_version)) return TRUE;
    if (!read_u32(&ptr, end, &msg_type)) return TRUE;

    /* Skip WSJT-X instance ID string */
    if (!read_qstring(&ptr, end, NULL, 0)) return TRUE;

    if (msg_type == WSJTX_MSG_DECODE) {
        char decode_txt[MAX_DECODE_LEN];
        if (parse_decode_msg(ptr, (size_t)(end - ptr), decode_txt, sizeof(decode_txt))) {
            send_alert(decode_txt);
        }
    }

    return TRUE;
}

static void flip_active(GtkWidget *widget, gpointer data) {
    (void)widget;
    (void)data;

    active = !active;
    gtk_button_set_label(GTK_BUTTON(button), active ? "OFF" : "ON");
}

static int setup_multicast_socket(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }

    int yes = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) < 0) {
        perror("setsockopt SO_REUSEADDR");
        close(fd);
        return -1;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(PORT);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(fd);
        return -1;
    }

    struct ip_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    mreq.imr_multiaddr.s_addr = inet_addr(MCAST_GRP);
    mreq.imr_interface.s_addr = htonl(INADDR_ANY);

    if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
        perror("setsockopt IP_ADD_MEMBERSHIP");
        close(fd);
        return -1;
    }

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }

    return fd;
}

static void on_activate(GtkApplication *app, gpointer user_data) {
    (void)user_data;

    GtkWidget *window = gtk_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(window), "EAlert");
    gtk_window_set_default_size(GTK_WINDOW(window), 120, 60);

    GtkWidget *button_label = gtk_label_new("Set alert:");
    gtk_label_set_xalign(GTK_LABEL(button_label), 0.0f);

    button = gtk_button_new_with_label("ON");
    active = false;
    g_signal_connect(button, "clicked", G_CALLBACK(flip_active), NULL);

    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_set_margin_start(vbox, 8);
    gtk_widget_set_margin_end(vbox, 8);
    gtk_widget_set_margin_top(vbox, 6);
    gtk_widget_set_margin_bottom(vbox, 6);

    gtk_box_append(GTK_BOX(vbox), button_label);
    gtk_box_append(GTK_BOX(vbox), button);
    gtk_window_set_child(GTK_WINDOW(window), vbox);

    gtk_window_present(GTK_WINDOW(window));
}

int main(int argc, char **argv) {
    sock_fd = setup_multicast_socket();
    if (sock_fd < 0) {
        return EXIT_FAILURE;
    }

    GIOChannel *channel = g_io_channel_unix_new(sock_fd);
    guint watch_id = g_io_add_watch(channel, G_IO_IN | G_IO_ERR | G_IO_HUP, on_udp_packet, NULL);
    g_io_channel_unref(channel);

    GtkApplication *app = gtk_application_new("org.hopto.aa6kj.ealert", G_APPLICATION_DEFAULT_FLAGS);
    g_signal_connect(app, "activate", G_CALLBACK(on_activate), NULL);

    int status = g_application_run(G_APPLICATION(app), argc, argv);

    g_source_remove(watch_id);
    g_object_unref(app);
    close(sock_fd);

    return status;
}
