/*
 * Receive DX alerts from WSJTX multicast group and send alerts of band activity (esp for 6m).
 * Uses msmtp to send email or use gajim to send XMPP messages.
 *
 * Provides a simple GUI for turning it on/off.
 *
 */

#define EMAIL "eloranta@aa6kj.hopto.org"
#define XMPP_NAME "jussi"
#define XMPP_HOST "aa6kj.hopto.org"

#define MCAST_GRP "224.0.0.1"
#define PORT 2237

#define GAJIM  // Use Gajim to send alerts instead of email

#define TMPFILE "/tmp/fish"
#define MSMTP "/usr/bin/msmtp"
#define GAJIM_REMOTE "/usr/bin/gajim-remote"

#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <strings.h>
#include <string.h>
#include <endian.h>
#include <gtk/gtk.h>

#define HDR_SIZE (4*sizeof(char) + 3*sizeof(uint32_t))
struct msg {
  char magic[4];
  uint32_t version;
  uint32_t type;
  uint32_t len;
  char data[512];
};

#define C_UINT32(x) (*((uint32_t *) &(x)))
#define C_UINT64(x) (*((uint64_t *) &(x)))
#define C_INT32(x) (*((int32_t *) &(x)))
#define C_DOUBLE(x) (*((double *) &(x)))

double convert_double(double val) {

  uint64_t temp;
  memcpy(&temp, &val, sizeof(temp));
  temp = be64toh(temp);
  memcpy(&val, &temp, sizeof(val));
  return val;
}

int active;
GtkWidget *button;

char *parse_msg(char *m, int len) {

  char new, code;
  uint32_t ti, snr, df;
  double dt;
  char mode;
  static char dmsg[128];

#define HLEN 30
  new = m[0];
  ti = htonl(C_UINT32(m[1]));
  snr = htonl(C_INT32(m[5]));
  dt = convert_double(C_DOUBLE(m[9]));
  df = ntohl(C_INT32(m[17]));
  // 21 - 24 ???
  mode = m[25];
  // 26 - 29 ???
  //  printf("new = %d\n", new);
  //  printf("time = %u\n", ti);
  //  printf("snr = %d\n", snr);
  //  printf("dt = %lf\n", dt);
  //  printf("df = %d\n", df);
  //  printf("mode = %c\n", mode);
  //  printf("msg = %s\n", m+HLEN);
  strcpy(dmsg, m+HLEN);
  //  if(!strstr(dmsg, "CQ")) return NULL;
  if(strstr(dmsg, "TNX") || strstr(dmsg, " 73")) return NULL; // Non-std msgs pass through WSJTX improved filters :-(
  return dmsg;
}

void flip_active(GtkWidget *win, gpointer data) {

  active = !active;
  if(active)
    gtk_button_set_label(GTK_BUTTON(button), "OFF");
  else
    gtk_button_set_label(GTK_BUTTON(button), "ON");
}

int main(int argc, char **argv) {

  struct sockaddr_in addr, caddr;
  struct ip_mreq mreq;
  int fd, new_fd, file_fd, opt = 1, addr_len = sizeof(addr), caddr_len = sizeof(caddr), yes = 1, flags;
  char magic[] = {0xad, 0xbc, 0xcb, 0xda};
  struct msg m;
  GtkWidget *window, *vbox, *button_label;
  
  if ((fd = socket(AF_INET, SOCK_DGRAM, 0)) == 0) {
    write(2, "socket\n", 7);
    exit(1);
  }
  
  if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) < 0) {
    write(2, "setsockopt\n", 11);
    exit(1);
  }

  bzero(&addr, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = INADDR_ANY;
  addr.sin_port = htons(PORT);
  if(bind(fd, (struct sockaddr *) &addr, sizeof(addr)) < 0) {
    write(2, "bind\n", 5);
    exit(1);
  }

  mreq.imr_multiaddr.s_addr = inet_addr(MCAST_GRP);
  mreq.imr_interface.s_addr = htonl(INADDR_ANY);
  if(setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
    write(2, "setsockopt\n", 11);
    exit(1);
  }
  
  gtk_init();
  window = gtk_window_new();
  gtk_window_set_title(GTK_WINDOW(window), "EAlert");
  gtk_window_set_default_size(GTK_WINDOW(window), 80, 40);
  gtk_widget_set_visible(window, TRUE);

  button = gtk_button_new_with_label("ON");
  active = 0;
  g_signal_connect(button, "clicked", G_CALLBACK(flip_active), NULL);

  button_label = gtk_label_new("Set alert:");
  gtk_label_set_xalign(GTK_LABEL(button_label), 0.0); // 0 = left, 1 = right  
  vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
  gtk_box_append(GTK_BOX(vbox), button_label);
  gtk_box_append(GTK_BOX(vbox), button);
  gtk_window_set_child(GTK_WINDOW(window), vbox);

  flags = fcntl(fd, F_GETFL, 0);
  fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  
  while(g_list_model_get_n_items(gtk_window_get_toplevels()) > 0) {
    size_t len;
    char *dtxt, cmd[128];

    g_main_context_iteration(NULL, FALSE);
    usleep(100);
    
    if((len = recvfrom(fd, (char *) &m, sizeof(m), 0, (struct sockaddr *)&caddr, &caddr_len)) <= 0) continue;
    m.version = ntohl(m.version);
    m.type = ntohl(m.type);
    m.len = ntohl(m.len);
    if(m.magic[0] == magic[0] && m.magic[1] == magic[1] && m.magic[2] == magic[2] && m.magic[3] == magic[3] &&
       m.type == 2 && active) {
      if((dtxt = parse_msg(m.data + m.len, len - HDR_SIZE - m.len))) {
#ifndef GAJIM
	if((file_fd = open(TMPFILE, O_WRONLY | O_CREAT | O_TRUNC, 0777)) < 0) {
	  write(2, "temp\n", 5);
	  exit(1);
	}
	write(file_fd, dtxt, strlen(dtxt));
	close(file_fd);
	sprintf(cmd, "%s %s < %s", MSMTP, EMAIL, TMPFILE);
	system(cmd);
#else
	sprintf(cmd, "%s send_chat_message %s \"%s\" %s", GAJIM_REMOTE, XMPP_NAME, dtxt, XMPP_HOST);
	system(cmd);
#endif
      }
      bzero(&m, sizeof(m));
    }
  }
  close(new_fd);
  close(fd);

  exit(0);
}   
