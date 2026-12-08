#include "hs_loop.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef ESP_PLATFORM
#include "esp_timer.h"
#include "lwip/sockets.h"
#include "lwip/netdb.h"
#include <fcntl.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#endif

#define RXBUF_SIZE 2048

uint64_t hs_now_ms(void) {
#ifdef ESP_PLATFORM
  return (uint64_t) (esp_timer_get_time() / 1000);
#else
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#endif
}

int hs_loop_init(hs_loop_t *loop) {
  memset(loop, 0, sizeof(*loop));
  loop->rxbuf = malloc(RXBUF_SIZE);
  loop->rxbuf_len = RXBUF_SIZE;
  return loop->rxbuf ? 0 : -1;
}

void hs_loop_destroy(hs_loop_t *loop) {
  for (hs_udp_t *s = loop->sockets; s; s = s->next) {
    if (s->fd >= 0) close(s->fd);
    s->fd = -1;
  }
  loop->sockets = NULL;
  loop->timers = NULL;
  free(loop->rxbuf);
  loop->rxbuf = NULL;
}

void hs_loop_stop(hs_loop_t *loop) {
  loop->stop = true;
}

void hs_timer_init(hs_loop_t *loop, hs_timer_t *t, hs_timer_cb cb, void *data) {
  memset(t, 0, sizeof(*t));
  t->loop = loop;
  t->cb = cb;
  t->data = data;
}

static void timer_unlink(hs_timer_t *t) {
  hs_timer_t **p = &t->loop->timers;
  while (*p) {
    if (*p == t) {
      *p = t->next;
      break;
    }
    p = &(*p)->next;
  }
  t->next = NULL;
  t->active = false;
}

void hs_timer_start(hs_timer_t *t, uint32_t ms) {
  if (t->active) timer_unlink(t);
  t->due = hs_now_ms() + ms;
  t->active = true;
  // insert sorted by due time
  hs_timer_t **p = &t->loop->timers;
  while (*p && (*p)->due <= t->due) p = &(*p)->next;
  t->next = *p;
  *p = t;
}

void hs_timer_stop(hs_timer_t *t) {
  if (t->active) timer_unlink(t);
}

static void run_timers(hs_loop_t *loop) {
  uint64_t now = hs_now_ms();
  // fire at most the timers due now; callbacks may re-add timers
  int budget = 1000;
  while (loop->timers && loop->timers->due <= now && budget-- > 0) {
    hs_timer_t *t = loop->timers;
    loop->timers = t->next;
    t->next = NULL;
    t->active = false;
    t->cb(t);
  }
}

static void sweep_sockets(hs_loop_t *loop) {
  hs_udp_t **p = &loop->sockets;
  while (*p) {
    if ((*p)->closing) {
      hs_udp_t *s = *p;
      *p = s->next;
      s->next = NULL;
      if (s->fd >= 0) close(s->fd);
      s->fd = -1;
      if (s->heap) free(s);
    } else {
      p = &(*p)->next;
    }
  }
}

int hs_loop_run_once(hs_loop_t *loop, uint32_t max_wait_ms) {
  run_timers(loop);
  sweep_sockets(loop);

  uint64_t now = hs_now_ms();
  uint64_t wait = max_wait_ms;
  if (loop->timers) {
    uint64_t until = loop->timers->due > now ? loop->timers->due - now : 0;
    if (until < wait) wait = until;
  }

  fd_set rfds;
  FD_ZERO(&rfds);
  int maxfd = -1;
  for (hs_udp_t *s = loop->sockets; s; s = s->next) {
    if (s->fd < 0 || s->closing) continue;
    FD_SET(s->fd, &rfds);
    if (s->fd > maxfd) maxfd = s->fd;
  }

  struct timeval tv = {.tv_sec = (long) (wait / 1000), .tv_usec = (long) ((wait % 1000) * 1000)};
  int n = select(maxfd + 1, &rfds, NULL, NULL, &tv);
  if (n > 0) {
    for (hs_udp_t *s = loop->sockets; s; s = s->next) {
      if (s->fd < 0 || s->closing || !FD_ISSET(s->fd, &rfds)) continue;
      // drain a bounded number of datagrams per socket
      for (int i = 0; i < 32 && !s->closing; i++) {
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        ssize_t r = recvfrom(s->fd, loop->rxbuf, loop->rxbuf_len, 0, (struct sockaddr *) &from, &fl);
        if (r < 0) break;
        if (from.sin_family != AF_INET) continue;
        hs_addr_t a;
        a.host = from.sin_addr.s_addr; // network order == a.b.c.d byte layout
        a.port = ntohs(from.sin_port);
        s->packets_rx++;
        if (s->on_recv) s->on_recv(s, &a, loop->rxbuf, (size_t) r);
      }
    }
  }
  run_timers(loop);
  return 0;
}

void hs_loop_run(hs_loop_t *loop, uint32_t timeout_ms) {
  uint64_t end = timeout_ms ? hs_now_ms() + timeout_ms : 0;
  loop->stop = false;
  while (!loop->stop) {
    uint32_t wait = 1000;
    if (end) {
      uint64_t now = hs_now_ms();
      if (now >= end) break;
      if (end - now < wait) wait = (uint32_t) (end - now);
    }
    hs_loop_run_once(loop, wait);
  }
}

int hs_udp_bind(hs_loop_t *loop, hs_udp_t *s, uint32_t host, uint16_t port, hs_udp_recv_cb cb, void *data) {
  return hs_udp_bind_opts(loop, s, host, port, cb, data, 0);
}

int hs_udp_bind_opts(hs_loop_t *loop, hs_udp_t *s, uint32_t host, uint16_t port, hs_udp_recv_cb cb, void *data,
                     unsigned opts) {
  memset(s, 0, sizeof(*s));
  s->loop = loop;
  s->on_recv = cb;
  s->data = data;
  s->fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (s->fd < 0) return -1;

  fcntl(s->fd, F_SETFL, fcntl(s->fd, F_GETFL, 0) | O_NONBLOCK);
  int one = 1;
  if (opts & HS_UDP_REUSE) {
    setsockopt(s->fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    setsockopt(s->fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
  }
  if (opts & HS_UDP_BROADCAST) setsockopt(s->fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));

  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = host;
  if (bind(s->fd, (struct sockaddr *) &addr, sizeof(addr)) != 0) {
    close(s->fd);
    s->fd = -1;
    return -1;
  }
  socklen_t al = sizeof(addr);
  getsockname(s->fd, (struct sockaddr *) &addr, &al);
  s->port = ntohs(addr.sin_port);
  s->bind_host = host;

  s->next = loop->sockets;
  loop->sockets = s;
  return 0;
}

int hs_udp_send(hs_udp_t *s, const hs_addr_t *to, const uint8_t *data, size_t len, int ttl) {
  if (s->fd < 0 || s->closing) return -1;
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(to->port);
  addr.sin_addr.s_addr = to->host;
  if (ttl > 0 && ttl != 64) {
    int t = ttl;
    setsockopt(s->fd, IPPROTO_IP, IP_TTL, &t, sizeof(t));
  }
  ssize_t r = sendto(s->fd, data, len, 0, (struct sockaddr *) &addr, sizeof(addr));
  if (ttl > 0 && ttl != 64) {
    int t = 64;
    setsockopt(s->fd, IPPROTO_IP, IP_TTL, &t, sizeof(t));
  }
  if (r >= 0) s->packets_tx++;
  return r < 0 ? -1 : 0;
}

void hs_udp_close(hs_udp_t *s) {
  s->closing = true;
  s->on_recv = NULL;
}

uint32_t hs_local_ipv4(void) {
  // connect a UDP socket to a public address; getsockname gives the outgoing interface
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return 0;
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(9);
  addr.sin_addr.s_addr = htonl(0x08080808);
  uint32_t res = 0;
  if (connect(fd, (struct sockaddr *) &addr, sizeof(addr)) == 0) {
    socklen_t al = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *) &addr, &al) == 0) res = addr.sin_addr.s_addr;
  }
  close(fd);
  return res;
}

hs_udp_t *hs_udp_new(hs_loop_t *loop, uint32_t host, uint16_t port, hs_udp_recv_cb cb, void *data) {
  hs_udp_t *s = malloc(sizeof(hs_udp_t));
  if (!s) return NULL;
  if (hs_udp_bind(loop, s, host, port, cb, data) != 0) {
    free(s);
    return NULL;
  }
  s->heap = true;
  return s;
}
