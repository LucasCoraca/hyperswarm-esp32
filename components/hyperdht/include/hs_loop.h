// Minimal single-threaded event loop: timers + UDP sockets via select().
// Works on POSIX and on ESP-IDF (lwIP sockets).
#ifndef HS_LOOP_H
#define HS_LOOP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hs_cenc.h"

typedef struct hs_loop_s hs_loop_t;
typedef struct hs_timer_s hs_timer_t;
typedef struct hs_udp_s hs_udp_t;

typedef void (*hs_timer_cb)(hs_timer_t *t);
typedef void (*hs_udp_recv_cb)(hs_udp_t *sock, const hs_addr_t *from, uint8_t *data, size_t len);

struct hs_timer_s {
  hs_loop_t *loop;
  hs_timer_cb cb;
  void *data;
  uint64_t due;
  bool active;
  hs_timer_t *next;
};

struct hs_udp_s {
  hs_loop_t *loop;
  int fd;
  uint16_t port;     // bound local port
  uint32_t bind_host; // bound address (network order bytes)
  hs_udp_recv_cb on_recv;
  void *data;  // user data
  void *data2; // second user slot (used by the dht socket pool)
  bool closing;
  bool heap; // freed by the loop after close
  hs_udp_t *next;
  uint64_t packets_rx, packets_tx;
};

struct hs_loop_s {
  hs_timer_t *timers;
  hs_udp_t *sockets;
  bool stop;
  uint8_t *rxbuf;
  size_t rxbuf_len;
};

int hs_loop_init(hs_loop_t *loop);
void hs_loop_destroy(hs_loop_t *loop);
// Run one iteration, waiting at most max_wait_ms for IO. Returns 0.
int hs_loop_run_once(hs_loop_t *loop, uint32_t max_wait_ms);
// Run until hs_loop_stop() or timeout_ms elapsed (0 = forever)
void hs_loop_run(hs_loop_t *loop, uint32_t timeout_ms);
void hs_loop_stop(hs_loop_t *loop);

uint64_t hs_now_ms(void);

void hs_timer_init(hs_loop_t *loop, hs_timer_t *t, hs_timer_cb cb, void *data);
void hs_timer_start(hs_timer_t *t, uint32_t ms);
void hs_timer_stop(hs_timer_t *t);

// Bind a UDP socket on host:port (host 0 = any, port 0 = ephemeral)
int hs_udp_bind(hs_loop_t *loop, hs_udp_t *s, uint32_t host, uint16_t port, hs_udp_recv_cb cb, void *data);
#define HS_UDP_REUSE 1     // SO_REUSEADDR (+ SO_REUSEPORT where available): share a fixed port
#define HS_UDP_BROADCAST 2 // SO_BROADCAST: send to / receive from 255.255.255.255
int hs_udp_bind_opts(hs_loop_t *loop, hs_udp_t *s, uint32_t host, uint16_t port, hs_udp_recv_cb cb, void *data,
                     unsigned opts);
int hs_udp_send(hs_udp_t *s, const hs_addr_t *to, const uint8_t *data, size_t len, int ttl);
void hs_udp_close(hs_udp_t *s);
// Heap allocated socket, freed automatically some time after hs_udp_close()
hs_udp_t *hs_udp_new(hs_loop_t *loop, uint32_t host, uint16_t port, hs_udp_recv_cb cb, void *data);

// Local IPv4 address used for outgoing traffic (best effort), 0 if unknown
uint32_t hs_local_ipv4(void);

#endif
