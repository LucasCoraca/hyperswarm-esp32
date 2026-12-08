// UDX interop driver: argv: local_port remote_port local_id remote_id send_bytes drop_pct
// Sends send_bytes of a deterministic pattern, ends, verifies received pattern from peer.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hs_udx.h"

static hs_loop_t loop;
static hs_udx_t udx;
static size_t to_send, sent, received;
static int done;
static hs_udx_stream_t *st;

static uint8_t pat(size_t i) { return (uint8_t) ((i * 7 + 3) & 0xff); }

static void pump(void) {
  uint8_t buf[4096];
  while (sent < to_send) {
    size_t n = to_send - sent > sizeof(buf) ? sizeof(buf) : to_send - sent;
    for (size_t i = 0; i < n; i++) buf[i] = pat(sent + i);
    sent += n;
    int r = hs_udx_stream_write(st, buf, n);
    if (r <= 0) return;
  }
  if (sent == to_send && !st->ending) hs_udx_stream_end(st);
}

static void on_data(hs_udx_stream_t *s, const uint8_t *d, size_t len) {
  for (size_t i = 0; i < len; i++) {
    if (d[i] != pat(received + i)) {
      printf("FAIL pattern mismatch at %zu\n", received + i);
      exit(1);
    }
  }
  received += len;
}
static void on_drain(hs_udx_stream_t *s) { pump(); }
static void on_end(hs_udx_stream_t *s) { printf("REMOTE_END %zu\n", received); fflush(stdout); }
static void on_close(hs_udx_stream_t *s, int err) {
  printf("CLOSE err=%d received=%zu retransmits=%u\n", err, received, s->retransmits);
  fflush(stdout);
  done = 1;
  hs_loop_stop(&loop);
}
static void on_msg(hs_udx_stream_t *s, const uint8_t *d, size_t len) {
  printf("MESSAGE %.*s\n", (int) len, d);
  fflush(stdout);
}

static void on_recv(hs_udp_t *sock, const hs_addr_t *from, uint8_t *data, size_t len) {
  hs_udx_on_packet(&udx, sock, from, data, len);
}

static hs_timer_t stat_timer;
static void on_stat(hs_timer_t *t) {
  if (getenv("UDX_STATS")) fprintf(stderr, "[c-stat] rx=%zu ack=%u seq=%u remote_acked=%u inflight=%u cwnd=%u rto=%u queued=%zu\n", received, st->ack, st->seq, st->remote_acked, st->inflight, st->cwnd, st->rto, st->queued_bytes);
  hs_timer_start(t, 1000);
}

int main(int argc, char **argv) {
  uint16_t lport = atoi(argv[1]), rport = atoi(argv[2]);
  uint32_t lid = strtoul(argv[3], 0, 10), rid = strtoul(argv[4], 0, 10);
  to_send = strtoul(argv[5], 0, 10);
  hs_udx_debug_drop_pct = atoi(argv[6]);
  hs_loop_init(&loop);
  hs_udx_init(&udx, &loop);
  hs_udp_t sock;
  if (hs_udp_bind(&loop, &sock, 0, lport, on_recv, NULL)) { perror("bind"); return 1; }
  st = hs_udx_stream_new(&udx, lid);
  st->on_data = on_data;
  st->on_drain = on_drain;
  st->on_end = on_end;
  st->on_close = on_close;
  st->on_message = on_msg;
  hs_addr_t remote = hs_addr_make(127, 0, 0, 1, rport);
  hs_udx_stream_connect(st, &sock, rid, &remote);
  hs_udx_stream_send_message(st, (const uint8_t *) "hello-msg", 9);
  pump();
  hs_timer_init(&loop, &stat_timer, on_stat, NULL);
  hs_timer_start(&stat_timer, 1000);
  hs_loop_run(&loop, 60000);
  if (!done) { printf("FAIL timeout sent=%zu received=%zu\n", sent, received); return 1; }
  return 0;
}
