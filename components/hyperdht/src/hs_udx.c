#include "hs_udx.h"

#include "hs_log.h"

#include <stdlib.h>
#include <string.h>

#include <sodium.h>

#define RTO_MIN     200
#define RTO_MAX     30000
#define RTO_INITIAL 1000
#define MAX_RTO_TIMEOUTS 8

static inline int32_t seq_diff(uint32_t a, uint32_t b) {
  return (int32_t) (a - b);
}

static void put32(uint8_t *b, uint32_t v) {
  b[0] = v & 0xff;
  b[1] = (v >> 8) & 0xff;
  b[2] = (v >> 16) & 0xff;
  b[3] = (v >> 24) & 0xff;
}

static uint32_t get32(const uint8_t *b) {
  return (uint32_t) b[0] | ((uint32_t) b[1] << 8) | ((uint32_t) b[2] << 16) | ((uint32_t) b[3] << 24);
}

#define RECV_WINDOW (HS_UDX_WINDOW * HS_UDX_MAX_PAYLOAD)
// A sender may overshoot the window by a few packets (libudx always allows one packet while
// the window is non-zero, and its packets grow up to ~1450 bytes with MTU probing). Beyond
// this slack it is ignoring the window and is cut off.
#define MAX_HELD (RECV_WINDOW + 8 * 1500)

typedef struct hs_udx_held_s {
  struct hs_udx_held_s *next;
  size_t len;
  uint8_t data[];
} hs_udx_held_t;

static uint32_t recv_window(hs_udx_stream_t *s) {
  return s->held_bytes >= RECV_WINDOW ? 0 : (uint32_t) (RECV_WINDOW - s->held_bytes);
}

static void write_header(hs_udx_stream_t *s, uint8_t *h, uint8_t type, uint32_t seq, uint8_t data_offset) {
  h[0] = HS_UDX_MAGIC;
  h[1] = HS_UDX_VERSION;
  h[2] = type;
  h[3] = data_offset;
  put32(h + 4, s->remote_id);
  put32(h + 8, recv_window(s));
  put32(h + 12, seq);
  put32(h + 16, s->ack);
}

static void stream_close(hs_udx_stream_t *s, int err);
static void flush(hs_udx_stream_t *s);

static void on_free_timer(hs_timer_t *t) {
  free(t->data);
}

int hs_udx_debug_drop_pct = 0;

static bool debug_drop(void) {
  return hs_udx_debug_drop_pct > 0 && (int) randombytes_uniform(100) < hs_udx_debug_drop_pct;
}

static void send_raw(hs_udx_stream_t *s, const uint8_t *buf, size_t len) {
  if (!s->socket) return;
  if (debug_drop()) return;
  hs_udp_send(s->socket, &s->remote, buf, len, 0);
  s->packets_tx++;
}

static void send_ack(hs_udx_stream_t *s) {
  if (!s->connected) return;
  uint8_t pkt[HS_UDX_HEADER_SIZE + 8 * (HS_UDX_WINDOW / 2 + 1)];
  size_t len = HS_UDX_HEADER_SIZE;
  // SACK ranges from the out-of-order buffer
  int i = 1;
  while (i < HS_UDX_WINDOW) {
    uint32_t sq = s->ack + i;
    if (!s->ooo[sq % HS_UDX_WINDOW]) {
      i++;
      continue;
    }
    uint32_t start = sq;
    while (i < HS_UDX_WINDOW && s->ooo[(s->ack + i) % HS_UDX_WINDOW]) i++;
    uint32_t end = s->ack + i;
    if (len + 8 > sizeof(pkt)) break;
    put32(pkt + len, start);
    put32(pkt + len + 4, end);
    len += 8;
  }
  write_header(s, pkt, len > HS_UDX_HEADER_SIZE ? HS_UDX_SACK : 0, s->seq, 0);
  send_raw(s, pkt, len);
}

static void send_heartbeat(hs_udx_stream_t *s) {
  uint8_t h[HS_UDX_HEADER_SIZE];
  write_header(s, h, HS_UDX_HEARTBEAT, s->seq, 0);
  send_raw(s, h, sizeof(h));
}

static void send_pkt(hs_udx_stream_t *s, hs_udx_pkt_t *p) {
  // refresh header fields that may have changed since the packet was queued
  put32(p->buf + 4, s->remote_id);
  put32(p->buf + 8, recv_window(s));
  put32(p->buf + 16, s->ack);
  if (p->sent) {
    p->retransmitted = true;
    s->retransmits++;
  }
  if (!p->sent || p->lost) s->inflight++;
  p->sent = true;
  p->lost = false;
  p->sends++;
  p->time_sent = hs_now_ms();
  send_raw(s, p->buf, p->len);
  if (!s->rto_timer.active) hs_timer_start(&s->rto_timer, s->rto);
}

// Packets the peer's receive window allows in flight (like libudx: at least one while the
// window is open at all).
static uint32_t rwnd_packets(hs_udx_stream_t *s) {
  if (s->send_rwnd == 0) return 0;
  uint32_t n = s->send_rwnd / HS_UDX_MAX_PAYLOAD;
  return n ? n : 1;
}

static void flush(hs_udx_stream_t *s) {
  if (!s->connected || s->dead) return;
  // retransmissions first (they ignore the receive window: the peer may have shrunk it
  // while they were in flight)
  for (hs_udx_pkt_t *p = s->out_head; p && s->inflight < s->cwnd; p = p->next) {
    if (p->lost && !p->sacked) send_pkt(s, p);
  }
  uint32_t window = s->cwnd < rwnd_packets(s) ? s->cwnd : rwnd_packets(s);
  for (hs_udx_pkt_t *p = s->out_head; p; p = p->next) {
    if (p->sent || p->sacked) continue;
    if (s->inflight >= window) {
      // zero window: probe with heartbeats until the peer opens it (see on_rto)
      if (s->send_rwnd == 0 && s->inflight == 0 && !s->rto_timer.active) hs_timer_start(&s->rto_timer, s->rto);
      break;
    }
    if (seq_diff(p->seq, s->remote_acked) >= HS_UDX_WINDOW * 4) break;
    send_pkt(s, p);
  }
}

static uint32_t base_rto(hs_udx_stream_t *s) {
  if (s->srtt == 0) return RTO_INITIAL;
  uint32_t rto = s->srtt + (4 * s->rttvar > 10 ? 4 * s->rttvar : 10);
  if (rto < RTO_MIN) rto = RTO_MIN;
  if (rto > RTO_MAX) rto = RTO_MAX;
  return rto;
}

static void update_rtt(hs_udx_stream_t *s, uint32_t r) {
  if (s->srtt == 0) {
    s->srtt = r ? r : 1;
    s->rttvar = r / 2;
  } else {
    uint32_t d = s->srtt > r ? s->srtt - r : r - s->srtt;
    s->rttvar = (3 * s->rttvar + d) / 4;
    s->srtt = (7 * s->srtt + r) / 8;
    if (s->srtt == 0) s->srtt = 1;
  }
}

static void on_loss_event(hs_udx_stream_t *s) {
  uint64_t now = hs_now_ms();
  uint32_t srtt = s->srtt ? s->srtt : 100;
  if (now - s->last_loss_event < srtt) return; // one reduction per round trip
  s->last_loss_event = now;
  s->ssthresh = s->cwnd / 2 > 2 ? s->cwnd / 2 : 2;
  s->cwnd = s->ssthresh;
}

static void mark_lost(hs_udx_stream_t *s, hs_udx_pkt_t *p) {
  if (!p->sent || p->lost || p->sacked) return;
  p->lost = true;
  if (s->inflight > 0) s->inflight--;
}

// RACK: a packet is lost if a packet sent after it was delivered and it has been
// outstanding for longer than srtt + reordering window.
static void rack_detect(hs_udx_stream_t *s) {
  if (s->rack_time == 0) return;
  uint64_t now = hs_now_ms();
  uint32_t srtt = s->srtt ? s->srtt : 100;
  uint32_t reo = srtt / 4 > 5 ? srtt / 4 : 5;
  uint64_t next = 0;
  bool lost = false;
  for (hs_udx_pkt_t *p = s->out_head; p; p = p->next) {
    if (!p->sent || p->lost || p->sacked) continue;
    if (p->time_sent > s->rack_time) continue; // sent after the newest delivered packet
    uint64_t deadline = p->time_sent + srtt + reo;
    if (now >= deadline) {
      mark_lost(s, p);
      lost = true;
    } else if (!next || deadline < next) {
      next = deadline;
    }
  }
  if (lost) on_loss_event(s);
  if (next) hs_timer_start(&s->rack_timer, (uint32_t) (next - now) + 1);
}

static void on_rack(hs_timer_t *t) {
  hs_udx_stream_t *s = t->data;
  if (s->dead) return;
  rack_detect(s);
  flush(s);
}

static void on_rto(hs_timer_t *t) {
  hs_udx_stream_t *s = t->data;
  if (s->dead) return;
  bool outstanding = false;
  for (hs_udx_pkt_t *p = s->out_head; p; p = p->next) {
    if (p->sent && !p->sacked) {
      outstanding = true;
      break;
    }
  }
  if (!outstanding) {
    // zero window probe: the ack to a heartbeat carries the current window
    bool unsent = false;
    for (hs_udx_pkt_t *p = s->out_head; p; p = p->next) {
      if (!p->sent) unsent = true;
    }
    if (unsent && s->send_rwnd == 0 && s->connected) {
      send_heartbeat(s);
      hs_timer_start(&s->rto_timer, s->rto * 2 > RTO_MAX ? RTO_MAX : s->rto * 2);
    }
    return;
  }
  if (++s->rto_count > MAX_RTO_TIMEOUTS) {
    stream_close(s, HS_UDX_ERR_TIMEOUT);
    return;
  }
  // everything outstanding is considered lost; restart from a small window
  for (hs_udx_pkt_t *p = s->out_head; p; p = p->next) mark_lost(s, p);
  s->ssthresh = s->cwnd / 2 > 2 ? s->cwnd / 2 : 2;
  s->cwnd = 2;
  s->inflight = 0;
  s->rto = s->rto * 2 > RTO_MAX ? RTO_MAX : s->rto * 2;
  hs_timer_start(&s->rto_timer, s->rto);
  flush(s);
}

static void on_keepalive(hs_timer_t *t) {
  hs_udx_stream_t *s = t->data;
  if (s->dead || !s->keepalive_ms) return;
  if (s->connected) send_heartbeat(s);
  hs_timer_start(&s->keepalive_timer, s->keepalive_ms);
}

void hs_udx_init(hs_udx_t *udx, hs_loop_t *loop) {
  memset(udx, 0, sizeof(*udx));
  udx->loop = loop;
}

static hs_udx_stream_t *find(hs_udx_t *udx, uint32_t id) {
  for (hs_udx_stream_t *s = udx->streams; s; s = s->next) {
    if (s->local_id == id) return s;
  }
  return NULL;
}

hs_udx_stream_t *hs_udx_stream_new(hs_udx_t *udx, uint32_t local_id) {
  if (find(udx, local_id)) return NULL;
  hs_udx_stream_t *s = calloc(1, sizeof(*s));
  if (!s) return NULL;
  s->udx = udx;
  s->local_id = local_id;
  s->cwnd = 10;
  s->ssthresh = HS_UDX_WINDOW;
  s->send_rwnd = 4 * 1024 * 1024;
  s->rto = RTO_INITIAL;
  hs_timer_init(udx->loop, &s->rto_timer, on_rto, s);
  hs_timer_init(udx->loop, &s->free_timer, on_free_timer, s);
  hs_timer_init(udx->loop, &s->rack_timer, on_rack, s);
  hs_timer_init(udx->loop, &s->keepalive_timer, on_keepalive, s);
  s->next = udx->streams;
  udx->streams = s;
  return s;
}

hs_udx_stream_t *hs_udx_stream_new_random(hs_udx_t *udx) {
  for (int i = 0; i < 64; i++) {
    uint32_t id = randombytes_random();
    if (!find(udx, id)) return hs_udx_stream_new(udx, id);
  }
  return NULL;
}

int hs_udx_stream_connect(hs_udx_stream_t *s, hs_udp_t *sock, uint32_t remote_id, const hs_addr_t *remote) {
  if (s->dead || s->connected || remote->port == 0) return -1;
  s->connected = true;
  s->socket = sock;
  s->remote_id = remote_id;
  s->remote = *remote;
  if (s->keepalive_ms) hs_timer_start(&s->keepalive_timer, s->keepalive_ms);
  flush(s);
  return 0;
}

void hs_udx_stream_set_keepalive(hs_udx_stream_t *s, uint32_t ms) {
  s->keepalive_ms = ms;
  if (ms && s->connected) hs_timer_start(&s->keepalive_timer, ms);
  else hs_timer_stop(&s->keepalive_timer);
}

static hs_udx_pkt_t *queue_pkt(hs_udx_stream_t *s, uint8_t type, const uint8_t *data, size_t len) {
  hs_udx_pkt_t *p = malloc(sizeof(*p) + HS_UDX_HEADER_SIZE + len);
  if (!p) return NULL;
  memset(p, 0, sizeof(*p));
  p->seq = s->seq++;
  p->type = type;
  p->len = (uint16_t) (HS_UDX_HEADER_SIZE + len);
  write_header(s, p->buf, type, p->seq, 0);
  if (len) memcpy(p->buf + HS_UDX_HEADER_SIZE, data, len);
  if (s->out_tail) s->out_tail->next = p;
  else s->out_head = p;
  s->out_tail = p;
  s->queued_bytes += len;
  return p;
}

static void stream_close(hs_udx_stream_t *s, int err);

bool hs_udx_stream_writable(const hs_udx_stream_t *s, size_t len) {
  (void) len; // memory stays below HS_UDX_MAX_QUEUED_HARD + one write
  return !s->dead && !s->ending && s->queued_bytes < HS_UDX_MAX_QUEUED_HARD;
}

// All or nothing: a write is either queued whole or rejected (-1) with nothing queued, so
// framed protocols on top never see half a frame. Running out of memory halfway through is
// unrecoverable for the byte stream: the stream is destroyed (HS_UDX_ERR_NOMEM).
int hs_udx_stream_write(hs_udx_stream_t *s, const uint8_t *data, size_t len) {
  if (!hs_udx_stream_writable(s, len)) return -1;
  return hs_udx_stream_write_uncapped(s, data, len);
}

int hs_udx_stream_write_uncapped(hs_udx_stream_t *s, const uint8_t *data, size_t len) {
  if (s->dead || s->ending) return -1;
  while (len > 0) {
    size_t n = len > HS_UDX_MAX_PAYLOAD ? HS_UDX_MAX_PAYLOAD : len;
    if (!queue_pkt(s, HS_UDX_DATA, data, n)) {
      HS_LOG("udx: out of memory queuing (queued=%u)\n", (unsigned) s->queued_bytes);
      stream_close(s, HS_UDX_ERR_NOMEM);
      return -1;
    }
    data += n;
    len -= n;
  }
  flush(s);
  if (s->queued_bytes >= HS_UDX_MAX_QUEUED) {
    s->want_drain = true;
    return 0;
  }
  return 1;
}

int hs_udx_stream_end(hs_udx_stream_t *s) {
  if (s->dead || s->ending) return -1;
  s->ending = true;
  if (!queue_pkt(s, HS_UDX_END, NULL, 0)) return -1;
  flush(s);
  return 0;
}

int hs_udx_stream_send_message(hs_udx_stream_t *s, const uint8_t *data, size_t len) {
  if (s->dead || !s->connected || len > HS_UDX_MAX_PAYLOAD) return -1;
  uint8_t pkt[HS_UDX_HEADER_SIZE + HS_UDX_MAX_PAYLOAD];
  write_header(s, pkt, HS_UDX_MESSAGE, s->seq, 0);
  memcpy(pkt + HS_UDX_HEADER_SIZE, data, len);
  send_raw(s, pkt, HS_UDX_HEADER_SIZE + len);
  return 0;
}

static void free_buffers(hs_udx_stream_t *s) {
  hs_udx_pkt_t *p = s->out_head;
  while (p) {
    hs_udx_pkt_t *n = p->next;
    free(p);
    p = n;
  }
  s->out_head = s->out_tail = NULL;
  for (int i = 0; i < HS_UDX_WINDOW; i++) {
    free(s->ooo[i]);
    s->ooo[i] = NULL;
  }
  while (s->held_head) {
    hs_udx_held_t *h = s->held_head;
    s->held_head = h->next;
    free(h);
  }
  s->held_tail = NULL;
  s->held_bytes = 0;
}

static void stream_close(hs_udx_stream_t *s, int err) {
  if (s->dead) return;
  s->dead = true;
  hs_timer_stop(&s->rto_timer);
  hs_timer_stop(&s->rack_timer);
  hs_timer_stop(&s->keepalive_timer);
  free_buffers(s);
  hs_udx_stream_t **pp = &s->udx->streams;
  while (*pp) {
    if (*pp == s) {
      *pp = s->next;
      break;
    }
    pp = &(*pp)->next;
  }
  if (s->on_close) s->on_close(s, err);
  hs_timer_start(&s->free_timer, 0);
}

void hs_udx_stream_destroy(hs_udx_stream_t *s) {
  if (s->dead) return;
  if (s->connected) {
    uint8_t h[HS_UDX_HEADER_SIZE];
    write_header(s, h, HS_UDX_DESTROY, s->seq, 0);
    s->seq++;
    send_raw(s, h, sizeof(h));
  }
  stream_close(s, 0);
}

static void deliver(hs_udx_stream_t *s, uint8_t type, const uint8_t *data, size_t len) {
  s->ack++;
  if (!(type & HS_UDX_DATA) || !len) return;
  if (s->paused || s->held_head) {
    if (s->held_bytes + len > MAX_HELD) {
      HS_LOG("udx: peer ignored our window (held=%u paused=%d ack=%u)\n", (unsigned) s->held_bytes, s->paused,
             (unsigned) s->ack);
      stream_close(s, HS_UDX_ERR_NOMEM);
      return;
    }
    hs_udx_held_t *h = malloc(sizeof(*h) + len);
    if (!h) {
      HS_LOG("udx: out of memory holding (held=%u)\n", (unsigned) s->held_bytes);
      stream_close(s, HS_UDX_ERR_NOMEM);
      return;
    }
    h->next = NULL;
    h->len = len;
    memcpy(h->data, data, len);
    if (s->held_tail) s->held_tail->next = h;
    else s->held_head = h;
    s->held_tail = h;
    s->held_bytes += len;
    return;
  }
  if (s->on_data) s->on_data(s, data, len);
}

// EOF is delivered once everything before it was read (including held data)
static void check_end(hs_udx_stream_t *s) {
  if (s->remote_ending && !s->remote_ended && !s->held_head && seq_diff(s->ack, s->remote_end_seq) > 0) {
    s->remote_ended = true;
    if (s->on_end) s->on_end(s);
  }
}

void hs_udx_stream_pause(hs_udx_stream_t *s) {
  s->paused = true;
}

static void send_ack(hs_udx_stream_t *s);

void hs_udx_stream_resume(hs_udx_stream_t *s) {
  if (!s->paused || s->dead) return;
  s->paused = false;
  bool had = s->held_head != NULL;
  while (s->held_head && !s->paused && !s->dead) {
    hs_udx_held_t *h = s->held_head;
    s->held_head = h->next;
    if (!s->held_head) s->held_tail = NULL;
    s->held_bytes -= h->len;
    if (s->on_data) s->on_data(s, h->data, h->len);
    free(h);
  }
  if (s->dead) return;
  if (had && s->connected) send_ack(s); // window update
  check_end(s);
  if (s->dead) return;
  if (s->ended && s->remote_ended) stream_close(s, 0);
}

static void delivered(hs_udx_stream_t *s, hs_udx_pkt_t *p, uint64_t now) {
  if (!p->sent) return;
  if (!p->lost && s->inflight > 0) s->inflight--;
  if (!p->retransmitted) update_rtt(s, (uint32_t) (now - p->time_sent));
  if (p->time_sent > s->rack_time) s->rack_time = p->time_sent;
  // congestion window growth
  if (s->cwnd < s->ssthresh) s->cwnd++;
  else if (randombytes_uniform(s->cwnd) == 0) s->cwnd++;
  if (s->cwnd > HS_UDX_WINDOW) s->cwnd = HS_UDX_WINDOW;
}

static void process_acks(hs_udx_stream_t *s, uint32_t seq, uint32_t ack, uint32_t rwnd, const uint8_t *sacks,
                         int nsacks) {
  // ack beyond what we've sent is bogus
  if (seq_diff(ack, s->seq) > 0) return;
  if (seq_diff(ack, s->remote_acked) < 0) return;
  // a reordered or retransmitted older packet carries an outdated window
  if (seq_diff(seq, s->rwnd_seq) >= 0) {
    s->send_rwnd = rwnd;
    s->rwnd_seq = seq;
  }

  uint64_t now = hs_now_ms();
  bool progress = false;
  while (s->out_head && seq_diff(s->out_head->seq, ack) < 0) {
    hs_udx_pkt_t *p = s->out_head;
    s->out_head = p->next;
    if (!s->out_head) s->out_tail = NULL;
    if (!p->sacked) {
      delivered(s, p, now);
      s->queued_bytes -= p->len - HS_UDX_HEADER_SIZE;
    }
    if (p->type & HS_UDX_END) s->ended = true;
    free(p);
    progress = true;
  }
  if (seq_diff(ack, s->remote_acked) > 0) s->remote_acked = ack;

  for (int i = 0; i < nsacks; i++) {
    uint32_t start = get32(sacks + 8 * i);
    uint32_t end = get32(sacks + 8 * i + 4);
    if (seq_diff(start, ack) < 0 || seq_diff(end, s->seq) > 0 || seq_diff(end, start) <= 0) continue;
    for (hs_udx_pkt_t *p = s->out_head; p; p = p->next) {
      if (seq_diff(p->seq, end) >= 0) break;
      if (seq_diff(p->seq, start) >= 0 && !p->sacked && p->sent) {
        delivered(s, p, now);
        p->sacked = true;
        s->queued_bytes -= p->len - HS_UDX_HEADER_SIZE;
        progress = true;
      }
    }
  }

  if (progress) {
    s->rto_count = 0;
    s->rto = base_rto(s);
  }

  rack_detect(s);

  bool outstanding = false;
  for (hs_udx_pkt_t *p = s->out_head; p; p = p->next) {
    if (p->sent && !p->sacked) {
      outstanding = true;
      break;
    }
  }
  if (!outstanding) {
    hs_timer_stop(&s->rto_timer);
    hs_timer_stop(&s->rack_timer);
  } else if (progress) {
    hs_timer_start(&s->rto_timer, s->rto);
  }
}

bool hs_udx_on_packet(hs_udx_t *udx, hs_udp_t *sock, const hs_addr_t *from, uint8_t *buf, size_t len) {
  if (len < HS_UDX_HEADER_SIZE || buf[0] != HS_UDX_MAGIC || buf[1] != HS_UDX_VERSION) return false;

  uint8_t type = buf[2];
  uint8_t data_offset = buf[3];
  uint32_t local_id = get32(buf + 4);
  uint32_t rwnd = get32(buf + 8);
  uint32_t seq = get32(buf + 12);
  uint32_t ack = get32(buf + 16);

  hs_udx_stream_t *s = find(udx, local_id);
  if (!s || s->dead) return true;
  if (debug_drop()) return true;

  if (s->socket != sock && s->on_firewall) {
    if (s->on_firewall(s, sock, from)) return true;
    if (s->dead) return true;
  }
  if (!s->connected) return true;
  s->packets_rx++;
  s->last_rx = hs_now_ms();

  const uint8_t *sacks = buf + HS_UDX_HEADER_SIZE;
  int nsacks = 0;
  size_t payload_len = len - HS_UDX_HEADER_SIZE;
  if (type & HS_UDX_SACK) {
    size_t hl = (data_offset > 0 && data_offset < payload_len) ? data_offset : payload_len;
    nsacks = (int) (hl / 8);
  }

  if (type & HS_UDX_HEARTBEAT) {
    send_ack(s);
    return true;
  }

  uint8_t *data = buf + HS_UDX_HEADER_SIZE;
  size_t dlen = payload_len;
  if (data_offset) {
    if (data_offset > dlen) return true;
    data += data_offset;
    dlen -= data_offset;
  }

  if (seq_diff(seq, s->ack) >= 0) {
    if (type & (HS_UDX_DATA | HS_UDX_END)) {
      if (seq == s->ack) {
        deliver(s, type, data, dlen);
        if (s->dead) return true;
      } else if (seq_diff(seq, s->ack) < HS_UDX_WINDOW) {
        int slot = seq % HS_UDX_WINDOW;
        if (!s->ooo[slot]) {
          s->ooo[slot] = malloc(dlen ? dlen : 1);
          if (s->ooo[slot]) {
            memcpy(s->ooo[slot], data, dlen);
            s->ooo_len[slot] = (uint16_t) dlen;
            s->ooo_type[slot] = type;
          }
        }
      }
    }
    if (type & HS_UDX_END) {
      s->remote_ending = true;
      s->remote_end_seq = seq;
    }
    if (type & HS_UDX_DESTROY) {
      stream_close(s, HS_UDX_ERR_RESET);
      return true;
    }
  }

  if ((type & HS_UDX_MESSAGE) && s->on_message) {
    s->on_message(s, data, dlen);
    if (s->dead) return true;
  }

  // drain the out of order buffer
  while (s->ooo[s->ack % HS_UDX_WINDOW]) {
    int slot = s->ack % HS_UDX_WINDOW;
    uint8_t *d = s->ooo[slot];
    s->ooo[slot] = NULL;
    deliver(s, s->ooo_type[slot], d, s->ooo_len[slot]);
    free(d);
    if (s->dead) return true;
  }

  process_acks(s, seq, ack, rwnd, sacks, nsacks);
  if (s->dead) return true;

  if (type & (HS_UDX_DATA | HS_UDX_END)) send_ack(s);

  check_end(s);
  if (s->dead) return true;

  flush(s);

  if (s->want_drain && s->queued_bytes < HS_UDX_MAX_QUEUED / 2) {
    s->want_drain = false;
    if (s->on_drain) s->on_drain(s);
    if (s->dead) return true;
  }

  if (s->ended && s->remote_ended) stream_close(s, 0);
  return true;
}
