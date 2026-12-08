// HyperDHT node setup, encrypted connections and the client connect flow
// (port of hyperdht lib/connect.js)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sodium.h>

#include "hs_hyperdht.h"

#include "hs_log.h"

#define KEEPALIVE_MS 5000
// Both ends send a keepalive after 5 s without writes (this port and Node's HyperDHT), so a
// connection that has received nothing at all (data, acks or window probes) for this long is
// dead: the peer went away or the network path is gone.
#ifndef HS_CONN_IDLE_TIMEOUT_MS
#define HS_CONN_IDLE_TIMEOUT_MS 20000
#endif
// We split writes into frames of at most this size (the receiver buffers a whole frame).
#ifndef HS_MAX_SEND_FRAME
#define HS_MAX_SEND_FRAME 16384
#endif
#define MAX_FRAME_PLAIN HS_MAX_SEND_FRAME
#define MAX_PARALLEL_HANDSHAKES 2

// node1-3.hyperdht.org:49737
const hs_addr_t HS_PUBLIC_BOOTSTRAP[3] = {
  {.host = 88 | (99 << 8) | (3 << 16) | ((uint32_t) 86 << 24), .port = 49737},
  {.host = 142 | (93 << 8) | (90 << 16) | ((uint32_t) 113 << 24), .port = 49737},
  {.host = 138 | (68 << 8) | (147 << 16) | ((uint32_t) 8 << 24), .port = 49737},
};

const char *hs_strerror(int err) {
  switch (err) {
    case 0: return "ok";
    case HS_E_PEER_NOT_FOUND: return "PEER_NOT_FOUND";
    case HS_E_CONNECTION_FAILED: return "PEER_CONNECTION_FAILED";
    case HS_E_HANDSHAKE_INVALID: return "HANDSHAKE_INVALID";
    case HS_E_SERVER_ERROR: return "SERVER_ERROR";
    case HS_E_CANNOT_HOLEPUNCH: return "CANNOT_HOLEPUNCH";
    case HS_E_HOLEPUNCH_ABORTED: return "HOLEPUNCH_ABORTED";
    case HS_E_HOLEPUNCH_TIMEOUT: return "HOLEPUNCH_PROBE_TIMEOUT";
    case HS_E_DOUBLE_RANDOM_NAT: return "HOLEPUNCH_DOUBLE_RANDOMIZED_NATS";
    case HS_E_TIMEOUT: return "CONNECT_TIMEOUT";
    case HS_E_STREAM: return "STREAM_ERROR";
    case HS_E_PEER_BUSY: return "PEER_BUSY";
    case HS_UDX_ERR_RESET: return "ECONNRESET";
    case HS_UDX_ERR_TIMEOUT: return "ETIMEDOUT";
    case HS_UDX_ERR_NOMEM: return "ENOMEM";
    default: return "error";
  }
}

// ---- node ------------------------------------------------------------------------

static bool on_dht_request(hs_dht_t *dht, const hs_dht_request_t *req) {
  return hs__server_on_request(dht->data, req);
}

static void on_dht_ready(hs_dht_t *dht) {
  hs_hyperdht_t *hd = dht->data;
  hs__server_on_bootstrapped(hd);
  if (hd->on_ready) hd->on_ready(hd);
}

int hs_hyperdht_init(hs_hyperdht_t *hd, hs_loop_t *loop, const hs_hyperdht_opts_t *opts) {
  hs_hyperdht_opts_t def = {0};
  if (!opts) opts = &def;
  void (*ready)(hs_hyperdht_t *) = hd->on_ready;
  void *data = hd->data;
  memset(hd, 0, sizeof(*hd));
  hd->on_ready = ready;
  hd->data = data;
  if (hs_crypto_init() != 0) return -1;
  hd->loop = loop;
  hd->connect_timeout_ms = opts->connect_timeout_ms ? opts->connect_timeout_ms : 40000; // random probing alone takes 35 s
  hd->lan = true;
  hd->local_ip = hs_local_ipv4();
  if (opts->keypair) hd->default_keypair = *opts->keypair;
  else hs_keypair_generate(&hd->default_keypair);
  const hs_addr_t *bs = opts->bootstrap ? opts->bootstrap : HS_PUBLIC_BOOTSTRAP;
  int nbs = opts->bootstrap ? opts->nbootstrap : 3;
  hd->dht.on_ready = on_dht_ready; // set before init: hs_dht_init memsets, so assign after
  if (hs_dht_init(&hd->dht, loop, bs, nbs, opts->port) != 0) return -1;
  hd->dht.on_ready = on_dht_ready;
  hd->dht.data = hd;
  hd->dht.on_request = on_dht_request;
  hd->dht.on_raw = hs__puncher_on_raw;
  return 0;
}

void hs_hyperdht_destroy(hs_hyperdht_t *hd) {
  while (hd->servers) hs_server_close(hd->servers);
  while (hd->conns) hs_conn_destroy(hd->conns);
  hs_dht_destroy(&hd->dht);
}

// ---- connection core ----------------------------------------------------------------

static void cancel_requests(hs_conn_t *c) {
  hs_dht_req_t *r = c->hd->dht.requests;
  while (r) {
    hs_dht_req_t *next = r->next;
    if (r->ctx == c) hs_dht_request_cancel(r);
    r = next;
  }
  c->hp_req = NULL;
  c->lan_ping = NULL;
  c->handshakes_inflight = 0;
}

static void on_conn_free(hs_timer_t *t) {
  free(t->data);
}

static void conn_unlink(hs_conn_t *c) {
  hs_conn_t **p = &c->hd->conns;
  while (*p) {
    if (*p == c) {
      *p = c->next;
      break;
    }
    p = &(*p)->next;
  }
}

static void conn_close(hs_conn_t *c, int err) {
  if (c->state == HS_CONN_CLOSED) return;
  bool was_open = c->state == HS_CONN_OPEN;
  c->state = HS_CONN_CLOSED;
  c->error = err;
  if (c->query) {
    hs_dht_query_destroy(c->query);
    c->query = NULL;
  }
  cancel_requests(c);
  if (c->puncher) {
    c->puncher->on_abort = NULL;
    c->puncher->on_connect = NULL;
    hs__puncher_destroy(c->puncher);
    c->puncher = NULL;
  }
  hs_timer_stop(&c->timeout);
  hs_timer_stop(&c->sleep_timer);
  hs_timer_stop(&c->keepalive);
  if (c->stream) {
    hs_udx_stream_t *s = c->stream;
    c->stream = NULL;
    s->data = NULL;
    hs_udp_t *sock = s->socket;
    hs_udx_stream_destroy(s);
    // puncher sockets are owned by the connection once connected
    if (sock && sock != c->hd->dht.socket && sock->data2 == NULL) hs_udp_close(sock);
  }
  if (c->ss_ready || c->ss.frame) hs_ss_free(&c->ss);
  if (c->server && c->hp_id >= 0 && c->hp_id < HS_SERVER_MAX_SLOTS && c->server->slots[c->hp_id] == c) {
    c->server->slots[c->hp_id] = NULL;
  }
  free(c->srv_reply);
  c->srv_reply = NULL;
  conn_unlink(c);
  (void) was_open;
  if (c->cb.on_close) c->cb.on_close(c, err);
  c->sleep_timer.cb = on_conn_free;
  c->sleep_timer.data = c;
  hs_timer_start(&c->sleep_timer, 0);
}

void hs__conn_fail(hs_conn_t *c, int err) {
  HS_LOG("conn fail %s\n", hs_strerror(err));
  conn_close(c, err);
}

void hs_conn_destroy(hs_conn_t *c) {
  conn_close(c, 0);
}

static void on_connect_timeout(hs_timer_t *t) {
  hs_conn_t *c = t->data;
  if (c->state != HS_CONN_OPEN) hs__conn_fail(c, HS_E_TIMEOUT);
}

static void on_sleep_timer(hs_timer_t *t) {
  hs_conn_t *c = t->data;
  void (*cb)(hs_conn_t *) = c->sleep_cb;
  c->sleep_cb = NULL;
  if (cb && c->state != HS_CONN_CLOSED) cb(c);
}

static void conn_sleep(hs_conn_t *c, uint32_t ms, void (*cb)(hs_conn_t *c)) {
  c->sleep_cb = cb;
  hs_timer_start(&c->sleep_timer, ms);
}

static void send_frame(hs_conn_t *c, const uint8_t *data, size_t len, int *res) {
  uint8_t stackbuf[3 + 256 + HS_SS_ABYTES];
  uint8_t *buf = len <= 256 ? stackbuf : malloc(len + 3 + HS_SS_ABYTES);
  if (!buf) {
    *res = -1;
    return;
  }
  size_t n = hs_ss_encrypt(&c->ss, data, len, buf);
  int r = hs_udx_stream_write_uncapped(c->stream, buf, n); // the caller checked the cap
  if (r < *res) *res = r;
  if (buf != stackbuf) free(buf);
  c->last_write = hs_now_ms();
}

static void on_keepalive(hs_timer_t *t) {
  hs_conn_t *c = t->data;
  if (c->state != HS_CONN_OPEN && c->state != HS_CONN_CONNECTING) return;
  if (HS_CONN_IDLE_TIMEOUT_MS && c->stream && hs_now_ms() - c->stream->last_rx > HS_CONN_IDLE_TIMEOUT_MS) {
    conn_close(c, HS_UDX_ERR_TIMEOUT);
    return;
  }
  if (!c->ended_local && c->stream && hs_now_ms() - c->last_write >= KEEPALIVE_MS) {
    int r = 1;
    send_frame(c, NULL, 0, &r);
  }
  hs_timer_start(&c->keepalive, KEEPALIVE_MS);
}

static void ss_on_data(void *ctx, const uint8_t *data, size_t len) {
  hs_conn_t *c = ctx;
  if (c->state == HS_CONN_OPEN && c->cb.on_data) c->cb.on_data(c, data, len);
}

static void stream_on_data(hs_udx_stream_t *s, const uint8_t *data, size_t len) {
  hs_conn_t *c = s->data;
  if (!c) return;
  bool was_ready = c->ss.pull_ready;
  // feed; the first frame is the remote stream header. Track opening while feeding.
  size_t off = 0;
  if (!was_ready) {
    // feed byte ranges until the header is consumed, so data in the same packet is delivered after on_open
    while (off < len && !c->ss.pull_ready) {
      if (hs_ss_feed(&c->ss, data + off, 1, ss_on_data, c) != 0) {
        hs__conn_fail(c, HS_E_STREAM);
        return;
      }
      off++;
    }
    if (c->ss.pull_ready) {
      c->state = HS_CONN_OPEN;
      c->opened_at = hs_now_ms();
      hs_timer_stop(&c->timeout);
      if (c->cb.on_open) c->cb.on_open(c);
      if (c->state == HS_CONN_CLOSED) return;
    }
  }
  if (off < len && hs_ss_feed(&c->ss, data + off, len - off, ss_on_data, c) != 0) {
    if (c->state != HS_CONN_CLOSED) hs__conn_fail(c, HS_E_STREAM);
  }
}

static void stream_on_message(hs_udx_stream_t *s, const uint8_t *data, size_t len) {
  hs_conn_t *c = s->data;
  if (!c || !c->ss_ready || c->state != HS_CONN_OPEN) return;
  uint8_t buf[HS_UDX_MAX_PAYLOAD];
  if (len > sizeof(buf)) return;
  memcpy(buf, data, len);
  const uint8_t *plain;
  size_t plen;
  if (hs_ss_unbox_message(&c->ss, buf, len, &plain, &plen) == 0 && c->cb.on_message) c->cb.on_message(c, plain, plen);
}

static void stream_on_end(hs_udx_stream_t *s) {
  hs_conn_t *c = s->data;
  if (!c) return;
  c->remote_ended = true;
  if (c->cb.on_end) c->cb.on_end(c);
}

static void stream_on_drain(hs_udx_stream_t *s) {
  hs_conn_t *c = s->data;
  if (c && c->cb.on_drain) c->cb.on_drain(c);
}

static void stream_on_close(hs_udx_stream_t *s, int err) {
  hs_conn_t *c = s->data;
  if (!c) return;
  c->stream = NULL;
  conn_close(c, err ? err : (c->state == HS_CONN_OPEN ? 0 : HS_E_STREAM));
}

// The remote reached us on a socket/address before we called connect (e.g. a server
// replying through our puncher socket): adopt it.
static bool stream_on_firewall(hs_udx_stream_t *s, hs_udp_t *sock, const hs_addr_t *from) {
  hs_conn_t *c = s->data;
  if (!c || !c->handshaked || s->connected) return s->connected ? false : true;
  hs__conn_on_socket(c, sock, from);
  return false;
}

hs_conn_t *hs__conn_alloc(hs_hyperdht_t *hd, bool initiator) {
  hs_conn_t *c = calloc(1, sizeof(*c));
  if (!c) return NULL;
  c->hd = hd;
  c->is_initiator = initiator;
  c->hp_id = -1;
  c->started_at = hs_now_ms();
  c->stream = hs_udx_stream_new_random(&hd->dht.udx);
  if (!c->stream) {
    free(c);
    return NULL;
  }
  c->stream->data = c;
  c->stream->on_data = stream_on_data;
  c->stream->on_message = stream_on_message;
  c->stream->on_end = stream_on_end;
  c->stream->on_drain = stream_on_drain;
  c->stream->on_close = stream_on_close;
  c->stream->on_firewall = stream_on_firewall;
  randombytes_buf(c->local_secret, 32);
  hs_timer_init(hd->loop, &c->timeout, on_connect_timeout, c);
  hs_timer_init(hd->loop, &c->sleep_timer, on_sleep_timer, c);
  hs_timer_init(hd->loop, &c->keepalive, on_keepalive, c);
  hs_timer_start(&c->timeout, hd->connect_timeout_ms);
  c->next = hd->conns;
  hd->conns = c;
  return c;
}

void hs__conn_on_socket(hs_conn_t *c, hs_udp_t *sock, const hs_addr_t *addr) {
  if (c->state == HS_CONN_CLOSED || !c->stream || c->stream->connected) return;
  HS_LOG("conn on socket\n");
  // if the puncher found the path, its socket now belongs to the stream
  if (c->puncher) {
    hs_puncher_t *p = c->puncher;
    c->puncher = NULL;
    p->on_abort = NULL;
    p->on_connect = NULL;
    hs__puncher_adopt_socket(p, sock);
    hs__puncher_destroy(p);
  }
  if (c->query) {
    hs_dht_query_destroy(c->query);
    c->query = NULL;
  }
  cancel_requests(c);
  hs_timer_stop(&c->sleep_timer);

  if (hs_udx_stream_connect(c->stream, sock, c->remote_payload.udx_id, addr) != 0) {
    hs__conn_fail(c, HS_E_STREAM);
    return;
  }
  uint8_t hdr[3 + HS_SS_IDHEADER];
  hs_ss_init(&c->ss, c->is_initiator, c->tx, c->rx, c->hash, hdr);
#ifdef HS_SS_MAX_FRAME
  c->ss.max_frame = HS_SS_MAX_FRAME;
#else
  c->ss.max_frame = 16 * 1024 * 1024 - 1;
#endif
  c->ss_ready = true;
  c->state = HS_CONN_CONNECTING;
  if (c->server) {
    hs__server_on_conn_socket(c); // hands the connection to the user
    if (c->state == HS_CONN_CLOSED) return; // rejected (e.g. a duplicate)
  }
  hs_udx_stream_write(c->stream, hdr, sizeof(hdr));
  c->last_write = hs_now_ms();
  c->stream->last_rx = c->last_write; // idle clock starts now
  hs_timer_start(&c->keepalive, KEEPALIVE_MS);
}

// All or nothing: returns -1 without sending anything if the connection is not open or its
// send queue is over the hard limit (the caller may retry after on_drain).
int hs_conn_write(hs_conn_t *c, const uint8_t *data, size_t len) {
  if (c->state != HS_CONN_OPEN || c->ended_local || !c->stream) return -1;
  size_t frames = (len + MAX_FRAME_PLAIN - 1) / MAX_FRAME_PLAIN;
  if (!hs_udx_stream_writable(c->stream, len + frames * (3 + HS_SS_ABYTES))) return -1;
  int res = 1;
  while (len > 0) {
    size_t n = len > MAX_FRAME_PLAIN ? MAX_FRAME_PLAIN : len;
    send_frame(c, data, n, &res);
    if (res < 0) return -1;
    data += n;
    len -= n;
  }
  return res;
}

int hs_conn_send_message(hs_conn_t *c, const uint8_t *data, size_t len) {
  if (c->state != HS_CONN_OPEN || !c->stream || len + 24 > HS_UDX_MAX_PAYLOAD) return -1;
  uint8_t buf[HS_UDX_MAX_PAYLOAD];
  size_t n = hs_ss_box_message(&c->ss, data, len, buf);
  return hs_udx_stream_send_message(c->stream, buf, n);
}

void hs_conn_pause(hs_conn_t *c) {
  if (c->stream) hs_udx_stream_pause(c->stream);
}

void hs_conn_resume(hs_conn_t *c) {
  if (c->stream) hs_udx_stream_resume(c->stream);
}

void hs_conn_end(hs_conn_t *c) {
  if (c->ended_local || !c->stream || c->state == HS_CONN_CLOSED) return;
  c->ended_local = true;
  hs_udx_stream_end(c->stream);
}

// ---- client: holepunching ---------------------------------------------------------------

static void probe_round(hs_conn_t *c, bool retry);
static void round_punch(hs_conn_t *c);

static void on_hp_reply(hs_dht_t *dht, const hs_dht_reply_t *r, int err, void *ctx) {
  hs_conn_t *c = ctx;
  c->hp_req = NULL;
  if (c->state != HS_CONN_HOLEPUNCHING) return;
  if (err) {
    hs__conn_fail(c, HS_E_HOLEPUNCH_ABORTED);
    return;
  }
  hs_msg_holepunch_t hp;
  if (!r->value || !hs_msg_holepunch_decode(r->value, r->value_len, &hp) || hp.mode != HS_MODE_REPLY) {
    hs__conn_fail(c, HS_E_HOLEPUNCH_ABORTED);
    return;
  }
  uint8_t box[512];
  if (hp.payload_len > sizeof(box)) {
    hs__conn_fail(c, HS_E_HOLEPUNCH_ABORTED);
    return;
  }
  memcpy(box, hp.payload, hp.payload_len);
  uint8_t *plain;
  int pl = hs_secure_unbox(c->holepunch_secret, box, hp.payload_len, &plain);
  hs_holepunch_payload_t rp;
  if (pl < 0 || !hs_holepunch_payload_decode(plain, pl, &rp)) {
    hs__conn_fail(c, HS_E_HOLEPUNCH_ABORTED);
    return;
  }
  if (rp.error != HS_ERROR_NONE) {
    hs__conn_fail(c, rp.error == HS_ERROR_TRY_LATER ? HS_E_PEER_BUSY : HS_E_HOLEPUNCH_ABORTED);
    return;
  }
  hs_hp_pending_t *h = &c->hp_pending;
  bool echoed = h->has_token && rp.has_remote_token && sodium_memcmp(rp.remote_token, h->token, 32) == 0;
  hs__puncher_update_remote(c->puncher, &rp, echoed ? h->peer_address.host : 0);
  h->cb(c, &rp, r);
}

static bool update_holepunch(hs_conn_t *c, const hs_addr_t *peer_address, const hs_addr_t *relay,
                             const hs_holepunch_payload_t *pl, hs_hp_reply_cb cb) {
  uint8_t plain[256], boxed[256 + 40], msg[400];
  size_t pn = hs_holepunch_payload_encode(pl, plain, sizeof(plain));
  if (!pn) return false;
  size_t bn = hs_secure_box(c->holepunch_secret, plain, pn, boxed);
  hs_msg_holepunch_t hp = {
    .mode = HS_MODE_FROM_CLIENT,
    .id = c->remote_payload.holepunch_id,
    .payload = boxed,
    .payload_len = bn,
    .has_peer_address = true,
    .peer_address = *peer_address,
  };
  size_t mn = hs_msg_holepunch_encode(&hp, msg, sizeof(msg));
  if (!mn) return false;
  c->hp_pending.cb = cb;
  c->hp_pending.peer_address = *peer_address;
  c->hp_pending.has_token = pl->has_token;
  if (pl->has_token) memcpy(c->hp_pending.token, pl->token, 32);
  hs_udp_t *sock = c->puncher ? c->puncher->socket : NULL;
  if (cb) {
    c->hp_req = hs_dht_request(&c->hd->dht, relay, sock, false, HS_CMD_PEER_HOLEPUNCH, c->target, NULL, msg, mn, 3,
                               on_hp_reply, c);
    return c->hp_req != NULL;
  }
  hs_dht_request(&c->hd->dht, relay, sock, false, HS_CMD_PEER_HOLEPUNCH, c->target, NULL, msg, mn, 0, NULL, NULL);
  return true;
}

static void hp_abort(hs_conn_t *c, int err) {
  hs_holepunch_payload_t pl = {.error = HS_ERROR_ABORTED, .round = c->round++};
  update_holepunch(c, &c->server_relay.peer_address, &c->server_relay.relay_address, &pl, NULL);
  hs__conn_fail(c, err);
}

static void fill_payload(hs_conn_t *c, hs_holepunch_payload_t *pl) {
  memset(pl, 0, sizeof(*pl));
  pl->error = HS_ERROR_NONE;
  pl->firewall = c->puncher->firewall;
  pl->round = c->round++;
  if (c->puncher->naddresses > 0) {
    pl->has_addresses = true;
    pl->naddresses = c->puncher->naddresses;
    memcpy(pl->addresses, c->puncher->addresses, sizeof(hs_addr_t) * pl->naddresses);
  }
}

static void on_punch_reply(hs_conn_t *c, const hs_holepunch_payload_t *rp, const hs_dht_reply_t *r) {
  if (!c->puncher->remote_holepunching) {
    hs__conn_fail(c, HS_E_HOLEPUNCH_ABORTED); // REMOTE_NOT_HOLEPUNCHING
    return;
  }
  if (!hs__puncher_punch(c->puncher)) {
    hs__conn_fail(c, HS_E_CANNOT_HOLEPUNCH); // REMOTE_NOT_HOLEPUNCHABLE
  }
  // now we wait for a probe from the remote (puncher on_connect) or puncher abort
}

static void round_punch(hs_conn_t *c) {
  hs_puncher_t *p = c->puncher;
  p->frozen = true;
  bool random = p->remote_firewall >= HS_FIREWALL_RANDOM || p->firewall >= HS_FIREWALL_RANDOM;
  if (random && (c->hd->random_punches >= 1 || hs_now_ms() - c->hd->last_random_punch < 20000) &&
      c->hd->last_random_punch != 0) {
    hs__conn_fail(c, HS_E_PEER_BUSY); // our own random punch budget is used up: try later
    return;
  }
  hs_holepunch_payload_t pl;
  fill_payload(c, &pl);
  pl.punching = true;
  pl.has_token = true;
  hs_holepunch_token(c->local_secret, c->server_address.host, pl.token);
  if (c->has_remote_token) {
    pl.has_remote_token = true;
    memcpy(pl.remote_token, c->remote_token, 32);
  }
  if (!update_holepunch(c, &c->server_address, &c->relay_address, &pl, on_punch_reply)) {
    hs__conn_fail(c, HS_E_HOLEPUNCH_ABORTED);
  }
}

static void after_probe_analyzed(hs_puncher_t *p);

static void probe_continue(hs_conn_t *c) {
  hs__puncher_analyze(c->puncher, after_probe_analyzed);
}

static void after_probe_analyzed(hs_puncher_t *p) {
  hs_conn_t *c = p->data;
  if (!c || c->state != HS_CONN_HOLEPUNCHING) return;
  HS_LOG("client: analyzed local=%u remote=%u has_token=%d retry=%d\n", (unsigned) p->firewall, (unsigned) p->remote_firewall,
         c->has_remote_token, c->probe_retry);
  bool unstable = (p->remote_firewall >= HS_FIREWALL_RANDOM && p->firewall >= HS_FIREWALL_RANDOM) ||
                  p->firewall == HS_FIREWALL_UNKNOWN;
  if ((unstable || p->remote_firewall == HS_FIREWALL_UNKNOWN || !c->has_remote_token) && c->probe_retry) {
    probe_round(c, false);
    return;
  }
  if (p->remote_firewall == HS_FIREWALL_UNKNOWN || p->firewall == HS_FIREWALL_UNKNOWN) {
    hp_abort(c, HS_E_HOLEPUNCH_TIMEOUT);
    return;
  }
  if (p->remote_firewall >= HS_FIREWALL_RANDOM && p->firewall >= HS_FIREWALL_RANDOM) {
    hp_abort(c, HS_E_DOUBLE_RANDOM_NAT);
    return;
  }
  round_punch(c);
}

static void on_probe_reply(hs_conn_t *c, const hs_holepunch_payload_t *rp, const hs_dht_reply_t *r) {
  if (rp->has_token) {
    memcpy(c->remote_token, rp->token, 32);
    c->has_remote_token = true;
  }
  // the reply travelled through our puncher socket: it is a NAT sample
  hs__puncher_nat_add(c->puncher, &r->to, &r->from);
  if (c->puncher->remote_firewall == HS_FIREWALL_UNKNOWN) {
    conn_sleep(c, 1000, probe_continue);
    return;
  }
  probe_continue(c);
}

static void probe_round(hs_conn_t *c, bool retry) {
  c->probe_retry = retry;
  // open a low-ttl session towards what we think the server address is ("fast open")
  hs__puncher_open_session(c->puncher, &c->server_address);
  hs_holepunch_payload_t pl;
  fill_payload(c, &pl);
  pl.has_remote_address = true;
  pl.remote_address = c->server_address;
  if (!update_holepunch(c, &c->server_relay.peer_address, &c->server_relay.relay_address, &pl, on_probe_reply)) {
    hs__conn_fail(c, HS_E_HOLEPUNCH_ABORTED);
  }
}

static void puncher_on_connect(hs_puncher_t *p, const hs_addr_t *from) {
  hs_conn_t *c = p->data;
  if (!c) return;
  hs__conn_on_socket(c, p->socket, from);
}

static void puncher_on_abort(hs_puncher_t *p) {
  hs_conn_t *c = p->data;
  if (!c || c->puncher != p) return;
  c->puncher = NULL;
  hs__conn_fail(c, HS_E_CANNOT_HOLEPUNCH);
}

static void start_holepunch(hs_conn_t *c) {
  c->state = HS_CONN_HOLEPUNCHING;
  c->puncher = hs__puncher_new(c->hd, true, c->remote_payload.firewall);
  if (!c->puncher) {
    hs__conn_fail(c, HS_E_HOLEPUNCH_ABORTED);
    return;
  }
  c->puncher->data = c;
  c->puncher->on_connect = puncher_on_connect;
  c->puncher->on_abort = puncher_on_abort;
  // pick the relay the server announced through that matches ours, else the first
  c->server_relay = c->remote_payload.relays[0];
  for (size_t i = 0; i < c->remote_payload.nrelays; i++) {
    if (hs_addr_eq(&c->remote_payload.relays[i].relay_address, &c->relay_address)) {
      c->server_relay = c->remote_payload.relays[i];
      break;
    }
  }
  probe_round(c, true);
}

// ---- client: LAN shortcut ------------------------------------------------------------------

static void on_lan_pong(hs_dht_t *dht, const hs_dht_reply_t *r, int err, void *ctx) {
  hs_conn_t *c = ctx;
  c->lan_ping = NULL;
  if (err || c->state == HS_CONN_CLOSED || (c->stream && c->stream->connected)) return;
  c->hd->stats.lan++;
  hs__conn_on_socket(c, c->hd->dht.socket, &r->from);
}

static bool match_prefix(uint32_t a, uint32_t b, int bytes) {
  return memcmp(&a, &b, bytes) == 0;
}

static bool try_lan(hs_conn_t *c) {
  hs_addr_t cands[HS_MAX_ADDRS];
  int n = 0;
  for (size_t i = 0; i < c->remote_payload.naddresses4; i++) {
    if (!hs__is_reserved(c->remote_payload.addresses4[i].host)) cands[n++] = c->remote_payload.addresses4[i];
  }
  if (n == 0) return false;
  hs_addr_t best = cands[0];
  int best_score = 0;
  for (int i = 0; i < n; i++) {
    for (int b = 3; b >= 1; b--) {
      if (match_prefix(cands[i].host, c->hd->local_ip, b) && b > best_score) {
        best_score = b;
        best = cands[i];
      }
    }
  }
  c->lan_ping = hs_dht_ping(&c->hd->dht, &best, NULL, 1, on_lan_pong, c);
  return c->lan_ping != NULL;
}

// ---- client: handshake ----------------------------------------------------------------------

static void connect_through(hs_conn_t *c, const hs_addr_t *relay);

static void on_find_peer_reply(hs_dht_query_t *q, const hs_dht_reply_t *r, void *ctx);
static void on_find_peer_done(hs_dht_query_t *q, int err, void *ctx);

static void start_lookup(hs_conn_t *c) {
  c->defer_query = false;
  c->query = hs_dht_query(&c->hd->dht, c->target, false, HS_CMD_FIND_PEER, NULL, 0, on_find_peer_reply,
                          on_find_peer_done, c);
  if (!c->query) c->query_done = true;
}

static void next_relay(hs_conn_t *c) {
  if (!c->handshaked && c->defer_query && c->handshakes_inflight == 0 && c->nrelay_queue == 0 &&
      c->state != HS_CONN_CLOSED) {
    start_lookup(c); // the direct addresses did not answer
    if (c->query) return;
  }
  while (c->nrelay_queue > 0 && c->handshakes_inflight < MAX_PARALLEL_HANDSHAKES && !c->handshaked) {
    hs_addr_t a = c->relay_queue[0];
    memmove(&c->relay_queue[0], &c->relay_queue[1], (c->nrelay_queue - 1) * sizeof(hs_addr_t));
    c->nrelay_queue--;
    connect_through(c, &a);
  }
  if (!c->handshaked && c->query_done && c->handshakes_inflight == 0 && c->nrelay_queue == 0 &&
      c->state != HS_CONN_CLOSED) {
    hs__conn_fail(c, c->attempts ? HS_E_CONNECTION_FAILED : HS_E_PEER_NOT_FOUND);
  }
}

static void on_handshake_reply(hs_dht_t *dht, const hs_dht_reply_t *r, int err, void *ctx) {
  hs_conn_t *c = ctx;
  c->handshakes_inflight--;
  if (c->handshaked || c->state == HS_CONN_CLOSED) return;
  if (err || !r->value) {
    next_relay(c);
    return;
  }
  hs_msg_handshake_t hs;
  if (!hs_msg_handshake_decode(r->value, r->value_len, &hs) || hs.mode != HS_MODE_REPLY || !hs.noise) {
    next_relay(c);
    return;
  }
  uint8_t payload[512];
  int pl = hs_noise_recv(&c->noise, hs.noise, hs.noise_len, payload, sizeof(payload));
  if (pl < 0) {
    next_relay(c);
    return;
  }
  hs_noise_payload_t *rp = &c->remote_payload;
  if (!hs_noise_payload_decode(payload, pl, rp) || rp->version != 1) {
    hs__conn_fail(c, HS_E_SERVER_ERROR);
    return;
  }
  if (rp->error == HS_ERROR_TRY_LATER) {
    hs__conn_fail(c, HS_E_PEER_BUSY);
    return;
  }
  if (rp->error != HS_ERROR_NONE || !rp->has_udx) {
    hs__conn_fail(c, HS_E_SERVER_ERROR);
    return;
  }

  c->handshaked = true;
  memcpy(c->tx, c->noise.tx, 32);
  memcpy(c->rx, c->noise.rx, 32);
  memcpy(c->hash, c->noise.hash, HS_HASH_LEN);
  hs_noise_holepunch_secret(c->hash, c->holepunch_secret);
  c->relayed = hs.has_peer_address;
  c->relay_address = r->from;
  c->server_address = hs.has_peer_address ? hs.peer_address : r->from;
  c->client_address = r->to;
  if (c->query) {
    hs_dht_query_destroy(c->query);
    c->query = NULL;
  }
  // stop other in-flight handshakes
  hs_dht_req_t *q = dht->requests;
  while (q) {
    hs_dht_req_t *next = q->next;
    if (q->ctx == c && q->cb == on_handshake_reply) {
      hs_dht_request_cancel(q);
      c->handshakes_inflight--;
    }
    q = next;
  }

  if (!c->relayed) {
    c->hd->stats.direct++;
    hs__conn_on_socket(c, r->socket, &r->from);
    return;
  }

  bool holepunchable = rp->has_holepunch && rp->nrelays > 0;
  if (rp->firewall == HS_FIREWALL_OPEN || !holepunchable) {
    hs_addr_t addr = c->server_address;
    for (size_t i = 0; i < rp->naddresses4; i++) {
      if (!hs__is_bogon(rp->addresses4[i].host)) {
        addr = rp->addresses4[i];
        break;
      }
    }
    // same NAT and not holepunchable: only the LAN path can work
    if (!holepunchable && c->hd->lan && c->client_address.host == c->server_address.host && rp->firewall != HS_FIREWALL_OPEN) {
      if (try_lan(c)) return;
      hs__conn_fail(c, HS_E_CANNOT_HOLEPUNCH);
      return;
    }
    c->hd->stats.punches_open++;
    hs__conn_on_socket(c, c->hd->dht.socket, &addr);
    return;
  }

  if (c->hd->lan && c->client_address.host == c->server_address.host) {
    try_lan(c); // races the holepunch below
  }
  start_holepunch(c);
}

static void connect_through(hs_conn_t *c, const hs_addr_t *relay) {
  for (int i = 0; i < c->nrelays_tried; i++) {
    if (hs_addr_eq(&c->relays_tried[i], relay)) return;
  }
  if (c->nrelays_tried < HS_CONN_MAX_RELAYS) c->relays_tried[c->nrelays_tried++] = *relay;
  else return;
  uint8_t msg[400];
  hs_msg_handshake_t hs = {.mode = HS_MODE_FROM_CLIENT, .noise = c->noise_msg1, .noise_len = c->noise_msg1_len};
  size_t n = hs_msg_handshake_encode(&hs, msg, sizeof(msg));
  c->attempts++;
  if (hs_dht_request(&c->hd->dht, relay, NULL, false, HS_CMD_PEER_HANDSHAKE, c->target, NULL, msg, n, 3,
                     on_handshake_reply, c)) {
    c->handshakes_inflight++;
  }
}

static void on_find_peer_reply(hs_dht_query_t *q, const hs_dht_reply_t *r, void *ctx) {
  hs_conn_t *c = ctx;
  if (!r->value || c->handshaked) return;
  hs_cenc_t s;
  hs_cenc_init(&s, (uint8_t *) r->value, 0, r->value_len);
  hs_peer_record_t rec;
  if (!hs_peer_record_decode(&s, &rec)) return;
  if (c->nrelay_queue < HS_CONN_MAX_RELAYS) c->relay_queue[c->nrelay_queue++] = r->from;
  next_relay(c);
}

static void on_find_peer_done(hs_dht_query_t *q, int err, void *ctx) {
  hs_conn_t *c = ctx;
  c->query = NULL;
  c->query_done = true;
  next_relay(c);
}

static void start_direct(hs_conn_t *c) {
  next_relay(c);
}

hs_conn_t *hs_connect(hs_hyperdht_t *hd, const uint8_t remote_public_key[32], const hs_keypair_t *keypair,
                      const hs_conn_callbacks_t *cb, void *data) {
  return hs_connect_ex(hd, remote_public_key, keypair, cb, data, NULL);
}

hs_conn_t *hs_connect_ex(hs_hyperdht_t *hd, const uint8_t remote_public_key[32], const hs_keypair_t *keypair,
                         const hs_conn_callbacks_t *cb, void *data, const hs_connect_opts_t *opts) {
  hs_conn_t *c = hs__conn_alloc(hd, true);
  if (!c) return NULL;
  if (cb) c->cb = *cb;
  c->data = data;
  c->keypair = keypair ? *keypair : hd->default_keypair;
  memcpy(c->remote_public_key, remote_public_key, 32);
  hs_hash(c->target, remote_public_key, 32);
  c->state = HS_CONN_FINDING;

  hs_noise_payload_t pl;
  memset(&pl, 0, sizeof(pl));
  pl.version = 1;
  pl.error = HS_ERROR_NONE;
  pl.firewall = HS_FIREWALL_UNKNOWN;
  if (hd->lan && hd->local_ip) {
    pl.addresses4[0].host = hd->local_ip;
    pl.addresses4[0].port = hd->dht.socket->port;
    pl.naddresses4 = 1;
  }
  pl.has_udx = true;
  pl.udx_id = c->stream->local_id;
  pl.udx_seq = 0;
  pl.has_secret_stream = true;
  uint8_t buf[256];
  size_t n = hs_noise_payload_encode(&pl, buf, sizeof(buf));
  hs_noise_init(&c->noise, true, &c->keypair, HS_NS_PEER_HANDSHAKE, 32, remote_public_key);
  int m = hs_noise_send(&c->noise, buf, n, c->noise_msg1, sizeof(c->noise_msg1));
  if (m < 0) {
    conn_close(c, HS_E_HANDSHAKE_INVALID);
    return NULL;
  }
  c->noise_msg1_len = (size_t) m;

  if (opts && opts->ndirect > 0) {
    for (int i = 0; i < opts->ndirect && c->nrelay_queue < HS_CONN_MAX_RELAYS; i++) {
      c->relay_queue[c->nrelay_queue++] = opts->direct[i];
    }
    if (opts->no_lookup) c->query_done = true;
    else c->defer_query = true;
    conn_sleep(c, 0, start_direct); // async, so no callback runs before we return
    return c;
  }
  start_lookup(c);
  return c;
}
