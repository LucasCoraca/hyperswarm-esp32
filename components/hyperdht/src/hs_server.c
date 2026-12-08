// HyperDHT server: announcing, accepting relayed handshakes and holepunching as the
// responder (port of hyperdht lib/server.js, lib/announcer.js and the server half of
// lib/router.js). The node is always ephemeral, so it never acts as a relay for others.
#include <stdlib.h>
#include <string.h>

#include <sodium.h>

#include "hs_hyperdht.h"

#include "hs_log.h"

#define PREPUNCH_TIMEOUT_MS 10000
#define RELAY_PING_MS 3000
#define REANNOUNCE_CYCLES 100 // ~5 minutes of relay pings
#define RTT_CANDIDATE_WINDOW 8
#define MIN_ACTIVE 3

static hs_server_t *server_by_target(hs_hyperdht_t *hd, const uint8_t *target) {
  for (hs_server_t *s = hd->servers; s; s = s->next) {
    // waiting_bootstrap: not announced yet (or offline), but reachable for direct (LAN) handshakes
    if ((s->listening || s->updating || s->waiting_bootstrap) && !s->closed && memcmp(s->target, target, 32) == 0) return s;
  }
  return NULL;
}

static bool is_server_relay(hs_server_t *s, const hs_addr_t *addr) {
  for (int i = 0; i < s->nrelays; i++) {
    if (hs_addr_eq(&s->relays[i].relay_address, addr)) return true;
  }
  return false;
}

// ---- announcer -------------------------------------------------------------------------

static void start_update(hs_server_t *s);

static void cancel_server_requests(hs_server_t *s) {
  hs_dht_req_t *r = s->hd->dht.requests;
  while (r) {
    hs_dht_req_t *next = r->next;
    if (r->ctx == s) hs_dht_request_cancel(r);
    r = next;
  }
  s->ping_inflight = 0;
  s->announcing = 0;
}

static void on_relay_pong(hs_dht_t *dht, const hs_dht_reply_t *r, int err, void *ctx) {
  hs_server_t *s = ctx;
  s->ping_inflight--;
  if (!err) s->ping_ok++;
}

static void on_refresh_tick(hs_timer_t *t) {
  hs_server_t *s = t->data;
  if (s->closed) return;
  if (s->updating) return; // the update restarts the timer when done
  // results of the previous cycle (pings time out after 1 s, the cycle is 3 s)
  int sent = s->ping_cycles > 0 ? s->nrelays : 0;
  bool refresh = false;
  if (s->ping_cycles > 0 && sent > 0 && s->ping_ok < (sent < MIN_ACTIVE ? sent : MIN_ACTIVE)) refresh = true;
  if (s->nrelays == 0 && s->ping_cycles > 0) refresh = true;
  if (s->ping_cycles >= REANNOUNCE_CYCLES) refresh = true;
  if (refresh) {
    HS_LOG("server: re-announcing (ok=%d/%d cycles=%d)\n", s->ping_ok, sent, s->ping_cycles);
    start_update(s);
    return;
  }
  // pinging the relays also keeps our NAT mapping towards them open
  s->ping_ok = 0;
  s->ping_cycles++;
  for (int i = 0; i < s->nrelays; i++) {
    if (hs_dht_ping(&s->hd->dht, &s->relays[i].relay_address, NULL, 0, on_relay_pong, s)) s->ping_inflight++;
  }
  hs_timer_start(&s->refresh_timer, RELAY_PING_MS);
}

static void update_done(hs_server_t *s) {
  s->updating = false;
  memcpy(s->relays, s->pending_relays, sizeof(s->relays));
  s->nrelays = s->npending_relays;
  s->last_announce = hs_now_ms();
  s->ping_cycles = 0;
  s->ping_ok = 0;
  HS_LOG("server: announced to %d relays\n", s->nrelays);
  hs_timer_start(&s->refresh_timer, RELAY_PING_MS);
  if (!s->listening) {
    s->listening = true;
    if (s->cb.on_listening) s->cb.on_listening(s);
  }
  if (s->cb.on_announced && !s->closed) s->cb.on_announced(s);
}

static void on_announce_reply(hs_dht_t *dht, const hs_dht_reply_t *r, int err, void *ctx) {
  hs_server_t *s = ctx;
  s->announcing--;
  if (!err && r->error == 0 && s->npending_relays < HS_SERVER_MAX_ANNOUNCE) {
    hs_relay_info_t *ri = &s->pending_relays[s->npending_relays++];
    ri->relay_address = r->from;
    ri->peer_address = r->to;
  }
  if (s->announcing == 0) update_done(s);
}

static int cmp_rtt(const void *a, const void *b) {
  const hs_dht_closest_t *x = a, *y = b;
  return (x->rtt > y->rtt) - (x->rtt < y->rtt);
}

static void commit(hs_server_t *s, const hs_dht_closest_t *node) {
  hs_peer_record_t peer = {0};
  memcpy(peer.public_key, s->keypair.public_key, 32);
  uint8_t peer_enc[64];
  size_t peer_len = hs_peer_record_encode(&peer, peer_enc, sizeof(peer_enc));
  uint8_t signable[64], sig[64];
  hs_announce_signable(HS_NS_ANNOUNCE, s->target, node->id, node->token, peer_enc, peer_len, signable);
  crypto_sign_detached(sig, NULL, signable, sizeof(signable), s->keypair.secret_key);
  uint8_t value[160];
  size_t n = hs_announce_encode(&peer, sig, value, sizeof(value));
  if (hs_dht_request(&s->hd->dht, &node->from, NULL, false, HS_CMD_ANNOUNCE, s->target, node->token, value, n, 3,
                     on_announce_reply, s)) {
    s->announcing++;
  }
}

static void on_update_query_done(hs_dht_query_t *q, int err, void *ctx) {
  hs_server_t *s = ctx;
  s->query = NULL;
  // pick the best: the closest RTT_CANDIDATE_WINDOW nodes, sorted by rtt, top 3
  hs_dht_closest_t best[RTT_CANDIDATE_WINDOW];
  int n = 0;
  for (int i = 0; i < q->nclosest && n < RTT_CANDIDATE_WINDOW; i++) {
    if (q->closest[i].has_token) best[n++] = q->closest[i];
  }
  qsort(best, n, sizeof(best[0]), cmp_rtt);
  if (n > HS_SERVER_MAX_ANNOUNCE) n = HS_SERVER_MAX_ANNOUNCE;
  s->npending_relays = 0;
  s->announcing = 0;
  for (int i = 0; i < n; i++) commit(s, &best[i]);
  if (s->announcing == 0) update_done(s); // nothing to announce to: retry on the next tick
}

static void start_update(hs_server_t *s) {
  if (s->closed) return;
  if (!s->hd->dht.bootstrapped) {
    s->waiting_bootstrap = true;
    return;
  }
  s->updating = true;
  hs_timer_stop(&s->refresh_timer);
  if (s->query) hs_dht_query_destroy(s->query);
  s->query = hs_dht_query(&s->hd->dht, s->target, false, HS_CMD_FIND_PEER, NULL, 0, NULL, on_update_query_done, s);
  if (!s->query) {
    s->updating = false;
    hs_timer_start(&s->refresh_timer, RELAY_PING_MS);
  }
}

void hs__server_on_bootstrapped(hs_hyperdht_t *hd) {
  for (hs_server_t *s = hd->servers; s; s = s->next) {
    if (s->waiting_bootstrap) {
      s->waiting_bootstrap = false;
      start_update(s);
    }
  }
}

hs_server_t *hs_server_create(hs_hyperdht_t *hd, const hs_server_callbacks_t *cb, void *data) {
  hs_server_t *s = calloc(1, sizeof(*s));
  if (!s) return NULL;
  s->hd = hd;
  if (cb) s->cb = *cb;
  s->data = data;
  hs_timer_init(hd->loop, &s->refresh_timer, on_refresh_tick, s);
  s->next = hd->servers;
  hd->servers = s;
  return s;
}

int hs_server_listen(hs_server_t *s, const hs_keypair_t *keypair) {
  if (s->closed || s->listening || s->updating || s->waiting_bootstrap) return -1;
  s->keypair = keypair ? *keypair : s->hd->default_keypair;
  for (hs_server_t *o = s->hd->servers; o; o = o->next) {
    if (o != s && !o->closed && memcmp(o->keypair.public_key, s->keypair.public_key, 32) == 0 &&
        (o->listening || o->updating || o->waiting_bootstrap)) {
      return -1; // KEYPAIR_ALREADY_USED
    }
  }
  hs_hash(s->target, s->keypair.public_key, 32);
  start_update(s);
  return 0;
}

void hs_server_close(hs_server_t *s) {
  if (s->closed) return;
  s->closed = true;
  s->listening = false;
  hs_timer_stop(&s->refresh_timer);
  if (s->query) {
    hs_dht_query_destroy(s->query);
    s->query = NULL;
  }
  cancel_server_requests(s);
  // handshakes that did not become connections yet die with the server
  for (int i = 0; i < HS_SERVER_MAX_SLOTS; i++) {
    hs_conn_t *c = s->slots[i];
    s->slots[i] = NULL;
    if (c) {
      c->server = NULL;
      if (!c->delivered) hs_conn_destroy(c);
    }
  }
  for (hs_conn_t *c = s->hd->conns; c; c = c->next) {
    if (c->server == s) c->server = NULL;
  }
  hs_server_t **p = &s->hd->servers;
  while (*p) {
    if (*p == s) {
      *p = s->next;
      break;
    }
    p = &(*p)->next;
  }
  free(s);
}

// ---- connections ------------------------------------------------------------------------

void hs__server_on_conn_socket(hs_conn_t *c) {
  hs_server_t *s = c->server;
  if (!s || c->delivered) return;
  c->delivered = true;
  // the handshake slot is free for the next client
  if (c->hp_id >= 0 && c->hp_id < HS_SERVER_MAX_SLOTS && s->slots[c->hp_id] == c) s->slots[c->hp_id] = NULL;
  c->hp_id = -1;
  c->srv_hp.active = false;
  if (s->cb.on_connection) s->cb.on_connection(s, c);
}

static void srv_puncher_on_connect(hs_puncher_t *p, const hs_addr_t *from) {
  hs_conn_t *c = p->data;
  if (!c) return;
  c->hd->stats.punches_consistent++;
  hs__conn_on_socket(c, p->socket, from);
}

static void srv_puncher_on_abort(hs_puncher_t *p) {
  hs_conn_t *c = p->data;
  if (!c || c->puncher != p) return;
  c->puncher = NULL;
  if (c->lan_pending) return; // the LAN path may still win; the prepunch timeout cleans up
  if (!c->stream || !c->stream->connected) hs__conn_fail(c, HS_E_CANNOT_HOLEPUNCH);
}

static void on_prepunch_timeout(hs_conn_t *c) {
  if (c->stream && c->stream->connected) return;
  HS_LOG("server: prepunch timeout\n");
  hs__conn_fail(c, HS_E_HOLEPUNCH_TIMEOUT);
}

static void setup_puncher(hs_conn_t *c) {
  if (c->puncher) return;
  c->puncher = hs__puncher_new(c->hd, false, c->remote_payload.firewall);
  if (!c->puncher) return;
  c->puncher->data = c;
  c->puncher->on_connect = srv_puncher_on_connect;
  c->puncher->on_abort = srv_puncher_on_abort;
}

static int free_slot(hs_server_t *s) {
  for (int i = 0; i < HS_SERVER_MAX_SLOTS; i++) {
    if (!s->slots[i]) return i;
  }
  return -1;
}

static bool lan_match(uint32_t mine, const hs_noise_payload_t *rp) {
  // Holepuncher.matchAddress: a private client address sharing a prefix with ours
  if (!mine) return false;
  for (size_t i = 0; i < rp->naddresses4; i++) {
    uint32_t h = rp->addresses4[i].host;
    if (!hs__is_private(h)) continue;
    if (memcmp(&h, &mine, 1) == 0) return true;
  }
  return false;
}

// Keeps the connection (and its cached reply) around briefly, then drops it.
static hs_conn_t *close_soon(hs_conn_t *c) {
  c->sleep_cb = on_prepunch_timeout;
  hs_timer_start(&c->sleep_timer, 1000);
  return c;
}

// Processes a client's first noise message. Returns the connection holding the reply, or NULL.
static hs_conn_t *add_handshake(hs_server_t *s, const uint8_t *noise, size_t noise_len, const hs_addr_t *client_address,
                                const hs_dht_request_t *req, bool direct) {
  hs_hyperdht_t *hd = s->hd;
  if (noise_len > sizeof(((hs_conn_t *) 0)->noise_msg1)) return NULL;
  int id = free_slot(s);
  if (id < 0) return NULL; // busy: let the client retry

  hs_conn_t *c = hs__conn_alloc(hd, false);
  if (!c) return NULL;
  c->server = s;
  c->hp_id = id;
  c->keypair = s->keypair;
  memcpy(c->target, s->target, 32);
  memcpy(c->noise_msg1, noise, noise_len);
  c->noise_msg1_len = noise_len;
  c->state = HS_CONN_HANDSHAKING;
  s->slots[id] = c;

  hs_noise_init(&c->noise, false, &c->keypair, HS_NS_PEER_HANDSHAKE, 32, NULL);
  uint8_t payload[512];
  int pl = hs_noise_recv(&c->noise, noise, noise_len, payload, sizeof(payload));
  hs_noise_payload_t *rp = &c->remote_payload;
  if (pl < 0 || !hs_noise_payload_decode(payload, pl, rp)) {
    hs_conn_destroy(c);
    return NULL;
  }
  memcpy(c->remote_public_key, c->noise.rs, 32);
  if (s->cb.firewall && !s->cb.firewall(s, c->remote_public_key)) {
    hs_conn_destroy(c);
    return NULL;
  }

  uint32_t error = rp->version == 1 ? (rp->has_udx ? HS_ERROR_NONE : HS_ERROR_ABORTED) : HS_ERROR_VERSION_MISMATCH;

  hs_noise_payload_t out;
  memset(&out, 0, sizeof(out));
  out.version = 1;
  out.error = error;
  out.firewall = HS_FIREWALL_UNKNOWN; // we never claim to be reachable directly
  out.has_holepunch = true;
  out.holepunch_id = (uint32_t) id;
  out.nrelays = (size_t) s->nrelays;
  memcpy(out.relays, s->relays, sizeof(hs_relay_info_t) * s->nrelays);
  if (hd->lan && hd->local_ip) {
    out.addresses4[0].host = hd->local_ip;
    out.addresses4[0].port = hd->dht.socket->port;
    out.naddresses4 = 1;
  }
  out.has_udx = true;
  out.udx_id = c->stream->local_id;
  out.has_secret_stream = true;
  if (s->nrelays > 0) {
    out.has_relay_addresses = true;
    for (int i = 0; i < s->nrelays && i < HS_MAX_ADDRS; i++) out.relay_addresses[i] = s->relays[i].relay_address;
    out.nrelay_addresses = (size_t) s->nrelays;
  }
  uint8_t enc[256];
  size_t en = hs_noise_payload_encode(&out, enc, sizeof(enc));
  uint8_t reply[400];
  int rn = en ? hs_noise_send(&c->noise, enc, en, reply, sizeof(reply)) : -1;
  if (rn < 0) {
    hs_conn_destroy(c);
    return NULL;
  }
  c->srv_reply = malloc((size_t) rn);
  if (!c->srv_reply) {
    hs_conn_destroy(c);
    return NULL;
  }
  memcpy(c->srv_reply, reply, (size_t) rn);
  c->srv_reply_len = (size_t) rn;
  c->handshaked = true;
  memcpy(c->tx, c->noise.tx, 32);
  memcpy(c->rx, c->noise.rx, 32);
  memcpy(c->hash, c->noise.hash, HS_HASH_LEN);
  hs_noise_holepunch_secret(c->hash, c->holepunch_secret);
  c->client_address = *client_address;
  c->server_address = req->to;

  if (error != HS_ERROR_NONE) return close_soon(c); // reply with the error, then clean up

  if (rp->firewall == HS_FIREWALL_OPEN || direct) {
    hd->stats.punches_open++;
    hs_udp_t *sock = direct ? req->socket : hd->dht.socket;
    hs__conn_on_socket(c, sock, client_address);
    return c;
  }

  c->state = HS_CONN_HOLEPUNCHING;
  if (!direct && client_address->host == req->to.host && hd->lan && lan_match(hd->local_ip, rp)) {
    // same NAT: the client will ping us on the LAN and connect to our main socket. The
    // puncher is set up anyway in case the client falls back to holepunching.
    c->lan_pending = true;
    setup_puncher(c);
    c->sleep_cb = on_prepunch_timeout;
    hs_timer_start(&c->sleep_timer, PREPUNCH_TIMEOUT_MS);
    return c;
  }

  setup_puncher(c);
  if (!c->puncher) return close_soon(c);
  c->reply_from_puncher = true;
  c->sleep_cb = on_prepunch_timeout;
  hs_timer_start(&c->sleep_timer, PREPUNCH_TIMEOUT_MS);
  return c;
}

static void on_peer_handshake(hs_server_t *s, const hs_dht_request_t *req, const hs_msg_handshake_t *hs) {
  if (!hs->noise) return;
  bool direct = !hs->has_peer_address;
  const hs_addr_t *client_address = direct ? &req->from : &hs->peer_address;

  // a retransmitted handshake gets the same reply (same tick: no double processing)
  hs_conn_t *c = NULL;
  for (int i = 0; i < HS_SERVER_MAX_SLOTS; i++) {
    hs_conn_t *x = s->slots[i];
    if (x && x->noise_msg1_len == hs->noise_len && memcmp(x->noise_msg1, hs->noise, hs->noise_len) == 0) {
      c = x;
      break;
    }
  }
  if (!c) c = add_handshake(s, hs->noise, hs->noise_len, client_address, req, direct);
  if (!c || !c->srv_reply || c->state == HS_CONN_CLOSED) return;

  hs_udp_t *sock = c->reply_from_puncher && c->puncher ? c->puncher->socket : NULL;
  uint8_t msg[512];
  hs_msg_handshake_t out = {.noise = c->srv_reply, .noise_len = c->srv_reply_len};
  switch (hs->mode) {
    case HS_MODE_FROM_CLIENT: {
      out.mode = HS_MODE_REPLY;
      size_t n = hs_msg_handshake_encode(&out, msg, sizeof(msg));
      if (n) hs_dht_reply(req, 0, msg, n, false, false, NULL, sock);
      return;
    }
    case HS_MODE_FROM_RELAY: {
      out.mode = HS_MODE_FROM_SERVER;
      out.has_peer_address = hs->has_peer_address;
      out.peer_address = hs->peer_address;
      size_t n = hs_msg_handshake_encode(&out, msg, sizeof(msg));
      if (n) hs_dht_relay(req, msg, n, &req->from, sock);
      return;
    }
    case HS_MODE_FROM_SECOND_RELAY: {
      if (!hs->has_relay_address) return;
      out.mode = HS_MODE_FROM_SERVER;
      out.has_peer_address = hs->has_peer_address;
      out.peer_address = hs->peer_address;
      size_t n = hs_msg_handshake_encode(&out, msg, sizeof(msg));
      if (n) hs_dht_relay(req, msg, n, &hs->relay_address, sock);
      return;
    }
    default:
      return;
  }
}

// ---- holepunch -------------------------------------------------------------------------------

static void send_hp_reply(hs_conn_t *c, const hs_holepunch_payload_t *pl, hs_udp_t *sock) {
  uint8_t plain[256], boxed[256 + 40], msg[400];
  size_t pn = hs_holepunch_payload_encode(pl, plain, sizeof(plain));
  if (!pn) return;
  size_t bn = hs_secure_box(c->holepunch_secret, plain, pn, boxed);
  hs_msg_holepunch_t hp = {
    .mode = HS_MODE_FROM_SERVER,
    .id = 0,
    .payload = boxed,
    .payload_len = bn,
    .has_peer_address = true,
    .peer_address = c->srv_hp.peer_address,
  };
  size_t mn = hs_msg_holepunch_encode(&hp, msg, sizeof(msg));
  if (mn) hs_dht_relay(&c->srv_hp.req, msg, mn, &c->srv_hp.req.from, sock);
}

static void hp_abort(hs_conn_t *c, uint32_t error) {
  hs_holepunch_payload_t pl = {.error = error, .firewall = HS_FIREWALL_UNKNOWN, .round = c->round};
  send_hp_reply(c, &pl, c->hd->dht.socket);
  c->srv_hp.active = false;
  if (c->puncher) {
    hs_puncher_t *p = c->puncher;
    c->puncher = NULL;
    p->on_abort = NULL;
    p->on_connect = NULL;
    hs__puncher_destroy(p);
  }
  if (!c->lan_pending && (!c->stream || !c->stream->connected)) hs__conn_fail(c, HS_E_HOLEPUNCH_ABORTED);
}

static void hp_reply_ok(hs_conn_t *c) {
  hs_puncher_t *p = c->puncher;
  if (p->firewall != HS_FIREWALL_UNKNOWN) p->frozen = true;
  hs_holepunch_payload_t pl;
  memset(&pl, 0, sizeof(pl));
  pl.error = HS_ERROR_NONE;
  pl.firewall = p->firewall;
  pl.round = c->round;
  pl.connected = p->connected;
  pl.punching = p->punching;
  if (p->naddresses > 0) {
    pl.has_addresses = true;
    pl.naddresses = (size_t) p->naddresses;
    memcpy(pl.addresses, p->addresses, sizeof(hs_addr_t) * p->naddresses);
  }
  if (c->srv_hp.is_server_relay) {
    pl.has_token = true;
    memcpy(pl.token, c->srv_hp.token, 32);
  }
  if (c->srv_hp.has_remote_token) {
    pl.has_remote_token = true;
    memcpy(pl.remote_token, c->srv_hp.remote_token, 32);
  }
  send_hp_reply(c, &pl, p->socket);
  c->srv_hp.active = false;
}

static bool is_consistent(uint32_t fw) { return fw == HS_FIREWALL_OPEN || fw == HS_FIREWALL_CONSISTENT; }

static void srv_after_analyze(hs_puncher_t *p) {
  hs_conn_t *c = p->data;
  if (!c || c->state == HS_CONN_CLOSED || c->puncher != p || !c->srv_hp.active) return;
  bool unstable = (p->remote_firewall >= HS_FIREWALL_RANDOM && p->firewall >= HS_FIREWALL_RANDOM) ||
                  p->firewall == HS_FIREWALL_UNKNOWN;
  // (no socket reopening: an unstable analysis is final here)
  if (!p->remote_holepunching && unstable && !c->lan_pending) {
    hp_abort(c, HS_ERROR_ABORTED);
    return;
  }
  // fast mode: the client opened a session to one of our addresses, punch back right away
  if (is_consistent(p->firewall) && c->srv_hp.has_remote_address) {
    for (int i = 0; i < p->naddresses; i++) {
      if (hs_addr_eq(&p->addresses[i], &c->srv_hp.remote_address)) {
        hs__puncher_ping(p, &c->srv_hp.peer_address);
        break;
      }
    }
  }
  if (p->remote_holepunching) {
    hs_timer_stop(&c->sleep_timer); // clear prepunching
    c->sleep_cb = NULL;
    bool random = p->remote_firewall >= HS_FIREWALL_RANDOM || p->firewall >= HS_FIREWALL_RANDOM;
    if (random && (c->hd->random_punches >= 1 ||
                   (c->hd->last_random_punch != 0 && hs_now_ms() - c->hd->last_random_punch < 20000))) {
      hp_abort(c, HS_ERROR_TRY_LATER);
      return;
    }
    if (!hs__puncher_punch(p)) {
      hp_abort(c, HS_ERROR_ABORTED);
      return;
    }
  }
  hp_reply_ok(c);
}

static void on_peer_holepunch(hs_server_t *s, const hs_dht_request_t *req, const hs_msg_holepunch_t *hp) {
  if (!hp->has_peer_address || hp->id >= HS_SERVER_MAX_SLOTS) return;
  hs_conn_t *c = s->slots[hp->id];
  if (!c || c->state == HS_CONN_CLOSED) return;
  // a retransmission of the request we are still working on
  if (c->srv_hp.active && c->srv_hp.req.tid == req->tid && hs_addr_eq(&c->srv_hp.req.from, &req->from)) return;

  uint8_t box[512];
  if (hp->payload_len > sizeof(box)) return;
  memcpy(box, hp->payload, hp->payload_len);
  uint8_t *plain;
  int pl = hs_secure_unbox(c->holepunch_secret, box, hp->payload_len, &plain);
  hs_holepunch_payload_t rp;
  if (pl < 0 || !hs_holepunch_payload_decode(plain, (size_t) pl, &rp)) return;

  c->srv_hp.active = true;
  c->srv_hp.req = *req;
  c->srv_hp.req.value = NULL;
  c->srv_hp.req.value_len = 0;
  c->srv_hp.peer_address = hp->peer_address;
  c->srv_hp.is_server_relay = is_server_relay(s, &req->from);
  c->srv_hp.has_remote_token = rp.has_token;
  if (rp.has_token) memcpy(c->srv_hp.remote_token, rp.token, 32);
  c->srv_hp.has_remote_address = rp.has_remote_address;
  c->srv_hp.remote_address = rp.remote_address;
  hs_holepunch_token(c->local_secret, hp->peer_address.host, c->srv_hp.token);

  hs_puncher_t *p = c->puncher;
  if (!p) {
    hp_abort(c, HS_ERROR_ABORTED); // not opened
    return;
  }
  if (rp.error != HS_ERROR_NONE) {
    if (rp.round >= c->round) c->round = rp.round;
    hp_abort(c, HS_ERROR_ABORTED);
    return;
  }
  bool echoed = c->srv_hp.is_server_relay && rp.has_remote_token &&
                sodium_memcmp(c->srv_hp.token, rp.remote_token, 32) == 0;
  if (req->socket == p->socket) hs__puncher_nat_add(p, &req->to, &req->from);
  if (rp.round >= c->round) {
    c->round = rp.round;
    hs__puncher_update_remote(p, &rp, echoed ? hp->peer_address.host : 0);
  }
  hs__puncher_analyze(p, srv_after_analyze);
}

// ---- router ------------------------------------------------------------------------------------

bool hs__server_on_request(hs_hyperdht_t *hd, const hs_dht_request_t *req) {
  if (req->internal || !req->has_target || !req->value) return false;
  if (req->command == HS_CMD_PEER_HANDSHAKE) {
    hs_msg_handshake_t hs;
    if (!hs_msg_handshake_decode(req->value, req->value_len, &hs)) return true;
    hs_server_t *s = server_by_target(hd, req->target);
    if (!s) return true; // we relay for nobody: drop
    on_peer_handshake(s, req, &hs);
    return true;
  }
  if (req->command == HS_CMD_PEER_HOLEPUNCH) {
    hs_msg_holepunch_t hp;
    if (!hs_msg_holepunch_decode(req->value, req->value_len, &hp)) return true;
    hs_server_t *s = server_by_target(hd, req->target);
    if (!s || hp.mode != HS_MODE_FROM_RELAY) return true;
    on_peer_holepunch(s, req, &hp);
    return true;
  }
  return false;
}
