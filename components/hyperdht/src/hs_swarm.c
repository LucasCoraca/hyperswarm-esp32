// Hyperswarm-style topics (port of the parts of hyperswarm/index.js and lib/peer-discovery.js
// that matter on a small device: join/leave, periodic lookup + announce, one connection per
// peer with the same duplicate resolution rule as hyperswarm).
#include <stdlib.h>
#include <string.h>

#include <sodium.h>

#include "hs_log.h"
#include "hs_swarm.h"

#define RETRY_NOT_READY_MS 500

// ---- peer table -------------------------------------------------------------------------

static hs_swarm_peer_t *peer_find(hs_swarm_t *sw, const uint8_t *pk) {
  for (int i = 0; i < sw->npeers; i++) {
    if (memcmp(sw->peers[i].public_key, pk, 32) == 0) return &sw->peers[i];
  }
  return NULL;
}

static void peer_remove_conn(hs_swarm_t *sw, hs_conn_t *c) {
  for (int i = 0; i < sw->npeers; i++) {
    if (sw->peers[i].conn == c) {
      sw->peers[i] = sw->peers[--sw->npeers];
      return;
    }
  }
}

static bool peer_add(hs_swarm_t *sw, const uint8_t *pk, hs_conn_t *c) {
  if (sw->npeers >= HS_SWARM_MAX_PEERS || sw->npeers >= sw->max_peers) return false;
  memcpy(sw->peers[sw->npeers].public_key, pk, 32);
  sw->peers[sw->npeers].conn = c;
  sw->npeers++;
  return true;
}

static bool allowed(hs_swarm_t *sw, const uint8_t *pk) {
  return !sw->cb.firewall || sw->cb.firewall(sw, pk);
}

// ---- reconnect backoff ---------------------------------------------------------------------

static const uint32_t BACKOFF_MS[HS_SWARM_MAX_RETRY] = {1000, 5000, 15000};

static hs_swarm_retry_t *retry_find(hs_swarm_t *sw, const uint8_t *pk) {
  for (int i = 0; i < HS_SWARM_MAX_PEERS; i++) {
    if (sw->retries[i].used && memcmp(sw->retries[i].public_key, pk, 32) == 0) return &sw->retries[i];
  }
  return NULL;
}

static void retry_clear(hs_swarm_t *sw, const uint8_t *pk) {
  hs_swarm_retry_t *r = retry_find(sw, pk);
  if (r) r->used = false;
}

static void connect_to(hs_swarm_t *sw, const uint8_t *pk);

static void retry_arm(hs_swarm_t *sw) {
  uint64_t now = hs_now_ms(), next = 0;
  for (int i = 0; i < HS_SWARM_MAX_PEERS; i++) {
    hs_swarm_retry_t *r = &sw->retries[i];
    if (r->used && r->retry_at && (!next || r->retry_at < next)) next = r->retry_at;
  }
  if (next) hs_timer_start(&sw->retry_timer, next > now ? (uint32_t) (next - now) : 0);
}

static void on_retry_timer(hs_timer_t *tm) {
  hs_swarm_t *sw = tm->data;
  uint64_t now = hs_now_ms();
  for (int i = 0; i < HS_SWARM_MAX_PEERS; i++) {
    hs_swarm_retry_t *r = &sw->retries[i];
    if (!r->used || !r->retry_at || r->retry_at > now) continue;
    r->retry_at = 0; // in flight; set again if it fails
    sw->stats.retries++;
    connect_to(sw, r->public_key);
  }
  retry_arm(sw);
}

// a connect we initiated failed: try again later, with backoff and jitter (the peer may be
// rate limiting random-NAT punches, or the birthday punch just missed)
static void retry_schedule(hs_swarm_t *sw, const uint8_t *pk, int err) {
  hs_swarm_retry_t *r = retry_find(sw, pk);
  if (!r) {
    for (int i = 0; i < HS_SWARM_MAX_PEERS && !r; i++) {
      if (!sw->retries[i].used) r = &sw->retries[i];
    }
    if (!r) return;
    memset(r, 0, sizeof(*r));
    r->used = true;
    memcpy(r->public_key, pk, 32);
  }
  if (sw->cb.on_connect_failed) sw->cb.on_connect_failed(sw, pk, err, r->attempts + r->busy);
  uint32_t base;
  if (err == HS_E_PEER_BUSY) {
    // random-NAT punches are rate limited to one per 20 s per node (on both ends), so a
    // busy peer is retried on that time scale and does not use up the normal attempts
    if (r->busy >= HS_SWARM_MAX_BUSY_RETRY) {
      r->used = false;
      return;
    }
    r->busy++;
    base = 20000;
  } else {
    if (r->attempts >= HS_SWARM_MAX_RETRY || err == HS_E_DOUBLE_RANDOM_NAT) {
      r->used = false; // give up until a lookup finds the peer again
      return;
    }
    base = BACKOFF_MS[r->attempts++];
  }
  r->retry_at = hs_now_ms() + base + randombytes_uniform(base);
  retry_arm(sw);
}

// ---- connection callbacks (forwarded to the application) ----------------------------------

static void w_open(hs_conn_t *c) {
  hs_swarm_t *sw = c->swarm;
  retry_clear(sw, c->remote_public_key);
  if (c->is_initiator) sw->stats.client_opened++;
  else sw->stats.server_opened++;
  if (sw->cb.on_connection) sw->cb.on_connection(sw, c);
  if (c->state == HS_CONN_OPEN && sw->conn_cb.on_open) sw->conn_cb.on_open(c);
}
static void w_data(hs_conn_t *c, const uint8_t *d, size_t n) {
  hs_swarm_t *sw = c->swarm;
  if (sw->conn_cb.on_data) sw->conn_cb.on_data(c, d, n);
}
static void w_message(hs_conn_t *c, const uint8_t *d, size_t n) {
  hs_swarm_t *sw = c->swarm;
  if (sw->conn_cb.on_message) sw->conn_cb.on_message(c, d, n);
}
static void w_end(hs_conn_t *c) {
  hs_swarm_t *sw = c->swarm;
  if (sw->conn_cb.on_end) sw->conn_cb.on_end(c);
  else hs_conn_end(c);
}
static void w_drain(hs_conn_t *c) {
  hs_swarm_t *sw = c->swarm;
  if (sw->conn_cb.on_drain) sw->conn_cb.on_drain(c);
}
static void w_close(hs_conn_t *c, int err) {
  hs_swarm_t *sw = c->swarm;
  if (!sw) return;
  bool was_open = c->opened_at != 0;
  peer_remove_conn(sw, c);
  if (!was_open) {
    sw->stats.failed++;
    if (c->is_initiator && err != 0) retry_schedule(sw, c->remote_public_key, err);
    return; // the application never saw it
  }
  if (sw->conn_cb.on_close) sw->conn_cb.on_close(c, err);
}

static const hs_conn_callbacks_t WRAP = {
  .on_open = w_open, .on_data = w_data, .on_message = w_message, .on_end = w_end, .on_drain = w_drain, .on_close = w_close};

// ---- incoming connections -------------------------------------------------------------------

static void on_server_connection(hs_server_t *s, hs_conn_t *c) {
  hs_swarm_t *sw = s->data;
  hs_swarm_peer_t *existing = peer_find(sw, c->remote_public_key);
  if (existing) {
    // Same rule as hyperswarm: an established connection is outdated (the peer must have
    // lost it and is reconnecting); otherwise keep the one opened by the expected initiator,
    // the side with the greater public key.
    bool outdated = existing->conn->state == HS_CONN_OPEN;
    bool expected_initiator = memcmp(sw->keypair.public_key, c->remote_public_key, 32) > 0;
    bool keep_new = outdated || expected_initiator == false;
    sw->stats.duplicates++;
    if (!keep_new) {
      hs_conn_destroy(c);
      return;
    }
    hs_conn_t *old = existing->conn;
    peer_remove_conn(sw, old);
    old->swarm = NULL; // replaced, not failed
    hs_conn_destroy(old);
  }
  if (!peer_add(sw, c->remote_public_key, c)) {
    hs_conn_destroy(c);
    return;
  }
  c->swarm = sw;
  c->cb = WRAP;
}

static bool on_server_firewall(hs_server_t *s, const uint8_t *pk) {
  return allowed(s->data, pk);
}

// ---- topics ---------------------------------------------------------------------------------

static void topic_round(hs_swarm_topic_t *t);

static void schedule(hs_swarm_topic_t *t, uint32_t ms) {
  hs_timer_start(&t->refresh, ms);
}

static void on_refresh_timer(hs_timer_t *tm) {
  hs_swarm_topic_t *t = tm->data;
  if (t->used) topic_round(t);
}

static hs_swarm_lan_peer_t *lan_peer_find(hs_swarm_t *sw, const uint8_t *pk) {
  for (int i = 0; i < HS_SWARM_LAN_PEERS; i++) {
    hs_swarm_lan_peer_t *lp = &sw->lan_peers[i];
    if (lp->used && memcmp(lp->public_key, pk, 32) == 0) return lp;
  }
  return NULL;
}

static void connect_to(hs_swarm_t *sw, const uint8_t *pk) {
  if (peer_find(sw, pk)) return;
  if (sw->npeers >= sw->max_peers) return;
  if (!allowed(sw, pk)) return;
  hs_conn_t *c;
  hs_swarm_lan_peer_t *lp = lan_peer_find(sw, pk);
  if (lp && hs_now_ms() - lp->last_seen < HS_SWARM_LAN_TTL_MS) {
    // seen on the LAN: handshake directly with its DHT socket, no relay or Internet needed;
    // the DHT lookup is only the fallback
    hs_connect_opts_t o = {.direct = &lp->addr, .ndirect = 1};
    c = hs_connect_ex(sw->hd, pk, &sw->keypair, &WRAP, NULL, &o);
    if (c) sw->stats.lan_connects++;
  } else {
    c = hs_connect(sw->hd, pk, &sw->keypair, &WRAP, NULL);
  }
  if (!c) return;
  c->swarm = sw;
  if (!peer_add(sw, pk, c)) {
    c->swarm = NULL;
    hs_conn_destroy(c);
  }
}

static void connect_peer(const hs_peer_record_t *p, void *ctx) {
  hs_swarm_topic_t *t = ctx;
  hs_swarm_t *sw = t->sw;
  t->found++;
  if (!t->client) return;
  if (memcmp(p->public_key, sw->keypair.public_key, 32) == 0) return;
  hs_swarm_retry_t *r = retry_find(sw, p->public_key);
  if (r && r->retry_at) return; // a backoff is pending
  connect_to(sw, p->public_key);
}

static void on_lookup_reply(hs_dht_query_t *q, const hs_dht_reply_t *r, void *ctx) {
  if (r->value) hs_lookup_reply_decode(r->value, r->value_len, connect_peer, ctx);
}

static void on_announce_reply(hs_dht_t *dht, const hs_dht_reply_t *r, int err, void *ctx) {
  hs_swarm_t *sw = ctx;
  if (!err && r->error == 0) sw->stats.announces++;
}

static void announce_to(hs_swarm_t *sw, const hs_swarm_topic_t *t, const hs_dht_closest_t *node) {
  hs_server_t *s = sw->server;
  hs_peer_record_t peer;
  memset(&peer, 0, sizeof(peer));
  memcpy(peer.public_key, sw->keypair.public_key, 32);
  for (int i = 0; i < s->nrelays && i < 3; i++) peer.relay_addresses[i] = s->relays[i].relay_address;
  peer.nrelay_addresses = s->nrelays < 3 ? (size_t) s->nrelays : 3;
  uint8_t peer_enc[64];
  size_t peer_len = hs_peer_record_encode(&peer, peer_enc, sizeof(peer_enc));
  uint8_t signable[64], sig[64];
  hs_announce_signable(HS_NS_ANNOUNCE, t->topic, node->id, node->token, peer_enc, peer_len, signable);
  crypto_sign_detached(sig, NULL, signable, sizeof(signable), sw->keypair.secret_key);
  uint8_t value[192];
  size_t n = hs_announce_encode(&peer, sig, value, sizeof(value));
  if (n) hs_dht_request(&sw->hd->dht, &node->from, NULL, false, HS_CMD_ANNOUNCE, t->topic, node->token, value, n, 1,
                        on_announce_reply, sw);
}

static void on_lookup_done(hs_dht_query_t *q, int err, void *ctx) {
  hs_swarm_topic_t *t = ctx;
  hs_swarm_t *sw = t->sw;
  t->query = NULL;
  bool waiting_for_relays = false;
  if (t->server) {
    if (sw->server && sw->server->nrelays > 0) {
      for (int i = 0; i < q->nclosest; i++) {
        if (q->closest[i].has_token) announce_to(sw, t, &q->closest[i]);
      }
    } else {
      waiting_for_relays = true; // on_announced runs the round again
    }
  }
  HS_LOG("swarm: topic round done, found=%d closest=%d\n", t->found, q->nclosest);
  if (sw->cb.on_update) sw->cb.on_update(sw, t->topic, t->found);
  if (!waiting_for_relays) schedule(t, sw->refresh_ms + randombytes_uniform(sw->refresh_ms / 10 + 1));
}

static void topic_round(hs_swarm_topic_t *t) {
  hs_swarm_t *sw = t->sw;
  if (t->query) return;
  if (!sw->hd->dht.bootstrapped) {
    schedule(t, RETRY_NOT_READY_MS);
    return;
  }
  t->found = 0;
  t->query = hs_dht_query(&sw->hd->dht, t->topic, false, HS_CMD_LOOKUP, NULL, 0, on_lookup_reply, on_lookup_done, t);
  if (!t->query) schedule(t, RETRY_NOT_READY_MS);
}

static void on_server_announced(hs_server_t *s) {
  hs_swarm_t *sw = s->data;
  // our relays (where clients reach us) are known or changed: (re)announce the topics
  for (int i = 0; i < HS_SWARM_MAX_TOPICS; i++) {
    hs_swarm_topic_t *t = &sw->topics[i];
    if (t->used && t->server && !t->query) topic_round(t);
  }
}

// ---- LAN discovery ---------------------------------------------------------------------------
//
// Beacon (72 bytes, UDP broadcast to lan_port), one per joined topic:
//   "HSLB" | version 1 | flags | nonce[16] | tag[16] | pk_enc[32] | dht_port (u16 LE)
//   tag    = BLAKE2b-128(key = topic, "hs-lan-tag" || nonce)
//   pk_enc = public_key XOR BLAKE2b-256(key = topic, "hs-lan-key" || nonce)
// Only peers that know the topic can tell what a beacon is for or whose it is; a fresh nonce
// per beacon makes them unlinkable. The beacon is just a hint: the Noise handshake that
// follows authenticates the peer, exactly as over the DHT.

#define LAN_MSG_LEN 72
#define LAN_F_SERVER 1
#define LAN_F_CLIENT 2
#define LAN_F_ASK 4 // "answer with your beacons now" (sent when joining)

static void lan_derive(const uint8_t *topic, const char *label, const uint8_t *nonce, uint8_t *out, size_t outlen) {
  uint8_t m[10 + 16];
  memcpy(m, label, 10);
  memcpy(m + 10, nonce, 16);
  crypto_generichash(out, outlen, m, sizeof(m), topic, 32);
}

static void lan_send(hs_swarm_t *sw, const hs_swarm_topic_t *t, bool ask) {
  if (!sw->lan_open) return;
  uint8_t m[LAN_MSG_LEN], pad[32];
  memcpy(m, "HSLB", 4);
  m[4] = 1;
  m[5] = (uint8_t) ((t->server ? LAN_F_SERVER : 0) | (t->client ? LAN_F_CLIENT : 0) | (ask ? LAN_F_ASK : 0));
  randombytes_buf(m + 6, 16);
  lan_derive(t->topic, "hs-lan-tag", m + 6, m + 22, 16);
  lan_derive(t->topic, "hs-lan-key", m + 6, pad, 32);
  for (int i = 0; i < 32; i++) m[38 + i] = sw->keypair.public_key[i] ^ pad[i];
  uint16_t port = sw->hd->dht.socket->port;
  m[70] = (uint8_t) (port & 0xff);
  m[71] = (uint8_t) (port >> 8);
  hs_addr_t to = {.host = 0xffffffff, .port = sw->lan_port};
  hs_udp_send(&sw->lan_sock, &to, m, sizeof(m), 0);
}

static hs_swarm_lan_peer_t *lan_peer_get(hs_swarm_t *sw, const uint8_t *pk) {
  hs_swarm_lan_peer_t *lp = lan_peer_find(sw, pk);
  if (lp) return lp;
  hs_swarm_lan_peer_t *oldest = &sw->lan_peers[0];
  for (int i = 0; i < HS_SWARM_LAN_PEERS; i++) {
    hs_swarm_lan_peer_t *x = &sw->lan_peers[i];
    if (!x->used) {
      oldest = x;
      break;
    }
    if (x->last_seen < oldest->last_seen) oldest = x;
  }
  memset(oldest, 0, sizeof(*oldest));
  oldest->used = true;
  memcpy(oldest->public_key, pk, 32);
  oldest->first_seen = hs_now_ms();
  return oldest;
}

static void lan_consider(hs_swarm_t *sw, int ti, hs_swarm_lan_peer_t *lp) {
  hs_swarm_topic_t *t = &sw->topics[ti];
  uint8_t bit = (uint8_t) (1u << ti);
  if (!t->used || !t->client || !(lp->server_topics & bit)) return;
  if (peer_find(sw, lp->public_key)) return;
  hs_swarm_retry_t *r = retry_find(sw, lp->public_key);
  if (r && r->retry_at) return; // backing off
  // If both sides would connect, let the expected initiator (greater key) go first and
  // only step in if nothing happened after a couple of beacon rounds.
  bool both = t->server && (lp->client_topics & bit);
  if (both && memcmp(sw->keypair.public_key, lp->public_key, 32) < 0 &&
      hs_now_ms() - lp->first_seen < 2 * HS_SWARM_LAN_INTERVAL_MS + 2000) {
    return;
  }
  connect_to(sw, lp->public_key);
}

static void on_lan_recv(hs_udp_t *sock, const hs_addr_t *from, uint8_t *data, size_t len) {
  hs_swarm_t *sw = sock->data;
  if (len != LAN_MSG_LEN || memcmp(data, "HSLB", 4) != 0 || data[4] != 1) return;
  uint64_t now = hs_now_ms();
  for (int ti = 0; ti < HS_SWARM_MAX_TOPICS; ti++) {
    hs_swarm_topic_t *t = &sw->topics[ti];
    if (!t->used) continue;
    uint8_t tag[16], pad[32], pk[32];
    lan_derive(t->topic, "hs-lan-tag", data + 6, tag, 16);
    if (sodium_memcmp(tag, data + 22, 16) != 0) continue;
    lan_derive(t->topic, "hs-lan-key", data + 6, pad, 32);
    for (int i = 0; i < 32; i++) pk[i] = data[38 + i] ^ pad[i];
    if (memcmp(pk, sw->keypair.public_key, 32) == 0) return; // our own broadcast
    sw->stats.lan_beacons_rx++;
    uint8_t flags = data[5], bit = (uint8_t) (1u << ti);
    hs_swarm_lan_peer_t *lp = lan_peer_get(sw, pk);
    lp->addr.host = from->host;
    lp->addr.port = (uint16_t) (data[70] | (data[71] << 8));
    lp->last_seen = now;
    lp->server_topics = (uint8_t) ((flags & LAN_F_SERVER) ? (lp->server_topics | bit) : (lp->server_topics & ~bit));
    lp->client_topics = (uint8_t) ((flags & LAN_F_CLIENT) ? (lp->client_topics | bit) : (lp->client_topics & ~bit));
    if ((flags & LAN_F_ASK) && now - sw->lan_last_answer >= 1000) {
      sw->lan_last_answer = now;
      lan_send(sw, t, false);
    }
    lan_consider(sw, ti, lp);
    return;
  }
}

static void on_lan_timer(hs_timer_t *tm) {
  hs_swarm_t *sw = tm->data;
  uint64_t now = hs_now_ms();
  for (int i = 0; i < HS_SWARM_LAN_PEERS; i++) {
    hs_swarm_lan_peer_t *lp = &sw->lan_peers[i];
    if (lp->used && now - lp->last_seen > HS_SWARM_LAN_TTL_MS) lp->used = false;
  }
  for (int ti = 0; ti < HS_SWARM_MAX_TOPICS; ti++) {
    if (!sw->topics[ti].used) continue;
    lan_send(sw, &sw->topics[ti], false);
    for (int i = 0; i < HS_SWARM_LAN_PEERS; i++) {
      if (sw->lan_peers[i].used) lan_consider(sw, ti, &sw->lan_peers[i]);
    }
  }
  hs_timer_start(&sw->lan_timer, HS_SWARM_LAN_INTERVAL_MS + randombytes_uniform(1000));
}

static void lan_start(hs_swarm_t *sw) {
  if (!sw->lan || sw->lan_open) return;
  if (hs_udp_bind_opts(sw->hd->loop, &sw->lan_sock, 0, sw->lan_port, on_lan_recv, sw,
                       HS_UDP_REUSE | HS_UDP_BROADCAST) != 0) {
    HS_LOG("swarm: LAN discovery unavailable (port %u)\n", (unsigned) sw->lan_port);
    sw->lan = false;
    return;
  }
  sw->lan_open = true;
  hs_timer_start(&sw->lan_timer, HS_SWARM_LAN_INTERVAL_MS);
}

// ---- API -------------------------------------------------------------------------------------

int hs_swarm_init(hs_swarm_t *sw, hs_hyperdht_t *hd, const hs_keypair_t *keypair, const hs_swarm_callbacks_t *cb,
                  const hs_conn_callbacks_t *conn_cb, void *data) {
  memset(sw, 0, sizeof(*sw));
  sw->hd = hd;
  sw->keypair = keypair ? *keypair : hd->default_keypair;
  if (cb) sw->cb = *cb;
  if (conn_cb) sw->conn_cb = *conn_cb;
  sw->data = data;
  sw->max_peers = HS_SWARM_MAX_PEERS;
  sw->refresh_ms = HS_SWARM_REFRESH_MS;
  for (int i = 0; i < HS_SWARM_MAX_TOPICS; i++) {
    sw->topics[i].sw = sw;
    hs_timer_init(hd->loop, &sw->topics[i].refresh, on_refresh_timer, &sw->topics[i]);
  }
  hs_timer_init(hd->loop, &sw->retry_timer, on_retry_timer, sw);
  hs_timer_init(hd->loop, &sw->lan_timer, on_lan_timer, sw);
  sw->lan = true;
  sw->lan_port = HS_SWARM_LAN_PORT;
  return 0;
}

int hs_swarm_join(hs_swarm_t *sw, const uint8_t topic[32], bool server, bool client) {
  hs_swarm_topic_t *t = NULL;
  for (int i = 0; i < HS_SWARM_MAX_TOPICS; i++) {
    if (sw->topics[i].used && memcmp(sw->topics[i].topic, topic, 32) == 0) t = &sw->topics[i];
  }
  for (int i = 0; !t && i < HS_SWARM_MAX_TOPICS; i++) {
    if (!sw->topics[i].used) t = &sw->topics[i];
  }
  if (!t) return -1;
  t->used = true;
  memcpy(t->topic, topic, 32);
  t->server = server;
  t->client = client;
  if (server && !sw->server) {
    hs_server_callbacks_t scb = {
      .on_connection = on_server_connection, .on_announced = on_server_announced, .firewall = on_server_firewall};
    sw->server = hs_server_create(sw->hd, &scb, sw);
    if (!sw->server || hs_server_listen(sw->server, &sw->keypair) != 0) return -1;
  }
  lan_start(sw);
  lan_send(sw, t, true); // announce ourselves and ask the LAN to answer right away
  schedule(t, 0);
  return 0;
}

void hs_swarm_leave(hs_swarm_t *sw, const uint8_t topic[32]) {
  for (int i = 0; i < HS_SWARM_MAX_TOPICS; i++) {
    hs_swarm_topic_t *t = &sw->topics[i];
    if (!t->used || memcmp(t->topic, topic, 32) != 0) continue;
    t->used = false;
    hs_timer_stop(&t->refresh);
    for (int j = 0; j < HS_SWARM_LAN_PEERS; j++) {
      sw->lan_peers[j].server_topics &= (uint8_t) ~(1u << i);
      sw->lan_peers[j].client_topics &= (uint8_t) ~(1u << i);
    }
    if (t->query) {
      hs_dht_query_destroy(t->query);
      t->query = NULL;
    }
    // (records expire on their own; unannouncing is not implemented)
  }
}

void hs_swarm_refresh(hs_swarm_t *sw) {
  for (int i = 0; i < HS_SWARM_MAX_TOPICS; i++) {
    if (sw->topics[i].used) topic_round(&sw->topics[i]);
  }
}

void hs_swarm_destroy(hs_swarm_t *sw) {
  for (int i = 0; i < HS_SWARM_MAX_TOPICS; i++) {
    if (sw->topics[i].used) hs_swarm_leave(sw, sw->topics[i].topic);
  }
  hs_timer_stop(&sw->retry_timer);
  memset(sw->retries, 0, sizeof(sw->retries));
  hs_timer_stop(&sw->lan_timer);
  if (sw->lan_open) {
    hs_udp_close(&sw->lan_sock);
    sw->lan_open = false;
  }
  // cancel announce requests
  hs_dht_req_t *r = sw->hd->dht.requests;
  while (r) {
    hs_dht_req_t *next = r->next;
    if (r->ctx == sw) hs_dht_request_cancel(r);
    r = next;
  }
  // close every connection; open ones get the application's on_close (err 0), so it can free
  // what it attached to them
  while (sw->npeers > 0) {
    hs_conn_t *c = sw->peers[0].conn;
    if (c->state == HS_CONN_CLOSED) {
      peer_remove_conn(sw, c);
      continue;
    }
    hs_conn_destroy(c); // w_close removes it from the peer table
  }
  if (sw->server) {
    hs_server_close(sw->server);
    sw->server = NULL;
  }
}
