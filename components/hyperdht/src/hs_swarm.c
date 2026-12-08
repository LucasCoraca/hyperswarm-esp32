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

// ---- connection callbacks (forwarded to the application) ----------------------------------

static void w_open(hs_conn_t *c) {
  hs_swarm_t *sw = c->swarm;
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
    hs_conn_destroy(old);
  }
  if (!peer_add(sw, c->remote_public_key, c)) {
    hs_conn_destroy(c);
    return;
  }
  c->swarm = sw;
  c->cb = WRAP;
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

static void connect_peer(const hs_peer_record_t *p, void *ctx) {
  hs_swarm_topic_t *t = ctx;
  hs_swarm_t *sw = t->sw;
  t->found++;
  if (!t->client) return;
  if (memcmp(p->public_key, sw->keypair.public_key, 32) == 0) return;
  if (peer_find(sw, p->public_key)) return;
  if (sw->npeers >= sw->max_peers) return;
  hs_conn_t *c = hs_connect(sw->hd, p->public_key, &sw->keypair, &WRAP, NULL);
  if (!c) return;
  c->swarm = sw;
  if (!peer_add(sw, p->public_key, c)) hs_conn_destroy(c);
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
    hs_server_callbacks_t scb = {.on_connection = on_server_connection, .on_announced = on_server_announced};
    sw->server = hs_server_create(sw->hd, &scb, sw);
    if (!sw->server || hs_server_listen(sw->server, &sw->keypair) != 0) return -1;
  }
  schedule(t, 0);
  return 0;
}

void hs_swarm_leave(hs_swarm_t *sw, const uint8_t topic[32]) {
  for (int i = 0; i < HS_SWARM_MAX_TOPICS; i++) {
    hs_swarm_topic_t *t = &sw->topics[i];
    if (!t->used || memcmp(t->topic, topic, 32) != 0) continue;
    t->used = false;
    hs_timer_stop(&t->refresh);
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
  // cancel announce requests
  hs_dht_req_t *r = sw->hd->dht.requests;
  while (r) {
    hs_dht_req_t *next = r->next;
    if (r->ctx == sw) hs_dht_request_cancel(r);
    r = next;
  }
  while (sw->npeers > 0) {
    hs_conn_t *c = sw->peers[0].conn;
    peer_remove_conn(sw, c);
    c->swarm = NULL;
    hs_conn_destroy(c);
  }
  if (sw->server) {
    hs_server_close(sw->server);
    sw->server = NULL;
  }
}
