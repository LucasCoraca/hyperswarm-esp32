#include "hs_dht.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sodium.h>

#define REQUEST_TIMEOUT 1000
#define TICK_INTERVAL   5000
#define REFRESH_INTERVAL (5 * 60 * 1000)

void hs_dht_node_id(const hs_addr_t *addr, uint8_t out[32]) {
  uint8_t b[6];
  hs_cenc_t s;
  hs_cenc_init(&s, b, 0, 6);
  hs_enc_addr(&s, addr);
  crypto_generichash(out, 32, b, 6, NULL, 0);
}

static void make_token(hs_dht_t *dht, const hs_addr_t *addr, int i, uint8_t out[32]) {
  char host[16];
  int n = hs_addr_host_str(addr, host);
  crypto_generichash(out, 32, (const uint8_t *) host, n, dht->secrets[i], 32);
}

// ---- routing table (flat list, most recently seen last) ------------------------

static int node_index(hs_dht_t *dht, const hs_addr_t *addr) {
  for (int i = 0; i < dht->nnodes; i++) {
    if (hs_addr_eq(&dht->nodes[i].addr, addr)) return i;
  }
  return -1;
}

static void remove_node_at(hs_dht_t *dht, int i) {
  memmove(&dht->nodes[i], &dht->nodes[i + 1], (dht->nnodes - i - 1) * sizeof(hs_dht_node_t));
  dht->nnodes--;
}

void hs_dht_add_node(hs_dht_t *dht, const hs_addr_t *addr, const uint8_t id[32]) {
  int i = node_index(dht, addr);
  hs_dht_node_t n;
  if (i >= 0) {
    n = dht->nodes[i];
    remove_node_at(dht, i);
  } else {
    if (dht->nnodes == HS_DHT_MAX_NODES) remove_node_at(dht, 0); // evict least recently seen
    n.addr = *addr;
    memcpy(n.id, id, 32);
  }
  n.seen = hs_now_ms();
  dht->nodes[dht->nnodes++] = n;
}

static void remove_node(hs_dht_t *dht, const hs_addr_t *addr) {
  int i = node_index(dht, addr);
  if (i >= 0) remove_node_at(dht, i);
}

int hs_dht_recent_nodes(hs_dht_t *dht, hs_addr_t *out, int max) {
  int n = 0;
  for (int i = dht->nnodes - 1; i >= 0 && n < max; i--) out[n++] = dht->nodes[i].addr;
  return n;
}

static int xor_cmp(const uint8_t *target, const uint8_t *a, const uint8_t *b) {
  for (int i = 0; i < 32; i++) {
    if (a[i] == b[i]) continue;
    return (int) (target[i] ^ a[i]) - (int) (target[i] ^ b[i]);
  }
  return 0;
}

// ---- requests -------------------------------------------------------------------

static void req_free(hs_dht_req_t *r) {
  hs_dht_t *dht = r->dht;
  hs_timer_stop(&r->timer);
  hs_dht_req_t **p = &dht->requests;
  while (*p) {
    if (*p == r) {
      *p = r->next;
      break;
    }
    p = &(*p)->next;
  }
  dht->inflight--;
  free(r->buf);
  free(r);
}

static void req_send(hs_dht_req_t *r) {
  r->sends++;
  r->sent_at = hs_now_ms();
  hs_udp_send(r->socket, &r->to, r->buf, r->len, 0);
  hs_timer_start(&r->timer, r->timeout);
}

static void on_req_timeout(hs_timer_t *t) {
  hs_dht_req_t *r = t->data;
  if (r->sends == 1 && r->oncycle) r->oncycle(r);
  if (r->sends > r->retries) {
    hs_dht_t *dht = r->dht;
    dht->stat_timeouts++;
    remove_node(dht, &r->to);
    hs_dht_reply_cb cb = r->cb;
    void *ctx = r->ctx;
    hs_addr_t to = r->to;
    req_free(r);
    if (cb) {
      hs_dht_reply_t rep;
      memset(&rep, 0, sizeof(rep));
      rep.from = to;
      cb(dht, &rep, HS_DHT_E_TIMEOUT, ctx);
    }
    return;
  }
  req_send(r);
}

static uint8_t *encode_request(hs_dht_t *dht, uint16_t tid, const hs_addr_t *to, bool internal, uint32_t command,
                               const uint8_t *target, const uint8_t *token, const uint8_t *value, size_t value_len,
                               size_t *out_len) {
  size_t cap = 1 + 1 + 2 + 6 + 32 + 9 + 32 + 9 + value_len;
  uint8_t *buf = malloc(cap);
  if (!buf) return NULL;
  hs_cenc_t s;
  hs_cenc_init(&s, buf, 0, cap);
  hs_enc_u8(&s, HS_DHT_REQUEST_ID);
  uint8_t flags = (token ? 2 : 0) | (internal ? 4 : 0) | (target ? 8 : 0) | (value ? 16 : 0);
  hs_enc_uint(&s, flags);
  hs_enc_u16(&s, tid);
  hs_enc_addr(&s, to);
  if (token) hs_enc_raw(&s, token, 32);
  hs_enc_uint(&s, command);
  if (target) hs_enc_raw(&s, target, 32);
  if (value) hs_enc_buffer(&s, value, value_len);
  if (s.error) {
    free(buf);
    return NULL;
  }
  *out_len = s.start;
  return buf;
}

hs_dht_req_t *hs_dht_request(hs_dht_t *dht, const hs_addr_t *to, hs_udp_t *sock, bool internal, uint32_t command,
                             const uint8_t *target, const uint8_t *token, const uint8_t *value, size_t value_len,
                             int retries, hs_dht_reply_cb cb, void *ctx) {
  if (dht->destroyed) return NULL;
  hs_dht_req_t *r = calloc(1, sizeof(*r));
  if (!r) return NULL;
  r->dht = dht;
  r->socket = sock ? sock : dht->socket;
  r->to = *to;
  r->tid = (uint16_t) randombytes_uniform(65536);
  r->retries = retries;
  r->timeout = REQUEST_TIMEOUT;
  r->cb = cb;
  r->ctx = ctx;
  r->buf = encode_request(dht, r->tid, to, internal, command, target, token, value, value_len, &r->len);
  if (!r->buf) {
    free(r);
    return NULL;
  }
  hs_timer_init(dht->loop, &r->timer, on_req_timeout, r);
  r->next = dht->requests;
  dht->requests = r;
  dht->inflight++;
  dht->stat_requests++;
  req_send(r);
  return r;
}

void hs_dht_request_cancel(hs_dht_req_t *r) {
  if (r) req_free(r);
}

hs_dht_req_t *hs_dht_ping(hs_dht_t *dht, const hs_addr_t *to, hs_udp_t *sock, int retries, hs_dht_reply_cb cb, void *ctx) {
  return hs_dht_request(dht, to, sock, true, HS_DHT_PING, NULL, NULL, NULL, 0, retries, cb, ctx);
}

// ---- replies ----------------------------------------------------------------------

static int closest_nodes(hs_dht_t *dht, const uint8_t target[32], hs_addr_t *out, int max) {
  // simple selection: k closest by xor distance from the flat table
  int idx[HS_DHT_MAX_NODES];
  int n = 0;
  for (int i = 0; i < dht->nnodes; i++) {
    int j = n++;
    idx[j] = i;
    while (j > 0 && xor_cmp(target, dht->nodes[idx[j]].id, dht->nodes[idx[j - 1]].id) < 0) {
      int t = idx[j];
      idx[j] = idx[j - 1];
      idx[j - 1] = t;
      j--;
    }
  }
  if (n > max) n = max;
  for (int i = 0; i < n; i++) out[i] = dht->nodes[idx[i]].addr;
  return n;
}

static void send_reply(hs_dht_t *dht, hs_udp_t *sock, const hs_addr_t *to, uint16_t tid, const uint8_t *target,
                       uint32_t error, const uint8_t *value, size_t value_len, bool token, bool closer) {
  hs_addr_t nodes[HS_DHT_K];
  int nn = (closer && target) ? closest_nodes(dht, target, nodes, HS_DHT_K) : 0;
  size_t cap = 1 + 1 + 2 + 6 + 32 + 9 + nn * 6 + 9 + 9 + value_len;
  uint8_t *buf = malloc(cap);
  if (!buf) return;
  hs_cenc_t s;
  hs_cenc_init(&s, buf, 0, cap);
  hs_enc_u8(&s, HS_DHT_RESPONSE_ID);
  uint8_t flags = (token ? 2 : 0) | (nn > 0 ? 4 : 0) | (error > 0 ? 8 : 0) | (value ? 16 : 0);
  hs_enc_uint(&s, flags);
  hs_enc_u16(&s, tid);
  hs_enc_addr(&s, to);
  if (token) {
    uint8_t t[32];
    make_token(dht, to, 1, t);
    hs_enc_raw(&s, t, 32);
  }
  if (nn > 0) hs_enc_addr_array(&s, nodes, nn);
  if (error > 0) hs_enc_uint(&s, error);
  if (value) hs_enc_buffer(&s, value, value_len);
  if (!s.error) hs_udp_send(sock, to, buf, s.start, 0);
  free(buf);
}

void hs_dht_reply(const hs_dht_request_t *req, uint32_t error, const uint8_t *value, size_t value_len, bool token,
                  bool closer_nodes, const hs_addr_t *to, hs_udp_t *sock) {
  send_reply(req->dht, sock ? sock : req->socket, to ? to : &req->from, req->tid,
             req->has_target ? req->target : NULL, error, value, value_len, token, closer_nodes);
}

void hs_dht_relay(const hs_dht_request_t *req, const uint8_t *value, size_t value_len, const hs_addr_t *to, hs_udp_t *sock) {
  size_t len;
  uint8_t *buf = encode_request(req->dht, req->tid, to, req->internal, req->command, req->has_target ? req->target : NULL,
                                NULL, value, value_len, &len);
  if (!buf) return;
  hs_udp_send(sock ? sock : req->socket, to, buf, len, 0);
  free(buf);
}

// ---- incoming datagrams ---------------------------------------------------------------

static void on_request(hs_dht_t *dht, hs_udp_t *sock, const hs_addr_t *from, hs_cenc_t *s) {
  hs_dht_request_t req;
  memset(&req, 0, sizeof(req));
  req.dht = dht;
  req.socket = sock;
  req.from = *from;
  uint64_t flags = hs_dec_uint(s);
  req.tid = hs_dec_u16(s);
  hs_dec_addr(s, &req.to);
  if (flags & 1) {
    const uint8_t *id = hs_dec_raw(s, 32);
    if (id) {
      memcpy(req.id, id, 32);
      req.has_id = true;
    }
  }
  if (flags & 2) {
    const uint8_t *t = hs_dec_raw(s, 32);
    if (t) {
      memcpy(req.token, t, 32);
      req.has_token = true;
    }
  }
  req.internal = (flags & 4) != 0;
  req.command = (uint32_t) hs_dec_uint(s);
  if (flags & 8) {
    const uint8_t *t = hs_dec_raw(s, 32);
    if (t) {
      memcpy(req.target, t, 32);
      req.has_target = true;
    }
  }
  if (flags & 16) req.value = hs_dec_buffer(s, &req.value_len);
  if (s->error) return;

  if (req.has_id) {
    uint8_t expected[32];
    hs_dht_node_id(from, expected);
    if (sodium_memcmp(expected, req.id, 32) == 0) hs_dht_add_node(dht, from, req.id);
  }

  if (req.has_token) {
    uint8_t t0[32], t1[32];
    make_token(dht, from, 0, t0);
    make_token(dht, from, 1, t1);
    if (sodium_memcmp(t0, req.token, 32) != 0 && sodium_memcmp(t1, req.token, 32) != 0) {
      send_reply(dht, sock, from, req.tid, NULL, HS_DHT_ERR_INVALID_TOKEN, NULL, 0, true, false);
      return;
    }
  }

  if (req.internal) {
    switch (req.command) {
      case HS_DHT_PING:
        send_reply(dht, sock, from, req.tid, NULL, 0, NULL, 0, false, false);
        return;
      case HS_DHT_PING_NAT: {
        if (!req.value || req.value_len < 2) return;
        hs_addr_t to = *from;
        to.port = req.value[0] | (req.value[1] << 8);
        if (!to.port) return;
        send_reply(dht, sock, &to, req.tid, NULL, 0, NULL, 0, false, false);
        return;
      }
      case HS_DHT_FIND_NODE:
        if (!req.has_target) return;
        send_reply(dht, sock, from, req.tid, req.target, 0, NULL, 0, false, true);
        return;
      case HS_DHT_DOWN_HINT:
        send_reply(dht, sock, from, req.tid, NULL, 0, NULL, 0, false, false);
        return;
      default:
        send_reply(dht, sock, from, req.tid, req.has_target ? req.target : NULL, HS_DHT_ERR_UNKNOWN_COMMAND, NULL, 0,
                   false, req.has_target);
        return;
    }
  }

  if (!dht->on_request || !dht->on_request(dht, &req)) {
    send_reply(dht, sock, from, req.tid, req.has_target ? req.target : NULL, HS_DHT_ERR_UNKNOWN_COMMAND, NULL, 0,
               false, req.has_target);
  }
}

static void on_response(hs_dht_t *dht, hs_udp_t *sock, const hs_addr_t *from, hs_cenc_t *s) {
  hs_dht_reply_t rep;
  memset(&rep, 0, sizeof(rep));
  rep.from = *from;
  rep.socket = sock;
  uint64_t flags = hs_dec_uint(s);
  uint16_t tid = hs_dec_u16(s);
  hs_dec_addr(s, &rep.to);
  if (flags & 1) {
    const uint8_t *id = hs_dec_raw(s, 32);
    if (id) {
      uint8_t expected[32];
      hs_dht_node_id(from, expected);
      if (sodium_memcmp(expected, id, 32) == 0) {
        memcpy(rep.id, id, 32);
        rep.has_id = true;
      }
    }
  }
  if (flags & 2) {
    const uint8_t *t = hs_dec_raw(s, 32);
    if (t) {
      memcpy(rep.token, t, 32);
      rep.has_token = true;
    }
  }
  if (flags & 4) rep.ncloser = hs_dec_addr_array(s, rep.closer, HS_DHT_MAX_CLOSER);
  if (flags & 8) rep.error = (uint32_t) hs_dec_uint(s);
  if (flags & 16) rep.value = hs_dec_buffer(s, &rep.value_len);
  if (s->error) return;

  for (hs_dht_req_t *r = dht->requests; r; r = r->next) {
    if (r->tid != tid || !hs_addr_eq(&r->to, from)) continue;
    rep.rtt = (uint32_t) (hs_now_ms() - r->sent_at);
    if (rep.has_id) hs_dht_add_node(dht, from, rep.id);
    hs_dht_reply_cb cb = r->cb;
    void *ctx = r->ctx;
    req_free(r);
    if (cb) cb(dht, &rep, 0, ctx);
    return;
  }
}

static void on_datagram(hs_udp_t *sock, const hs_addr_t *from, uint8_t *data, size_t len) {
  hs_dht_t *dht = sock->data;
  if (dht->destroyed || from->port == 0) return;
  if (hs_udx_on_packet(&dht->udx, sock, from, data, len)) return;
  if (len < 2) {
    if (dht->on_raw) dht->on_raw(dht, sock, from, data, len);
    return;
  }
  hs_cenc_t s;
  hs_cenc_init(&s, data, 1, len);
  if (data[0] == HS_DHT_REQUEST_ID) on_request(dht, sock, from, &s);
  else if (data[0] == HS_DHT_RESPONSE_ID) on_response(dht, sock, from, &s);
  else if (dht->on_raw) dht->on_raw(dht, sock, from, data, len);
}

hs_udp_t *hs_dht_socket_new(hs_dht_t *dht) {
  return hs_udp_new(dht->loop, 0, 0, on_datagram, dht);
}

// ---- queries --------------------------------------------------------------------------

static bool seen_has(hs_dht_query_t *q, const hs_addr_t *a) {
  for (int i = 0; i < q->nseen; i++) {
    if (hs_addr_eq(&q->seen[i], a)) return true;
  }
  return false;
}

static bool is_closer(hs_dht_query_t *q, const uint8_t id[32]) {
  return q->nclosest < HS_DHT_K || xor_cmp(q->target, id, q->closest[q->nclosest - 1].id) < 0;
}

static void add_pending(hs_dht_query_t *q, const hs_addr_t *a, const uint8_t *id_or_null) {
  uint8_t id[32];
  if (id_or_null) memcpy(id, id_or_null, 32);
  else hs_dht_node_id(a, id);
  if (sodium_memcmp(id, q->dht->table_id, 32) == 0) return;
  if (!is_closer(q, id)) return;
  if (seen_has(q, a)) return;
  if (q->nseen == HS_QUERY_MAX_SEEN) return;
  q->seen[q->nseen++] = *a;
  // insert sorted (closest first)
  int n = q->npending;
  if (n == HS_QUERY_MAX_PENDING) {
    // replace farthest if this one is closer
    if (xor_cmp(q->target, id, q->pending[n - 1].id) >= 0) return;
    n--;
  }
  int i = n;
  while (i > 0 && xor_cmp(q->target, id, q->pending[i - 1].id) < 0) {
    q->pending[i] = q->pending[i - 1];
    i--;
  }
  q->pending[i].addr = *a;
  memcpy(q->pending[i].id, id, 32);
  q->npending = n + 1;
}

static void push_closest(hs_dht_query_t *q, const hs_dht_reply_t *r) {
  int n = q->nclosest;
  for (int i = 0; i < n; i++) {
    if (memcmp(q->closest[i].id, r->id, 32) == 0) return;
  }
  if (n == HS_DHT_K) {
    if (xor_cmp(q->target, r->id, q->closest[n - 1].id) >= 0) return;
    n--;
  }
  int i = n;
  while (i > 0 && xor_cmp(q->target, r->id, q->closest[i - 1].id) < 0) {
    q->closest[i] = q->closest[i - 1];
    i--;
  }
  hs_dht_closest_t *c = &q->closest[i];
  c->from = r->from;
  c->to = r->to;
  memcpy(c->id, r->id, 32);
  c->has_token = r->has_token;
  if (r->has_token) memcpy(c->token, r->token, 32);
  c->rtt = r->rtt;
  q->nclosest = n + 1;
}

static void query_read_more(hs_dht_query_t *q);

static void query_finish(hs_dht_query_t *q, int err) {
  if (q->finished) return;
  q->finished = true;
  hs_timer_start(&q->tick, 0); // deliver on_done from a clean stack
  (void) err;
}

static void on_query_tick(hs_timer_t *t) {
  hs_dht_query_t *q = t->data;
  if (q->destroyed) {
    free(q->value);
    free(q);
    return;
  }
  if (!q->finished) return;
  hs_dht_t *dht = q->dht;
  // unlink
  hs_dht_query_t **p = &dht->queries;
  while (*p) {
    if (*p == q) {
      *p = q->next;
      break;
    }
    p = &(*p)->next;
  }
  int err = q->nclosest > 0 ? 0 : -1;
  if (q->on_done) q->on_done(q, err, q->ctx);
  free(q->value);
  free(q);
}

static void on_visit(hs_dht_t *dht, const hs_dht_reply_t *r, int err, void *ctx) {
  hs_dht_query_t *q = ctx;
  q->inflight--;
  if (q->destroyed) {
    if (q->inflight == 0) hs_timer_start(&q->tick, 0);
    return;
  }
  if (err) {
    q->errors++;
    query_read_more(q);
    return;
  }
  if (r->error == 0) q->successes++;
  else q->errors++;
  if (r->error == 0 && r->has_id && is_closer(q, r->id)) push_closest(q, r);
  for (size_t i = 0; i < r->ncloser; i++) add_pending(q, &r->closer[i], NULL);
  if (r->error == 0 && q->on_reply) q->on_reply(q, r, q->ctx);
  if (q->destroyed) {
    if (q->inflight == 0) hs_timer_start(&q->tick, 0);
    return;
  }
  query_read_more(q);
}

static void on_visit_cycle(hs_dht_req_t *r) {
  hs_dht_query_t *q = r->ctx;
  if (q->destroyed || q->finished) return;
  q->slow++;
  query_read_more(q);
}

static void query_read_more(hs_dht_query_t *q) {
  if (q->finished || q->destroyed) return;
  int concurrency = q->concurrency + q->slow;
  while (q->inflight < concurrency && q->npending > 0) {
    // take the closest pending
    hs_addr_t to = q->pending[0].addr;
    uint8_t id[32];
    memcpy(id, q->pending[0].id, 32);
    memmove(&q->pending[0], &q->pending[1], (q->npending - 1) * sizeof(q->pending[0]));
    q->npending--;
    if (!is_closer(q, id)) continue;
    hs_dht_req_t *r = hs_dht_request(q->dht, &to, q->socket, q->internal, q->command, q->target, NULL, q->value,
                                     q->value_len, 3, on_visit, q);
    if (!r) continue;
    r->oncycle = on_visit_cycle;
    q->inflight++;
  }
  if (q->npending > 0) return;
  if (q->inflight == 0 || (q->slow >= q->inflight && q->nclosest >= HS_DHT_K)) query_finish(q, 0);
}

hs_dht_query_t *hs_dht_query(hs_dht_t *dht, const uint8_t target[32], bool internal, uint32_t command,
                             const uint8_t *value, size_t value_len, hs_query_reply_cb on_reply,
                             hs_query_done_cb on_done, void *ctx) {
  if (dht->destroyed) return NULL;
  hs_dht_query_t *q = calloc(1, sizeof(*q));
  if (!q) return NULL;
  q->dht = dht;
  memcpy(q->target, target, 32);
  q->internal = internal;
  q->command = command;
  if (value) {
    q->value = malloc(value_len ? value_len : 1);
    memcpy(q->value, value, value_len);
    q->value_len = value_len;
  }
  q->concurrency = 10;
  q->socket = dht->socket;
  q->on_reply = on_reply;
  q->on_done = on_done;
  q->ctx = ctx;
  hs_timer_init(dht->loop, &q->tick, on_query_tick, q);
  q->next = dht->queries;
  dht->queries = q;
  dht->stat_queries++;

  // seed: closest known nodes, then bootstrap nodes
  hs_addr_t nodes[HS_DHT_K];
  int n = closest_nodes(dht, target, nodes, HS_DHT_K);
  for (int i = 0; i < n; i++) {
    int idx = node_index(dht, &nodes[i]);
    add_pending(q, &nodes[i], idx >= 0 ? dht->nodes[idx].id : NULL);
  }
  if (n < HS_DHT_K) {
    for (int i = 0; i < dht->nbootstrap; i++) {
      // bootstrap ids are not trusted for sorting before they answer; hash of address is fine
      add_pending(q, &dht->bootstrap[i], NULL);
    }
  }
  query_read_more(q);
  return q;
}

void hs_dht_query_destroy(hs_dht_query_t *q) {
  if (!q || q->destroyed) return;
  hs_dht_t *dht = q->dht;
  hs_dht_query_t **p = &dht->queries;
  while (*p) {
    if (*p == q) {
      *p = q->next;
      break;
    }
    p = &(*p)->next;
  }
  q->destroyed = true;
  // cancel outstanding requests belonging to this query
  hs_dht_req_t *r = dht->requests;
  while (r) {
    hs_dht_req_t *next = r->next;
    if (r->ctx == q && r->cb == on_visit) {
      req_free(r);
      q->inflight--;
    }
    r = next;
  }
  hs_timer_start(&q->tick, 0);
}

// ---- lifecycle ----------------------------------------------------------------------------

static void on_bootstrap_done(hs_dht_query_t *q, int err, void *ctx) {
  hs_dht_t *dht = ctx;
  dht->last_refresh = hs_now_ms();
  if (!dht->bootstrapped) {
    dht->bootstrapped = true;
    if (dht->on_ready) dht->on_ready(dht);
  }
}

static void refresh(hs_dht_t *dht) {
  dht->last_refresh = hs_now_ms();
  hs_dht_query(dht, dht->table_id, true, HS_DHT_FIND_NODE, NULL, 0, NULL, on_bootstrap_done, dht);
}

static void on_ping_check(hs_dht_t *dht, const hs_dht_reply_t *r, int err, void *ctx) {
  // timeouts already remove the node in on_req_timeout
}

static void on_tick(hs_timer_t *t) {
  hs_dht_t *dht = t->data;
  if (dht->destroyed) return;
  dht->ticks++;
  // rotate token secrets every ~50s
  if (dht->ticks % 10 == 0) {
    memcpy(dht->secrets[0], dht->secrets[1], 32);
    crypto_generichash(dht->secrets[1], 32, dht->secrets[0], 32, NULL, 0);
  }
  uint64_t now = hs_now_ms();
  // ping the two least recently seen nodes every ~40s to keep the table fresh
  if (dht->ticks % 8 == 0) {
    for (int i = 0; i < 2 && i < dht->nnodes; i++) {
      if (now - dht->nodes[i].seen > 60000) hs_dht_ping(dht, &dht->nodes[i].addr, NULL, 1, on_ping_check, NULL);
    }
  }
  if (now - dht->last_refresh > REFRESH_INTERVAL || (dht->nnodes < HS_DHT_K / 2 && now - dht->last_refresh > 30000)) {
    refresh(dht);
  }
  hs_timer_start(&dht->tick, TICK_INTERVAL);
}

int hs_dht_init(hs_dht_t *dht, hs_loop_t *loop, const hs_addr_t *bootstrap, int nbootstrap, uint16_t port) {
  memset(dht, 0, sizeof(*dht));
  dht->loop = loop;
  hs_udx_init(&dht->udx, loop);
  randombytes_buf(dht->table_id, 32);
  randombytes_buf(dht->secrets[0], 32);
  randombytes_buf(dht->secrets[1], 32);
  if (nbootstrap > HS_DHT_MAX_BOOTSTRAP) nbootstrap = HS_DHT_MAX_BOOTSTRAP;
  memcpy(dht->bootstrap, bootstrap, nbootstrap * sizeof(hs_addr_t));
  dht->nbootstrap = nbootstrap;
  dht->socket = hs_udp_new(loop, 0, port, on_datagram, dht);
  if (!dht->socket && port) dht->socket = hs_udp_new(loop, 0, 0, on_datagram, dht);
  if (!dht->socket) return -1;
  hs_timer_init(loop, &dht->tick, on_tick, dht);
  hs_timer_start(&dht->tick, TICK_INTERVAL);
  refresh(dht);
  return 0;
}

void hs_dht_destroy(hs_dht_t *dht) {
  if (dht->destroyed) return;
  dht->destroyed = true;
  hs_timer_stop(&dht->tick);
  while (dht->queries) hs_dht_query_destroy(dht->queries);
  while (dht->requests) {
    hs_dht_req_t *r = dht->requests;
    hs_dht_reply_cb cb = r->cb;
    void *ctx = r->ctx;
    req_free(r);
    if (cb) cb(dht, NULL, HS_DHT_E_DESTROYED, ctx);
  }
  hs_udp_close(dht->socket);
}
