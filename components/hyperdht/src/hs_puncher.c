// NAT classification and UDP holepunching (port of hyperdht lib/nat.js + lib/holepuncher.js)
#include <stdlib.h>
#include <string.h>

#include <sodium.h>

#include "hs_hyperdht.h"

#ifndef HS_LOG
#define HS_LOG(...) ((void) 0)
#endif

#define MIN_SAMPLES 4
#define HOLEPUNCH_TTL 5
// Sockets opened by the randomized-NAT side of a punch. The odds of the other side's random
// probes hitting one of them scale linearly with this (the reference uses 256).
#ifndef HS_BIRTHDAY_SOCKETS
#if defined(CONFIG_HS_BIRTHDAY_SOCKETS)
#define HS_BIRTHDAY_SOCKETS CONFIG_HS_BIRTHDAY_SOCKETS
#elif defined(ESP_PLATFORM)
#define HS_BIRTHDAY_SOCKETS 16 // bounded by CONFIG_LWIP_MAX_SOCKETS
#else
#define HS_BIRTHDAY_SOCKETS 256
#endif
#endif

static const uint8_t HOLEPUNCH_MSG[1] = {0};

static uint8_t ip_byte(uint32_t host, int i) {
  return ((const uint8_t *) &host)[i];
}

bool hs__is_private(uint32_t host) {
  uint8_t a = ip_byte(host, 0), b = ip_byte(host, 1);
  return a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168);
}

bool hs__is_reserved(uint32_t host) {
  uint8_t a = ip_byte(host, 0), b = ip_byte(host, 1);
  return a == 0 || a == 127 || (a == 169 && b == 254) || (a == 100 && b >= 64 && b <= 127) || a >= 224;
}

bool hs__is_bogon(uint32_t host) {
  return hs__is_private(host) || hs__is_reserved(host);
}

// ---- NAT sampling -------------------------------------------------------------

static void add_sample(hs_nat_sample_t *samples, int *n, int max, const hs_addr_t *a) {
  for (int i = 0; i < *n; i++) {
    if (!hs_addr_eq(&samples[i].addr, a)) continue;
    samples[i].hits++;
    // keep sorted by hits (descending)
    for (; i > 0; i--) {
      if (samples[i - 1].hits >= samples[i].hits) return;
      hs_nat_sample_t t = samples[i - 1];
      samples[i - 1] = samples[i];
      samples[i] = t;
    }
    return;
  }
  if (*n < max) {
    samples[*n].addr = *a;
    samples[*n].hits = 1;
    (*n)++;
  }
}

static void update_firewall(hs_puncher_t *p) {
  if (p->sampled < 3) return;
  int max = p->samples_full[0].hits;
  if (max >= 3) {
    p->firewall = HS_FIREWALL_CONSISTENT;
  } else if (max == 1) {
    p->firewall = HS_FIREWALL_RANDOM;
  } else if (p->nsamples_host == 1 && p->sampled > 3) {
    p->firewall = HS_FIREWALL_RANDOM;
  } else if (p->nsamples_host > 1 && p->nsamples_full > 1 && p->samples_full[1].hits > 1) {
    p->firewall = HS_FIREWALL_CONSISTENT;
  } else if (p->sampled > 4) {
    p->firewall = HS_FIREWALL_RANDOM;
  }
}

static void update_addresses(hs_puncher_t *p) {
  p->naddresses = 0;
  if (p->firewall == HS_FIREWALL_RANDOM) {
    p->addresses[p->naddresses++] = p->samples_host[0].addr;
  } else if (p->firewall == HS_FIREWALL_CONSISTENT) {
    for (int i = 0; i < p->nsamples_full && p->naddresses < 4; i++) {
      if (p->samples_full[i].hits >= 2 || p->naddresses < 2) p->addresses[p->naddresses++] = p->samples_full[i].addr;
    }
  }
}

static void resolve_analysis(hs_puncher_t *p) {
  if (p->analyzed) return;
  p->analyzed = true;
  if (p->on_analyzed) {
    void (*cb)(hs_puncher_t *) = p->on_analyzed;
    p->on_analyzed = NULL;
    cb(p);
  }
}

void hs__puncher_nat_add(hs_puncher_t *p, const hs_addr_t *addr, const hs_addr_t *from) {
  for (int i = 0; i < p->nvisited; i++) {
    if (hs_addr_eq(&p->visited[i], from)) return;
  }
  if (p->nvisited < 16) p->visited[p->nvisited++] = *from;
  hs_addr_t host_only = *addr;
  host_only.port = 0;
  add_sample(p->samples_host, &p->nsamples_host, 8, &host_only);
  add_sample(p->samples_full, &p->nsamples_full, 8, addr);
  if (++p->sampled >= 3 && !p->frozen) {
    update_firewall(p);
    update_addresses(p);
  }
  {
    char h[16];
    hs_addr_host_str(addr, h);
    HS_LOG("puncher %p (%s): sample %s:%u sampled=%d firewall=%u\n", (void *) p, p->initiator ? "client" : "server", h,
           addr->port, p->sampled, p->firewall);
  }
  if (p->firewall == HS_FIREWALL_CONSISTENT || p->firewall == HS_FIREWALL_OPEN || p->sampled >= MIN_SAMPLES) {
    resolve_analysis(p);
  }
}

static void auto_sample(hs_puncher_t *p);

static void on_sample_pong(hs_dht_t *dht, const hs_dht_reply_t *r, int err, void *ctx) {
  hs_puncher_t *p = ctx;
  p->pending_pings--;
  if (!err && r) hs__puncher_nat_add(p, &r->to, &r->from);
  if (p->pending_pings == 0 && p->sampled < MIN_SAMPLES && !p->destroyed) {
    if (p->sample_retry) {
      p->sample_retry = false;
      auto_sample(p);
      if (p->pending_pings > 0) return;
    }
    resolve_analysis(p);
  }
}

static void auto_sample(hs_puncher_t *p) {
  hs_dht_t *dht = &p->hd->dht;
  hs_addr_t nodes[HS_DHT_MAX_NODES];
  int n = hs_dht_recent_nodes(dht, nodes, HS_DHT_MAX_NODES);
  int skip = n >= 8 ? 5 : 0;
  for (int i = 0; i < n && p->sampled + p->pending_pings < MIN_SAMPLES; i++) {
    if (skip > 0) {
      skip--;
      continue;
    }
    bool seen = false;
    for (int j = 0; j < p->nvisited; j++) {
      if (hs_addr_eq(&p->visited[j], &nodes[i])) seen = true;
    }
    if (seen) continue;
    bool pinged = false;
    for (int j = 0; j < p->npinged; j++) {
      if (hs_addr_eq(&p->pinged[j], &nodes[i])) pinged = true;
    }
    if (pinged) continue;
    if (p->npinged < 8) p->pinged[p->npinged++] = nodes[i];
    if (hs_dht_ping(dht, &nodes[i], p->socket, 0, on_sample_pong, p)) p->pending_pings++;
  }
  if (p->pending_pings == 0 && p->sampled < MIN_SAMPLES) resolve_analysis(p);
}

// ---- probes ---------------------------------------------------------------------

void hs__puncher_ping(hs_puncher_t *p, const hs_addr_t *addr) {
  hs_udp_send(p->socket, addr, HOLEPUNCH_MSG, 1, 0);
}

void hs__puncher_open_session(hs_puncher_t *p, const hs_addr_t *addr) {
  hs_udp_send(p->socket, addr, HOLEPUNCH_MSG, 1, HOLEPUNCH_TTL);
}

static hs_udp_t *birthday[HS_BIRTHDAY_SOCKETS];


static void close_birthday(hs_puncher_t *p, hs_udp_t *keep) {
  for (int i = 0; i < HS_BIRTHDAY_SOCKETS; i++) {
    if (birthday[i] && birthday[i]->data2 == p && birthday[i] != keep) {
      hs_udp_close(birthday[i]);
      birthday[i] = NULL;
    } else if (birthday[i] == keep) {
      birthday[i] = NULL;
    }
  }
}

// A stream took over one of this puncher's sockets (main or birthday): detach it so that
// destroying the puncher leaves it open.
void hs__puncher_adopt_socket(hs_puncher_t *p, hs_udp_t *sock) {
  if (sock == p->socket) p->connected = true; // keeps the main socket open on destroy
  for (int i = 0; i < HS_BIRTHDAY_SOCKETS; i++) {
    if (birthday[i] == sock) birthday[i] = NULL;
  }
  if (sock->data2 == p) sock->data2 = NULL;
}

static void puncher_on_message(hs_puncher_t *p, hs_udp_t *sock, const hs_addr_t *from) {
  if (p->destroyed) return;
  {
    char h[16];
    hs_addr_host_str(from, h);
    HS_LOG("puncher %p (%s): probe from %s:%u\n", (void *) p, p->initiator ? "client" : "server", h, from->port);
  }
  if (!p->initiator) {
    hs_udp_send(sock, from, HOLEPUNCH_MSG, 1, 0);
    return;
  }
  if (p->connected) return;
  p->connected = true;
  p->punching = false;
  hs_timer_stop(&p->punch_timer);
  if (sock != p->socket) {
    // a birthday socket won: it becomes the puncher socket
    hs_udp_t *old = p->socket;
    p->socket = sock;
    old->data2 = NULL;
    hs_udp_close(old);
  }
  close_birthday(p, sock);
  if (p->on_connect) p->on_connect(p, from);
}

void hs__puncher_on_raw(hs_dht_t *dht, hs_udp_t *sock, const hs_addr_t *from, const uint8_t *data, size_t len);
void hs__puncher_on_raw(hs_dht_t *dht, hs_udp_t *sock, const hs_addr_t *from, const uint8_t *data, size_t len) {
  hs_puncher_t *p = sock->data2;
  if (!p || len != 1) return;
  puncher_on_message(p, sock, from);
}

static void on_punch_tick(hs_timer_t *t);

static uint32_t coerce(uint32_t fw) {
  return fw == HS_FIREWALL_OPEN ? HS_FIREWALL_CONSISTENT : fw;
}

enum { PUNCH_CONSISTENT = 1, PUNCH_RANDOM_PROBES, PUNCH_BIRTHDAY, PUNCH_BIRTHDAY_KEEPALIVE };
static int punch_mode_of(hs_puncher_t *p);

bool hs__puncher_punch(hs_puncher_t *p) {
  if (p->destroyed || p->connected || p->nremote == 0) return false;
  if (p->punching) return true;
  p->punching = true;
  p->tries = 0;

  uint32_t local = coerce(p->firewall);
  uint32_t remote = coerce(p->remote_firewall);
  HS_LOG("puncher %p (%s): punch local=%u remote=%u nremote=%d\n", (void *) p, p->initiator ? "client" : "server",
         local, remote, p->nremote);
  for (int i = 0; i < p->nremote; i++) {
    char h[16];
    hs_addr_host_str(&p->remote_addresses[i].addr, h);
    HS_LOG("  remote %s:%u verified=%d\n", h, p->remote_addresses[i].addr.port, p->remote_addresses[i].verified);
  }
  int verified = -1;
  for (int i = 0; i < p->nremote; i++) {
    if (p->remote_addresses[i].verified) {
      verified = i;
      break;
    }
  }

  if (local == HS_FIREWALL_CONSISTENT && remote == HS_FIREWALL_CONSISTENT) {
    p->hd->stats.punches_consistent++;
    p->punch_timer.data = p;
    p->verified_remote.port = 0;
    p->tries = 0;
    p->punch_timer.cb = on_punch_tick;
    // the responder waits a second first (the initiator's fast-open ping may already be on its way)
    hs_timer_start(&p->punch_timer, p->initiator ? 0 : 1000);
    p->firewall = local;
    return true;
  }
  if (verified < 0) {
    p->punching = false;
    return false;
  }
  p->verified_remote = p->remote_addresses[verified].addr;
  if (local == HS_FIREWALL_CONSISTENT && remote >= HS_FIREWALL_RANDOM) {
    p->hd->stats.punches_random++;
    p->hd->random_punches++;
    p->tries = 1750;
    hs_timer_start(&p->punch_timer, 0);
    return true;
  }
  if (local >= HS_FIREWALL_RANDOM && remote == HS_FIREWALL_CONSISTENT) {
    p->hd->stats.punches_random++;
    p->hd->random_punches++;
    // open extra sockets, each sending a low-ttl probe
    for (int i = 0; i < HS_BIRTHDAY_SOCKETS; i++) {
      if (birthday[i]) continue;
      hs_udp_t *s = hs_dht_socket_new(&p->hd->dht);
      if (!s) break;
      s->data2 = p;
      birthday[i] = s;
      hs_udp_send(s, &p->verified_remote, HOLEPUNCH_MSG, 1, HOLEPUNCH_TTL);
    }
    p->tries = 1750;
    hs_timer_start(&p->punch_timer, 100);
    return true;
  }
  p->punching = false;
  return false;
}

static int punch_mode_of(hs_puncher_t *p) {
  uint32_t local = coerce(p->firewall);
  uint32_t remote = coerce(p->remote_firewall);
  if (local == HS_FIREWALL_CONSISTENT && remote == HS_FIREWALL_CONSISTENT) return PUNCH_CONSISTENT;
  if (local == HS_FIREWALL_CONSISTENT) return PUNCH_RANDOM_PROBES;
  return PUNCH_BIRTHDAY_KEEPALIVE;
}

static void punch_failed(hs_puncher_t *p) {
  HS_LOG("puncher %p: punch failed\n", (void *) p);
  p->punching = false;
  if (!p->connected) {
    void (*cb)(hs_puncher_t *) = p->on_abort;
    p->on_abort = NULL;
    if (cb) cb(p);
  }
}

static void on_punch_tick(hs_timer_t *t) {
  hs_puncher_t *p = t->data;
  if (p->destroyed || !p->punching || p->connected) return;
  switch (punch_mode_of(p)) {
    case PUNCH_CONSISTENT: {
      if (p->tries++ >= 10) {
        punch_failed(p);
        return;
      }
      for (int i = 0; i < p->nremote; i++) {
        if (!p->remote_addresses[i].verified && (p->tries & 3) != 0) continue;
        hs__puncher_ping(p, &p->remote_addresses[i].addr);
      }
      hs_timer_start(&p->punch_timer, 1000);
      return;
    }
    case PUNCH_RANDOM_PROBES: {
      if (p->tries-- <= 0) {
        punch_failed(p);
        return;
      }
      hs_addr_t a = p->verified_remote;
      a.port = (uint16_t) (1000 + randombytes_uniform(64536));
      hs__puncher_ping(p, &a);
      hs_timer_start(&p->punch_timer, 20);
      return;
    }
    default: {
      if (p->tries-- <= 0) {
        punch_failed(p);
        return;
      }
      // round robin over the main socket and the birthday sockets
      int idx = p->tries % (HS_BIRTHDAY_SOCKETS + 1);
      hs_udp_t *s = idx == HS_BIRTHDAY_SOCKETS ? p->socket : birthday[idx];
      if (s && (s == p->socket || s->data2 == p)) hs_udp_send(s, &p->verified_remote, HOLEPUNCH_MSG, 1, 0);
      hs_timer_start(&p->punch_timer, 20);
      return;
    }
  }
}

// ---- lifecycle ---------------------------------------------------------------------

hs_puncher_t *hs__puncher_new(hs_hyperdht_t *hd, bool initiator, uint32_t remote_firewall) {
  hs_puncher_t *p = calloc(1, sizeof(*p));
  if (!p) return NULL;
  p->hd = hd;
  p->initiator = initiator;
  p->remote_firewall = remote_firewall;
  p->firewall = HS_FIREWALL_UNKNOWN;
  p->sample_retry = true;
  p->socket = hs_dht_socket_new(&hd->dht);
  if (!p->socket) {
    free(p);
    return NULL;
  }
  p->socket->data2 = p;
  hs_timer_init(hd->loop, &p->punch_timer, on_punch_tick, p);
  auto_sample(p);
  return p;
}

void hs__puncher_analyze(hs_puncher_t *p, void (*cb)(hs_puncher_t *p)) {
  if (p->analyzed) {
    cb(p);
    return;
  }
  p->on_analyzed = cb;
}

void hs__puncher_update_remote(hs_puncher_t *p, const hs_holepunch_payload_t *rp, uint32_t verified_host) {
  int n = 0;
  hs_remote_addr_t next[HS_MAX_ADDRS];
  if (rp->has_addresses) {
    for (size_t i = 0; i < rp->naddresses && n < HS_MAX_ADDRS; i++) {
      bool verified = rp->addresses[i].host == verified_host && verified_host != 0;
      for (int j = 0; j < p->nremote; j++) {
        if (p->remote_addresses[j].verified && p->remote_addresses[j].addr.host == rp->addresses[i].host) verified = true;
      }
      next[n].addr = rp->addresses[i];
      next[n].verified = verified;
      n++;
    }
  }
  memcpy(p->remote_addresses, next, sizeof(next[0]) * n);
  p->nremote = n;
  p->remote_firewall = rp->firewall;
  p->remote_holepunching = rp->punching;
}

static void on_puncher_free(hs_timer_t *t) {
  free(t->data);
}

void hs__puncher_destroy(hs_puncher_t *p) {
  if (!p || p->destroyed) return;
  p->destroyed = true;
  p->punching = false;
  hs_timer_stop(&p->punch_timer);
  if (p->hd->random_punches > 0 && p->verified_remote.port && punch_mode_of(p) != PUNCH_CONSISTENT) {
    p->hd->random_punches--;
    p->hd->last_random_punch = hs_now_ms();
  }
  // cancel outstanding sample pings
  hs_dht_req_t *r = p->hd->dht.requests;
  while (r) {
    hs_dht_req_t *next = r->next;
    if (r->ctx == p) hs_dht_request_cancel(r);
    r = next;
  }
  close_birthday(p, NULL);
  if (p->socket) {
    p->socket->data2 = NULL;
    if (!p->connected) hs_udp_close(p->socket); // when connected the stream owns the socket
  }
  if (!p->connected && p->on_abort) {
    void (*cb)(hs_puncher_t *) = p->on_abort;
    p->on_abort = NULL;
    cb(p);
  }
  p->punch_timer.cb = on_puncher_free;
  hs_timer_start(&p->punch_timer, 0);
}
