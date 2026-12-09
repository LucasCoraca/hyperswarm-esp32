// Hyperswarm-style topics on top of HyperDHT: join a 32-byte topic as a server (announce
// ourselves), a client (look up and connect to the announced peers), or both. One keypair
// is used for the server and all outgoing connections, so each peer is connected once.
#ifndef HS_SWARM_H
#define HS_SWARM_H

#include "hs_hyperdht.h"

#ifndef HS_SWARM_MAX_TOPICS
#define HS_SWARM_MAX_TOPICS 4
#endif
#ifndef HS_SWARM_MAX_PEERS
#define HS_SWARM_MAX_PEERS 16
#endif
#define HS_SWARM_REFRESH_MS (10 * 60 * 1000)
#define HS_SWARM_MAX_RETRY 3       // reconnect attempts after a failed connect (1 s, 5 s, 15 s + jitter)
#define HS_SWARM_MAX_BUSY_RETRY 12 // extra attempts (every 20-40 s) while the peer answers "try later"
// LAN discovery: each joined topic is beaconed by UDP broadcast on the local network, so peers
// on the same LAN find each other (and connect directly) even with no Internet access.
#define HS_SWARM_LAN_PORT 49738
#define HS_SWARM_LAN_INTERVAL_MS 5000
#define HS_SWARM_LAN_TTL_MS 20000 // forget a LAN peer this long after its last beacon
#ifndef HS_SWARM_LAN_PEERS
#define HS_SWARM_LAN_PEERS 16
#endif

typedef struct hs_swarm_s hs_swarm_t;

typedef struct {
  // A new connection (c->is_initiator tells which side we are). Data and events of all
  // connections go to the hs_conn_callbacks_t given to hs_swarm_init; c->data is free for
  // the application.
  void (*on_connection)(hs_swarm_t *sw, hs_conn_t *c);
  // A topic finished a lookup/announce round (peers = records seen in this round)
  void (*on_update)(hs_swarm_t *sw, const uint8_t topic[32], int peers);
  // An outgoing connection failed before opening (optional, for diagnostics)
  void (*on_connect_failed)(hs_swarm_t *sw, const uint8_t public_key[32], int err, int attempt);
  // Optional allowlist: return false to refuse a peer (incoming and outgoing connections)
  bool (*firewall)(hs_swarm_t *sw, const uint8_t public_key[32]);
} hs_swarm_callbacks_t;

typedef struct {
  bool used;
  uint8_t topic[32];
  bool server;
  bool client;
  hs_dht_query_t *query;
  int found; // peer records seen in the current round
  hs_timer_t refresh;
  hs_swarm_t *sw;
} hs_swarm_topic_t;

typedef struct {
  uint8_t public_key[32];
  hs_conn_t *conn;
} hs_swarm_peer_t;

typedef struct {
  bool used;
  uint8_t public_key[32];
  hs_addr_t addr;  // its DHT socket on the LAN
  uint8_t server_topics; // bit i: it is a server for topics[i]
  uint8_t client_topics; // bit i: it is a client for topics[i]
  uint64_t first_seen, last_seen;
} hs_swarm_lan_peer_t;

typedef struct {
  bool used;
  uint8_t public_key[32];
  int attempts;
  int busy;
  uint64_t retry_at;
} hs_swarm_retry_t;

struct hs_swarm_s {
  hs_hyperdht_t *hd;
  hs_keypair_t keypair;
  hs_server_t *server;
  hs_swarm_callbacks_t cb;
  hs_conn_callbacks_t conn_cb;
  void *data;
  int max_peers;
  hs_swarm_topic_t topics[HS_SWARM_MAX_TOPICS];
  hs_swarm_peer_t peers[HS_SWARM_MAX_PEERS];
  int npeers;
  hs_swarm_retry_t retries[HS_SWARM_MAX_PEERS];
  hs_timer_t retry_timer;
  uint32_t refresh_ms;
  // LAN discovery (set lan = false or lan_port before the first join to change)
  bool lan;
  uint16_t lan_port;
  bool lan_open;
  hs_udp_t lan_sock;
  hs_timer_t lan_timer;
  uint64_t lan_last_answer;
  hs_swarm_lan_peer_t lan_peers[HS_SWARM_LAN_PEERS];
  struct {
    uint32_t client_opened, server_opened, duplicates, failed, retries, announces, lan_beacons_rx, lan_connects;
  } stats;
};

// keypair NULL = the node's default keypair. conn_cb receives the events of every connection.
int hs_swarm_init(hs_swarm_t *sw, hs_hyperdht_t *hd, const hs_keypair_t *keypair, const hs_swarm_callbacks_t *cb,
                  const hs_conn_callbacks_t *conn_cb, void *data);
int hs_swarm_join(hs_swarm_t *sw, const uint8_t topic[32], bool server, bool client);
void hs_swarm_leave(hs_swarm_t *sw, const uint8_t topic[32]);
// Runs a lookup/announce round for every topic now.
void hs_swarm_refresh(hs_swarm_t *sw);
// Leaves every topic and closes every connection (conn_cb.on_close(c, 0) runs for open ones),
// then the server. Call before hs_hyperdht_destroy.
void hs_swarm_destroy(hs_swarm_t *sw);

#endif
