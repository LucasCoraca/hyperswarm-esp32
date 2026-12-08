// dht-rpc compatible client (always ephemeral/firewalled): requests, replies,
// iterative Kademlia queries, a small routing table and datagram dispatch.
#ifndef HS_DHT_H
#define HS_DHT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hs_cenc.h"
#include "hs_loop.h"
#include "hs_udx.h"

#define HS_DHT_REQUEST_ID  0x03
#define HS_DHT_RESPONSE_ID 0x13

// internal commands
#define HS_DHT_PING         0
#define HS_DHT_PING_NAT     1
#define HS_DHT_FIND_NODE    2
#define HS_DHT_DOWN_HINT    3
#define HS_DHT_DELAYED_PING 4

#define HS_DHT_ERR_UNKNOWN_COMMAND 1
#define HS_DHT_ERR_INVALID_TOKEN   2

#define HS_DHT_K 20
#ifndef HS_DHT_MAX_NODES
#define HS_DHT_MAX_NODES 64
#endif
#define HS_DHT_MAX_CLOSER 20
#define HS_DHT_MAX_BOOTSTRAP 8

// request error codes for callbacks
#define HS_DHT_E_TIMEOUT   -1
#define HS_DHT_E_DESTROYED -2

typedef struct hs_dht_s hs_dht_t;
typedef struct hs_dht_req_s hs_dht_req_t;
typedef struct hs_dht_query_s hs_dht_query_t;

typedef struct {
  hs_addr_t from; // responder
  hs_addr_t to;   // our address as seen by the responder
  bool has_id;
  uint8_t id[32];
  bool has_token;
  uint8_t token[32];
  hs_addr_t closer[HS_DHT_MAX_CLOSER];
  size_t ncloser;
  uint32_t error;
  const uint8_t *value; // valid only during the callback
  size_t value_len;
  uint32_t rtt;
  hs_udp_t *socket; // socket the reply arrived on
} hs_dht_reply_t;

typedef struct {
  hs_dht_t *dht;
  hs_udp_t *socket;
  hs_addr_t from;
  hs_addr_t to;
  uint16_t tid;
  bool has_id;
  uint8_t id[32];
  bool has_token;
  uint8_t token[32];
  bool internal;
  uint32_t command;
  bool has_target;
  uint8_t target[32];
  const uint8_t *value;
  size_t value_len;
} hs_dht_request_t;

typedef void (*hs_dht_reply_cb)(hs_dht_t *dht, const hs_dht_reply_t *r, int err, void *ctx);
// Return true if handled, false to reply UNKNOWN_COMMAND
typedef bool (*hs_dht_request_handler)(hs_dht_t *dht, const hs_dht_request_t *req);
// Non-RPC, non-UDX datagram (e.g. the 1-byte holepunch probe)
typedef void (*hs_dht_raw_handler)(hs_dht_t *dht, hs_udp_t *sock, const hs_addr_t *from, const uint8_t *data, size_t len);

struct hs_dht_req_s {
  hs_dht_req_t *next;
  hs_dht_t *dht;
  hs_udp_t *socket;
  hs_addr_t to;
  uint16_t tid;
  uint8_t *buf;
  size_t len;
  int sends;
  int retries;
  uint32_t timeout;
  uint64_t sent_at;
  hs_timer_t timer;
  hs_dht_reply_cb cb;
  void *ctx;
  void (*oncycle)(hs_dht_req_t *r); // first timeout (used by queries)
  bool done;
};

typedef struct {
  hs_addr_t addr;
  uint8_t id[32];
  uint64_t seen;
} hs_dht_node_t;

typedef struct {
  hs_addr_t from;
  hs_addr_t to;
  uint8_t id[32];
  bool has_token;
  uint8_t token[32];
  uint32_t rtt;
} hs_dht_closest_t;

typedef void (*hs_query_reply_cb)(hs_dht_query_t *q, const hs_dht_reply_t *r, void *ctx);
typedef void (*hs_query_done_cb)(hs_dht_query_t *q, int err, void *ctx);

#define HS_QUERY_MAX_PENDING 48
#define HS_QUERY_MAX_SEEN    160

struct hs_dht_query_s {
  hs_dht_query_t *next;
  hs_dht_t *dht;
  uint8_t target[32];
  bool internal;
  uint32_t command;
  uint8_t *value;
  size_t value_len;
  int concurrency;
  int inflight;
  int slow;
  int successes;
  int errors;
  bool destroyed;
  bool finished;
  hs_udp_t *socket;

  hs_dht_closest_t closest[HS_DHT_K];
  int nclosest;

  struct {
    hs_addr_t addr;
    uint8_t id[32];
  } pending[HS_QUERY_MAX_PENDING];
  int npending;

  hs_addr_t seen[HS_QUERY_MAX_SEEN];
  int nseen;

  hs_query_reply_cb on_reply;
  hs_query_done_cb on_done;
  void *ctx;
  hs_timer_t tick;
};

struct hs_dht_s {
  hs_loop_t *loop;
  hs_udx_t udx;
  hs_udp_t *socket;
  uint8_t table_id[32];
  uint8_t secrets[2][32];

  hs_dht_node_t nodes[HS_DHT_MAX_NODES];
  int nnodes;

  hs_addr_t bootstrap[HS_DHT_MAX_BOOTSTRAP];
  int nbootstrap;

  hs_dht_req_t *requests;
  hs_dht_query_t *queries;
  int inflight;

  bool bootstrapped;
  bool destroyed;
  void (*on_ready)(hs_dht_t *dht);

  hs_dht_request_handler on_request;
  hs_dht_raw_handler on_raw;
  void *data; // owner (hyperdht)

  hs_timer_t tick;
  uint32_t ticks;
  uint64_t last_refresh;

  // stats
  uint32_t stat_requests, stat_timeouts, stat_queries;
};

int hs_dht_init(hs_dht_t *dht, hs_loop_t *loop, const hs_addr_t *bootstrap, int nbootstrap, uint16_t port);
void hs_dht_destroy(hs_dht_t *dht);

// Bind an extra socket whose traffic is dispatched like the main socket (UDX, RPC, raw).
hs_udp_t *hs_dht_socket_new(hs_dht_t *dht);

hs_dht_req_t *hs_dht_request(hs_dht_t *dht, const hs_addr_t *to, hs_udp_t *sock, bool internal, uint32_t command,
                             const uint8_t *target, const uint8_t *token, const uint8_t *value, size_t value_len,
                             int retries, hs_dht_reply_cb cb, void *ctx);
void hs_dht_request_cancel(hs_dht_req_t *r);
hs_dht_req_t *hs_dht_ping(hs_dht_t *dht, const hs_addr_t *to, hs_udp_t *sock, int retries, hs_dht_reply_cb cb, void *ctx);

// Replies to an incoming request. to/sock may be NULL for defaults (sender / arrival socket).
void hs_dht_reply(const hs_dht_request_t *req, uint32_t error, const uint8_t *value, size_t value_len, bool token,
                  bool closer_nodes, const hs_addr_t *to, hs_udp_t *sock);
// Forwards a request (same tid/command/target) with a new value to another address.
void hs_dht_relay(const hs_dht_request_t *req, const uint8_t *value, size_t value_len, const hs_addr_t *to, hs_udp_t *sock);

hs_dht_query_t *hs_dht_query(hs_dht_t *dht, const uint8_t target[32], bool internal, uint32_t command,
                             const uint8_t *value, size_t value_len, hs_query_reply_cb on_reply,
                             hs_query_done_cb on_done, void *ctx);
// Stop a query; on_done is not called.
void hs_dht_query_destroy(hs_dht_query_t *q);

void hs_dht_node_id(const hs_addr_t *addr, uint8_t out[32]);
void hs_dht_add_node(hs_dht_t *dht, const hs_addr_t *addr, const uint8_t id[32]);

// Most recently seen nodes (for NAT sampling); returns count
int hs_dht_recent_nodes(hs_dht_t *dht, hs_addr_t *out, int max);

#endif
