// HyperDHT: encrypted, holepunched peer-to-peer connections addressed by public key.
#ifndef HS_HYPERDHT_H
#define HS_HYPERDHT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hs_crypto.h"
#include "hs_dht.h"
#include "hs_messages.h"

typedef struct hs_hyperdht_s hs_hyperdht_t;
typedef struct hs_conn_s hs_conn_t;
typedef struct hs_server_s hs_server_t;
typedef struct hs_puncher_s hs_puncher_t;

// connection errors
#define HS_E_PEER_NOT_FOUND     -201
#define HS_E_CONNECTION_FAILED  -202
#define HS_E_HANDSHAKE_INVALID  -203
#define HS_E_SERVER_ERROR       -204
#define HS_E_CANNOT_HOLEPUNCH   -205
#define HS_E_HOLEPUNCH_ABORTED  -206
#define HS_E_HOLEPUNCH_TIMEOUT  -207
#define HS_E_DOUBLE_RANDOM_NAT  -208
#define HS_E_TIMEOUT            -209
#define HS_E_STREAM             -210
#define HS_E_PEER_BUSY          -211

const char *hs_strerror(int err);

typedef struct {
  void (*on_open)(hs_conn_t *c);
  void (*on_data)(hs_conn_t *c, const uint8_t *data, size_t len);
  void (*on_message)(hs_conn_t *c, const uint8_t *data, size_t len); // unordered datagrams
  void (*on_end)(hs_conn_t *c);
  void (*on_drain)(hs_conn_t *c);
  void (*on_close)(hs_conn_t *c, int err);
} hs_conn_callbacks_t;

// ---- NAT sampler + holepuncher (shared by client and server) -----------------

typedef struct {
  hs_addr_t addr; // host + port (port 0 for host-only samples)
  int hits;
} hs_nat_sample_t;

typedef struct {
  hs_addr_t addr;
  bool verified;
} hs_remote_addr_t;

struct hs_puncher_s {
  hs_hyperdht_t *hd;
  hs_udp_t *socket;
  bool initiator;
  // nat analysis
  hs_nat_sample_t samples_host[8];
  int nsamples_host;
  hs_nat_sample_t samples_full[8];
  int nsamples_full;
  hs_addr_t visited[16];
  int nvisited;
  hs_addr_t pinged[8];
  int npinged;
  int sampled;
  int pending_pings;
  bool sample_retry;
  bool analyzed;
  bool frozen;
  uint32_t firewall;
  hs_addr_t addresses[4];
  int naddresses;
  void (*on_analyzed)(hs_puncher_t *p);
  // remote
  uint32_t remote_firewall;
  hs_remote_addr_t remote_addresses[HS_MAX_ADDRS];
  int nremote;
  bool remote_holepunching;
  // punching
  bool punching;
  bool connected;
  bool destroyed;
  int tries;
  hs_addr_t verified_remote;
  hs_timer_t punch_timer;
  void (*on_connect)(hs_puncher_t *p, const hs_addr_t *from);
  void (*on_abort)(hs_puncher_t *p);
  void *data;
};

// ---- connection --------------------------------------------------------------

typedef enum {
  HS_CONN_FINDING,
  HS_CONN_HANDSHAKING,
  HS_CONN_HOLEPUNCHING,
  HS_CONN_CONNECTING, // stream connected, waiting for remote secret stream header
  HS_CONN_OPEN,
  HS_CONN_CLOSED
} hs_conn_state_t;

#define HS_CONN_MAX_RELAYS 6

typedef void (*hs_hp_reply_cb)(hs_conn_t *c, const hs_holepunch_payload_t *rp, const hs_dht_reply_t *r);

typedef struct {
  hs_hp_reply_cb cb;
  hs_addr_t peer_address;
  uint8_t token[32]; // token we sent (to verify the echo)
  bool has_token;
} hs_hp_pending_t;

struct hs_conn_s {
  hs_hyperdht_t *hd;
  hs_conn_t *next;
  bool is_initiator;
  hs_conn_state_t state;
  hs_keypair_t keypair;
  uint8_t remote_public_key[32];
  uint8_t target[32];
  hs_conn_callbacks_t cb;
  void *data;
  int error;

  // client handshake
  hs_noise_t noise;
  uint8_t noise_msg1[256];
  size_t noise_msg1_len;
  hs_dht_query_t *query;
  int handshakes_inflight;
  int attempts;
  hs_addr_t relays_tried[HS_CONN_MAX_RELAYS];
  int nrelays_tried;
  hs_addr_t relay_queue[HS_CONN_MAX_RELAYS];
  int nrelay_queue;
  bool query_done;
  bool defer_query; // direct addresses first, DHT lookup only if they all fail
  bool handshaked;

  // results of the handshake
  hs_addr_t relay_address;  // DHT node used
  hs_addr_t server_address; // as seen by the relay
  hs_addr_t client_address; // our address as seen by the relay
  bool relayed;
  hs_noise_payload_t remote_payload;
  uint8_t tx[32], rx[32], hash[HS_HASH_LEN];
  uint8_t holepunch_secret[32];
  uint8_t local_secret[32]; // for holepunch tokens
  uint32_t round;

  // holepunch (client)
  hs_puncher_t *puncher;
  hs_relay_info_t server_relay;
  bool probe_retry;
  uint8_t remote_token[32];
  bool has_remote_token;
  hs_dht_req_t *hp_req;
  hs_hp_pending_t hp_pending;
  hs_dht_req_t *lan_ping;

  void *swarm; // owning hs_swarm_t, if any

  // server side handshake slot
  hs_server_t *server;
  int hp_id;
  uint8_t *srv_reply; // cached noise reply (resent for duplicate handshakes)
  size_t srv_reply_len;
  bool reply_from_puncher;
  bool lan_pending;
  bool delivered; // on_connection called
  struct {
    bool active;
    hs_dht_request_t req; // copy of the relayed request (value not valid)
    hs_addr_t peer_address;
    bool is_server_relay;
    uint8_t token[32];
    bool has_remote_token;
    uint8_t remote_token[32]; // the client's token, echoed back
    bool has_remote_address;
    hs_addr_t remote_address;
  } srv_hp;

  // transport
  hs_udx_stream_t *stream;
  hs_secretstream_t ss;
  bool ss_ready;
  bool ended_local;
  bool remote_ended;
  hs_timer_t timeout;
  hs_timer_t sleep_timer;
  hs_timer_t keepalive;
  void (*sleep_cb)(hs_conn_t *c);
  uint64_t last_write;
  uint64_t opened_at;
  uint64_t started_at;
};

// ---- server ------------------------------------------------------------------

typedef struct {
  void (*on_connection)(hs_server_t *s, hs_conn_t *c); // set callbacks on c here
  void (*on_listening)(hs_server_t *s);
  // called whenever the set of relays we are announced through changes (after each announce)
  void (*on_announced)(hs_server_t *s);
  // return false to reject a connection from this public key
  bool (*firewall)(hs_server_t *s, const uint8_t remote_public_key[32]);
} hs_server_callbacks_t;

#define HS_SERVER_MAX_SLOTS 8
#define HS_SERVER_MAX_ANNOUNCE 3

struct hs_server_s {
  hs_hyperdht_t *hd;
  hs_server_t *next;
  hs_keypair_t keypair;
  uint8_t target[32];
  hs_server_callbacks_t cb;
  void *data;
  bool listening;
  bool closed;
  hs_conn_t *slots[HS_SERVER_MAX_SLOTS];
  // announcing
  hs_dht_query_t *query;
  hs_relay_info_t relays[HS_SERVER_MAX_ANNOUNCE];
  int nrelays;
  hs_relay_info_t pending_relays[HS_SERVER_MAX_ANNOUNCE];
  int npending_relays;
  int announcing;
  hs_timer_t refresh_timer;
  uint64_t last_announce;
  int ping_inflight;
  int ping_ok;
  int ping_cycles;
  bool updating;
  bool waiting_bootstrap;
};

// ---- the node ----------------------------------------------------------------

typedef struct {
  const hs_addr_t *bootstrap; // NULL = public bootstrap nodes
  int nbootstrap;
  uint16_t port;
  const hs_keypair_t *keypair; // default keypair, NULL = random
  uint32_t connect_timeout_ms; // default 40000
  bool lan;                    // try LAN shortcut (default true)
} hs_hyperdht_opts_t;

struct hs_hyperdht_s {
  hs_dht_t dht;
  hs_loop_t *loop;
  hs_keypair_t default_keypair;
  hs_conn_t *conns;
  hs_server_t *servers;
  uint32_t connect_timeout_ms;
  bool lan;
  uint32_t local_ip;
  // random punch rate limit
  int random_punches;
  uint64_t last_random_punch;
  void (*on_ready)(hs_hyperdht_t *hd);
  void *data;
  struct {
    uint32_t punches_consistent, punches_random, punches_open, lan, direct;
  } stats;
};

int hs_hyperdht_init(hs_hyperdht_t *hd, hs_loop_t *loop, const hs_hyperdht_opts_t *opts);
void hs_hyperdht_destroy(hs_hyperdht_t *hd);
extern const hs_addr_t HS_PUBLIC_BOOTSTRAP[3];

hs_conn_t *hs_connect(hs_hyperdht_t *hd, const uint8_t remote_public_key[32], const hs_keypair_t *keypair,
                      const hs_conn_callbacks_t *cb, void *data);
typedef struct {
  // Addresses where the server's DHT socket may be reachable directly (e.g. found on the LAN).
  // The handshake is sent there first, without a relay.
  const hs_addr_t *direct;
  int ndirect;
  bool no_lookup; // never fall back to a DHT lookup (only the direct addresses are tried)
} hs_connect_opts_t;
hs_conn_t *hs_connect_ex(hs_hyperdht_t *hd, const uint8_t remote_public_key[32], const hs_keypair_t *keypair,
                         const hs_conn_callbacks_t *cb, void *data, const hs_connect_opts_t *opts);
// Returns 1 if more can be written, 0 if the caller should wait for on_drain, -1 on error.
int hs_conn_write(hs_conn_t *c, const uint8_t *data, size_t len);
int hs_conn_send_message(hs_conn_t *c, const uint8_t *data, size_t len);
void hs_conn_end(hs_conn_t *c);
// Read backpressure: while paused the peer is told to stop sending (on_data may still be
// called for the rest of the packet being processed). Typical use: pause when
// hs_conn_write returns 0, resume in on_drain.
void hs_conn_pause(hs_conn_t *c);
void hs_conn_resume(hs_conn_t *c);
void hs_conn_destroy(hs_conn_t *c);

hs_server_t *hs_server_create(hs_hyperdht_t *hd, const hs_server_callbacks_t *cb, void *data);
int hs_server_listen(hs_server_t *s, const hs_keypair_t *keypair);
void hs_server_close(hs_server_t *s);

// internal (shared between client/server translation units)
void hs__conn_on_socket(hs_conn_t *c, hs_udp_t *sock, const hs_addr_t *addr);
void hs__conn_fail(hs_conn_t *c, int err);
hs_conn_t *hs__conn_alloc(hs_hyperdht_t *hd, bool initiator);
hs_puncher_t *hs__puncher_new(hs_hyperdht_t *hd, bool initiator, uint32_t remote_firewall);
void hs__puncher_destroy(hs_puncher_t *p);
// calls cb once the NAT analysis has a result (immediately if it already has)
void hs__puncher_analyze(hs_puncher_t *p, void (*cb)(hs_puncher_t *p));
void hs__puncher_on_raw(hs_dht_t *dht, hs_udp_t *sock, const hs_addr_t *from, const uint8_t *data, size_t len);
void hs__puncher_update_remote(hs_puncher_t *p, const hs_holepunch_payload_t *rp, uint32_t verified_host);
void hs__puncher_nat_add(hs_puncher_t *p, const hs_addr_t *addr, const hs_addr_t *from);
bool hs__puncher_punch(hs_puncher_t *p);
void hs__puncher_open_session(hs_puncher_t *p, const hs_addr_t *addr);
void hs__puncher_ping(hs_puncher_t *p, const hs_addr_t *addr);
void hs__puncher_adopt_socket(hs_puncher_t *p, hs_udp_t *sock);
bool hs__is_bogon(uint32_t host);
bool hs__is_private(uint32_t host);
bool hs__is_reserved(uint32_t host);
bool hs__server_on_request(hs_hyperdht_t *hd, const hs_dht_request_t *req);
void hs__server_on_bootstrapped(hs_hyperdht_t *hd);
void hs__server_on_conn_socket(hs_conn_t *c);

#endif
