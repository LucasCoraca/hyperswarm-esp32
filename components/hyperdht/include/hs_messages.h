// HyperDHT message encodings (lib/messages.js)
#ifndef HS_MESSAGES_H
#define HS_MESSAGES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hs_cenc.h"

#define HS_CMD_PEER_HANDSHAKE 0
#define HS_CMD_PEER_HOLEPUNCH 1
#define HS_CMD_FIND_PEER      2
#define HS_CMD_LOOKUP         3
#define HS_CMD_ANNOUNCE       4
#define HS_CMD_UNANNOUNCE     5

#define HS_MODE_FROM_CLIENT       0
#define HS_MODE_FROM_SERVER       1
#define HS_MODE_FROM_RELAY        2
#define HS_MODE_FROM_SECOND_RELAY 3
#define HS_MODE_REPLY             4

#define HS_FIREWALL_UNKNOWN    0
#define HS_FIREWALL_OPEN       1
#define HS_FIREWALL_CONSISTENT 2
#define HS_FIREWALL_RANDOM     3

#define HS_ERROR_NONE             0
#define HS_ERROR_ABORTED          1
#define HS_ERROR_VERSION_MISMATCH 2
#define HS_ERROR_TRY_LATER        3

#define HS_MAX_ADDRS  8
#define HS_MAX_RELAYS 4

typedef struct {
  uint32_t mode;
  const uint8_t *noise;
  size_t noise_len;
  bool has_peer_address;
  hs_addr_t peer_address;
  bool has_relay_address;
  hs_addr_t relay_address;
} hs_msg_handshake_t;

typedef struct {
  uint32_t mode;
  uint32_t id;
  const uint8_t *payload;
  size_t payload_len;
  bool has_peer_address;
  hs_addr_t peer_address;
} hs_msg_holepunch_t;

typedef struct {
  hs_addr_t relay_address;
  hs_addr_t peer_address;
} hs_relay_info_t;

typedef struct {
  uint32_t version;
  uint32_t error;
  uint32_t firewall;
  bool has_holepunch;
  uint32_t holepunch_id;
  hs_relay_info_t relays[HS_MAX_RELAYS];
  size_t nrelays;
  hs_addr_t addresses4[HS_MAX_ADDRS];
  size_t naddresses4;
  bool has_udx;
  uint32_t udx_version;
  bool udx_reusable;
  uint32_t udx_id;
  uint32_t udx_seq;
  bool has_secret_stream;
  bool has_relay_through;
  bool has_relay_addresses;
  hs_addr_t relay_addresses[HS_MAX_ADDRS];
  size_t nrelay_addresses;
} hs_noise_payload_t;

typedef struct {
  uint32_t error;
  uint32_t firewall;
  uint32_t round;
  bool connected;
  bool punching;
  bool has_addresses;
  hs_addr_t addresses[HS_MAX_ADDRS];
  size_t naddresses;
  bool has_remote_address;
  hs_addr_t remote_address;
  bool has_token;
  uint8_t token[32];
  bool has_remote_token;
  uint8_t remote_token[32];
} hs_holepunch_payload_t;

typedef struct {
  uint8_t public_key[32];
  hs_addr_t relay_addresses[HS_MAX_ADDRS];
  size_t nrelay_addresses;
} hs_peer_record_t;

// Each encoder returns bytes written (0 on overflow).
size_t hs_msg_handshake_encode(const hs_msg_handshake_t *m, uint8_t *out, size_t cap);
bool hs_msg_handshake_decode(const uint8_t *buf, size_t len, hs_msg_handshake_t *m);

size_t hs_msg_holepunch_encode(const hs_msg_holepunch_t *m, uint8_t *out, size_t cap);
bool hs_msg_holepunch_decode(const uint8_t *buf, size_t len, hs_msg_holepunch_t *m);

size_t hs_noise_payload_encode(const hs_noise_payload_t *m, uint8_t *out, size_t cap);
bool hs_noise_payload_decode(const uint8_t *buf, size_t len, hs_noise_payload_t *m);

size_t hs_holepunch_payload_encode(const hs_holepunch_payload_t *m, uint8_t *out, size_t cap);
bool hs_holepunch_payload_decode(const uint8_t *buf, size_t len, hs_holepunch_payload_t *m);

size_t hs_peer_record_encode(const hs_peer_record_t *m, uint8_t *out, size_t cap);
bool hs_peer_record_decode(hs_cenc_t *s, hs_peer_record_t *m);

// announce / unannounce value: flags, peer, (no refresh), signature
size_t hs_announce_encode(const hs_peer_record_t *peer, const uint8_t signature[64], uint8_t *out, size_t cap);

// LOOKUP reply: array of peer records (callback per record). Returns count or -1.
int hs_lookup_reply_decode(const uint8_t *buf, size_t len, void (*cb)(const hs_peer_record_t *p, void *ctx), void *ctx);

#endif
