// Crypto building blocks for HyperDHT: hashing, namespaces, Noise IK (Ed25519 DH),
// secret-stream framing and holepunch payload boxes. Backed by libsodium.
#ifndef HS_CRYPTO_H
#define HS_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <sodium.h>

#define HS_PK_LEN   32
#define HS_SK_LEN   64
#define HS_HASH_LEN 64 // noise HASHLEN (blake2b-512)

typedef struct {
  uint8_t public_key[HS_PK_LEN];
  uint8_t secret_key[HS_SK_LEN];
} hs_keypair_t;

int hs_crypto_init(void);

void hs_keypair_generate(hs_keypair_t *kp);
void hs_keypair_from_seed(hs_keypair_t *kp, const uint8_t seed[32]);

// blake2b-256(data)
void hs_hash(uint8_t out[32], const uint8_t *data, size_t len);

// HyperDHT namespaces (computed once by hs_crypto_init)
extern uint8_t HS_NS_ANNOUNCE[32];
extern uint8_t HS_NS_UNANNOUNCE[32];
extern uint8_t HS_NS_MUTABLE_PUT[32];
extern uint8_t HS_NS_PEER_HANDSHAKE[32];
extern uint8_t HS_NS_PEER_HOLEPUNCH[32];
// secret-stream namespaces
extern uint8_t HS_NS_SS_INITIATOR[32];
extern uint8_t HS_NS_SS_RESPONDER[32];
extern uint8_t HS_NS_SS_SEND[32];

// ---- Noise IK -------------------------------------------------------------

typedef struct {
  bool initiator;
  bool complete;
  int step; // number of messages processed

  uint8_t h[HS_HASH_LEN];
  uint8_t ck[HS_HASH_LEN];
  uint8_t key[32];
  bool has_key;
  uint64_t nonce;

  hs_keypair_t s;
  hs_keypair_t e;
  uint8_t rs[32];
  uint8_t re[32];

  // results
  uint8_t tx[32];
  uint8_t rx[32];
  uint8_t hash[HS_HASH_LEN];
} hs_noise_t;

// remote_static must be given for the initiator (IK), NULL for the responder
void hs_noise_init(hs_noise_t *n, bool initiator, const hs_keypair_t *s, const uint8_t *prologue,
                   size_t prologue_len, const uint8_t *remote_static);
// Writes the next handshake message. Returns its length or -1.
int hs_noise_send(hs_noise_t *n, const uint8_t *payload, size_t payload_len, uint8_t *out, size_t out_cap);
// Reads a handshake message; writes decrypted payload. Returns payload length or -1.
int hs_noise_recv(hs_noise_t *n, const uint8_t *msg, size_t msg_len, uint8_t *payload, size_t payload_cap);

#define HS_NOISE_IK_MSG1_OVERHEAD (32 + 48 + 16)
#define HS_NOISE_IK_MSG2_OVERHEAD (32 + 16)

// holepunchSecret = blake2b-256(NS_PEER_HOLEPUNCH, key = hash)
void hs_noise_holepunch_secret(const uint8_t hash[HS_HASH_LEN], uint8_t out[32]);

// ---- secret stream --------------------------------------------------------

#define HS_SS_ABYTES     crypto_secretstream_xchacha20poly1305_ABYTES // 17
#define HS_SS_HEADERLEN  crypto_secretstream_xchacha20poly1305_HEADERBYTES // 24
#define HS_SS_IDHEADER   (32 + HS_SS_HEADERLEN) // 56

typedef struct {
  bool initiator;
  uint8_t hash[HS_HASH_LEN];
  uint8_t rx_key[32];
  crypto_secretstream_xchacha20poly1305_state push;
  crypto_secretstream_xchacha20poly1305_state pull;
  bool pull_ready;

  // unordered messages (UDX MESSAGE packets)
  uint8_t send_secret[32];
  uint8_t recv_secret[32];
  uint8_t counter[8];
  uint8_t initial[8];

  // incoming frame parser
  uint8_t len_buf[3];
  int len_have;
  uint32_t frame_len;
  uint8_t *frame;
  uint32_t frame_have;
  uint32_t max_frame;
} hs_secretstream_t;

// out must hold 3 + HS_SS_IDHEADER bytes: the first frame to send.
void hs_ss_init(hs_secretstream_t *ss, bool initiator, const uint8_t tx[32], const uint8_t rx[32],
                const uint8_t hash[HS_HASH_LEN], uint8_t out_header_frame[3 + HS_SS_IDHEADER]);
void hs_ss_free(hs_secretstream_t *ss);
// Encrypts a message into out (needs len + 3 + HS_SS_ABYTES bytes). Returns frame length.
size_t hs_ss_encrypt(hs_secretstream_t *ss, const uint8_t *msg, size_t len, uint8_t *out);

// Feed raw bytes; ondata called for each decrypted non-empty message.
// Returns 0 or -1 on fatal protocol error.
typedef void (*hs_ss_data_cb)(void *ctx, const uint8_t *data, size_t len);
int hs_ss_feed(hs_secretstream_t *ss, const uint8_t *data, size_t len, hs_ss_data_cb ondata, void *ctx);

// Unordered message boxes (8 + 16 + len bytes)
size_t hs_ss_box_message(hs_secretstream_t *ss, const uint8_t *msg, size_t len, uint8_t *out);
int hs_ss_unbox_message(hs_secretstream_t *ss, uint8_t *buf, size_t len, const uint8_t **plain, size_t *plain_len);

void hs_ss_stream_id(const uint8_t hash[HS_HASH_LEN], bool initiator, uint8_t out[32]);

// ---- holepunch secure payload ---------------------------------------------

// encrypt: out = nonce(24) || secretbox(plain). Returns 24 + 16 + len.
size_t hs_secure_box(const uint8_t key[32], const uint8_t *plain, size_t len, uint8_t *out);
// decrypt in place; returns plaintext length or -1. plain points into buf.
int hs_secure_unbox(const uint8_t key[32], uint8_t *buf, size_t len, uint8_t **plain);

// token = blake2b-256(ascii host, key = secret)
void hs_holepunch_token(const uint8_t secret[32], uint32_t host, uint8_t out[32]);

// announce signable: NS(32) || blake2b-256(target||id||token||peer||refresh)
void hs_announce_signable(const uint8_t ns[32], const uint8_t target[32], const uint8_t id[32],
                          const uint8_t token[32], const uint8_t *peer_enc, size_t peer_len,
                          uint8_t out[64]);

#endif
