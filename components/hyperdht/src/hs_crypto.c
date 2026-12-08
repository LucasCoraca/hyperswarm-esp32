#include "hs_crypto.h"

#include <stdlib.h>
#include <string.h>

#include "hs_cenc.h"

uint8_t HS_NS_ANNOUNCE[32];
uint8_t HS_NS_UNANNOUNCE[32];
uint8_t HS_NS_MUTABLE_PUT[32];
uint8_t HS_NS_PEER_HANDSHAKE[32];
uint8_t HS_NS_PEER_HOLEPUNCH[32];
uint8_t HS_NS_SS_INITIATOR[32];
uint8_t HS_NS_SS_RESPONDER[32];
uint8_t HS_NS_SS_SEND[32];

static void namespace_id(const char *name, uint8_t id, uint8_t out[32]) {
  uint8_t ns[33];
  crypto_generichash(ns, 32, (const uint8_t *) name, strlen(name), NULL, 0);
  ns[32] = id;
  crypto_generichash(out, 32, ns, 33, NULL, 0);
}

int hs_crypto_init(void) {
  static bool done = false;
  if (done) return 0;
  if (sodium_init() < 0) return -1;
  namespace_id("hyperswarm/dht", 4, HS_NS_ANNOUNCE);
  namespace_id("hyperswarm/dht", 5, HS_NS_UNANNOUNCE);
  namespace_id("hyperswarm/dht", 6, HS_NS_MUTABLE_PUT);
  namespace_id("hyperswarm/dht", 0, HS_NS_PEER_HANDSHAKE);
  namespace_id("hyperswarm/dht", 1, HS_NS_PEER_HOLEPUNCH);
  namespace_id("hyperswarm/secret-stream", 0, HS_NS_SS_INITIATOR);
  namespace_id("hyperswarm/secret-stream", 1, HS_NS_SS_RESPONDER);
  namespace_id("hyperswarm/secret-stream", 2, HS_NS_SS_SEND);
  done = true;
  return 0;
}

void hs_keypair_generate(hs_keypair_t *kp) {
  crypto_sign_keypair(kp->public_key, kp->secret_key);
}

void hs_keypair_from_seed(hs_keypair_t *kp, const uint8_t seed[32]) {
  crypto_sign_seed_keypair(kp->public_key, kp->secret_key, seed);
}

void hs_hash(uint8_t out[32], const uint8_t *data, size_t len) {
  crypto_generichash(out, 32, data, len, NULL, 0);
}

// ---- Noise -----------------------------------------------------------------

static const char *PROTOCOL_NAME = "Noise_IK_Ed25519_ChaChaPoly_BLAKE2b";

static void mix_hash(hs_noise_t *n, const uint8_t *data, size_t len) {
  crypto_generichash_state st;
  crypto_generichash_init(&st, NULL, 0, HS_HASH_LEN);
  crypto_generichash_update(&st, n->h, HS_HASH_LEN);
  crypto_generichash_update(&st, data, len);
  crypto_generichash_final(&st, n->h, HS_HASH_LEN);
}

// HMAC-BLAKE2b with 128 byte blocks, 64 byte output. Input is the concatenation of parts.
static void hmac_blake2b(uint8_t out[64], const uint8_t *key, size_t key_len, const uint8_t *const *parts,
                         const size_t *lens, int nparts) {
  uint8_t k[128];
  uint8_t pad[128];
  memset(k, 0, sizeof(k));
  if (key_len > 128) {
    crypto_generichash(k, 64, key, key_len, NULL, 0);
  } else {
    memcpy(k, key, key_len);
  }

  crypto_generichash_state st;
  for (int i = 0; i < 128; i++) pad[i] = 0x36 ^ k[i];
  crypto_generichash_init(&st, NULL, 0, 64);
  crypto_generichash_update(&st, pad, 128);
  for (int i = 0; i < nparts; i++) crypto_generichash_update(&st, parts[i], lens[i]);
  uint8_t inner[64];
  crypto_generichash_final(&st, inner, 64);

  for (int i = 0; i < 128; i++) pad[i] = 0x5c ^ k[i];
  crypto_generichash_init(&st, NULL, 0, 64);
  crypto_generichash_update(&st, pad, 128);
  crypto_generichash_update(&st, inner, 64);
  crypto_generichash_final(&st, out, 64);

  sodium_memzero(k, sizeof(k));
  sodium_memzero(pad, sizeof(pad));
  sodium_memzero(inner, sizeof(inner));
}

// hkdf with empty info, two 64-byte outputs
static void hkdf2(const uint8_t salt[64], const uint8_t *ikm, size_t ikm_len, uint8_t out1[64], uint8_t out2[64]) {
  uint8_t prk[64];
  const uint8_t *p1[] = {ikm};
  size_t l1[] = {ikm_len};
  hmac_blake2b(prk, salt, 64, p1, l1, ikm_len ? 1 : 0);

  uint8_t one = 1, two = 2;
  const uint8_t *p2[] = {&one};
  size_t l2[] = {1};
  hmac_blake2b(out1, prk, 64, p2, l2, 1);

  const uint8_t *p3[] = {out1, &two};
  size_t l3[] = {64, 1};
  hmac_blake2b(out2, prk, 64, p3, l3, 2);
  sodium_memzero(prk, sizeof(prk));
}

static int dh(uint8_t out[32], const uint8_t pub[32], const hs_keypair_t *kp) {
  uint8_t sk[64];
  crypto_hash_sha512(sk, kp->secret_key, 32);
  sk[0] &= 248;
  sk[31] &= 127;
  sk[31] |= 64;
  int r = crypto_scalarmult_ed25519_noclamp(out, sk, pub);
  sodium_memzero(sk, sizeof(sk));
  return r;
}

static int mix_key(hs_noise_t *n, const uint8_t remote[32], const hs_keypair_t *local) {
  uint8_t shared[32], o1[64], o2[64];
  if (dh(shared, remote, local) != 0) return -1;
  hkdf2(n->ck, shared, 32, o1, o2);
  memcpy(n->ck, o1, 64);
  memcpy(n->key, o2, 32);
  n->has_key = true;
  n->nonce = 0;
  sodium_memzero(shared, sizeof(shared));
  return 0;
}

static void make_nonce(uint8_t nonce[12], uint64_t counter) {
  memset(nonce, 0, 12);
  uint32_t c = (uint32_t) counter;
  nonce[4] = c & 0xff;
  nonce[5] = (c >> 8) & 0xff;
  nonce[6] = (c >> 16) & 0xff;
  nonce[7] = (c >> 24) & 0xff;
}

// returns bytes written
static size_t encrypt_and_hash(hs_noise_t *n, const uint8_t *plain, size_t len, uint8_t *out) {
  size_t outlen = len;
  if (n->has_key) {
    uint8_t nonce[12];
    make_nonce(nonce, n->nonce++);
    unsigned long long clen;
    crypto_aead_chacha20poly1305_ietf_encrypt(out, &clen, plain, len, n->h, HS_HASH_LEN, NULL, nonce, n->key);
    outlen = (size_t) clen;
  } else {
    memmove(out, plain, len);
  }
  mix_hash(n, out, outlen);
  return outlen;
}

static int decrypt_and_hash(hs_noise_t *n, const uint8_t *cipher, size_t len, uint8_t *out) {
  size_t outlen = len;
  if (n->has_key) {
    if (len < 16) return -1;
    uint8_t nonce[12];
    make_nonce(nonce, n->nonce++);
    unsigned long long mlen;
    if (crypto_aead_chacha20poly1305_ietf_decrypt(out, &mlen, NULL, cipher, len, n->h, HS_HASH_LEN, nonce, n->key) != 0) {
      return -1;
    }
    outlen = (size_t) mlen;
  } else {
    memmove(out, cipher, len);
  }
  mix_hash(n, cipher, len);
  return (int) outlen;
}

void hs_noise_init(hs_noise_t *n, bool initiator, const hs_keypair_t *s, const uint8_t *prologue,
                   size_t prologue_len, const uint8_t *remote_static) {
  memset(n, 0, sizeof(*n));
  n->initiator = initiator;
  n->s = *s;
  size_t plen = strlen(PROTOCOL_NAME);
  memcpy(n->h, PROTOCOL_NAME, plen); // <= HASHLEN: zero padded
  memcpy(n->ck, n->h, HS_HASH_LEN);
  mix_hash(n, prologue, prologue_len);
  // IK pre-message: responder static
  if (initiator) {
    memcpy(n->rs, remote_static, 32);
    mix_hash(n, n->rs, 32);
  } else {
    mix_hash(n, n->s.public_key, 32);
  }
}

static void noise_final(hs_noise_t *n) {
  uint8_t k1[64], k2[64];
  hkdf2(n->ck, NULL, 0, k1, k2);
  if (n->initiator) {
    memcpy(n->tx, k1, 32);
    memcpy(n->rx, k2, 32);
  } else {
    memcpy(n->tx, k2, 32);
    memcpy(n->rx, k1, 32);
  }
  memcpy(n->hash, n->h, HS_HASH_LEN);
  n->complete = true;
  sodium_memzero(n->e.secret_key, sizeof(n->e.secret_key));
  sodium_memzero(n->key, sizeof(n->key));
  sodium_memzero(n->ck, sizeof(n->ck));
  sodium_memzero(k1, sizeof(k1));
  sodium_memzero(k2, sizeof(k2));
}

int hs_noise_send(hs_noise_t *n, const uint8_t *payload, size_t payload_len, uint8_t *out, size_t out_cap) {
  size_t off = 0;
  if (n->complete) return -1;

  if (n->initiator && n->step == 0) {
    // -> e, es, s, ss
    if (out_cap < payload_len + HS_NOISE_IK_MSG1_OVERHEAD) return -1;
    hs_keypair_generate(&n->e);
    mix_hash(n, n->e.public_key, 32);
    memcpy(out + off, n->e.public_key, 32);
    off += 32;
    if (mix_key(n, n->rs, &n->e) != 0) return -1;  // es
    off += encrypt_and_hash(n, n->s.public_key, 32, out + off);
    if (mix_key(n, n->rs, &n->s) != 0) return -1;  // ss
  } else if (!n->initiator && n->step == 1) {
    // <- e, ee, se
    if (out_cap < payload_len + HS_NOISE_IK_MSG2_OVERHEAD) return -1;
    hs_keypair_generate(&n->e);
    mix_hash(n, n->e.public_key, 32);
    memcpy(out + off, n->e.public_key, 32);
    off += 32;
    if (mix_key(n, n->re, &n->e) != 0) return -1;  // ee
    if (mix_key(n, n->rs, &n->e) != 0) return -1;  // se (responder: local e, remote s)
  } else {
    return -1;
  }

  off += encrypt_and_hash(n, payload, payload_len, out + off);
  n->step++;
  if (n->step == 2) noise_final(n);
  return (int) off;
}

int hs_noise_recv(hs_noise_t *n, const uint8_t *msg, size_t msg_len, uint8_t *payload, size_t payload_cap) {
  size_t off = 0;
  if (n->complete) return -1;

  if (!n->initiator && n->step == 0) {
    if (msg_len < HS_NOISE_IK_MSG1_OVERHEAD) return -1;
    memcpy(n->re, msg, 32);
    off += 32;
    mix_hash(n, n->re, 32);
    if (mix_key(n, n->re, &n->s) != 0) return -1;  // es (responder: local s, remote e)
    uint8_t rs[32];
    if (decrypt_and_hash(n, msg + off, 48, rs) != 32) return -1;
    memcpy(n->rs, rs, 32);
    off += 48;
    if (mix_key(n, n->rs, &n->s) != 0) return -1;  // ss
  } else if (n->initiator && n->step == 1) {
    if (msg_len < HS_NOISE_IK_MSG2_OVERHEAD) return -1;
    memcpy(n->re, msg, 32);
    off += 32;
    mix_hash(n, n->re, 32);
    if (mix_key(n, n->re, &n->e) != 0) return -1;  // ee
    if (mix_key(n, n->re, &n->s) != 0) return -1;  // se (initiator: local s, remote e)
  } else {
    return -1;
  }

  size_t clen = msg_len - off;
  if (clen < 16 || clen - 16 > payload_cap) return -1;
  int r = decrypt_and_hash(n, msg + off, clen, payload);
  if (r < 0) return -1;
  n->step++;
  if (n->step == 2) noise_final(n);
  return r;
}

void hs_noise_holepunch_secret(const uint8_t hash[HS_HASH_LEN], uint8_t out[32]) {
  crypto_generichash(out, 32, HS_NS_PEER_HOLEPUNCH, 32, hash, HS_HASH_LEN);
}

// ---- secret stream ----------------------------------------------------------

void hs_ss_stream_id(const uint8_t hash[HS_HASH_LEN], bool initiator, uint8_t out[32]) {
  crypto_generichash(out, 32, initiator ? HS_NS_SS_INITIATOR : HS_NS_SS_RESPONDER, 32, hash, HS_HASH_LEN);
}

static void put_u24(uint8_t *b, uint32_t n) {
  b[0] = n & 0xff;
  b[1] = (n >> 8) & 0xff;
  b[2] = (n >> 16) & 0xff;
}

void hs_ss_init(hs_secretstream_t *ss, bool initiator, const uint8_t tx[32], const uint8_t rx[32],
                const uint8_t hash[HS_HASH_LEN], uint8_t out[3 + HS_SS_IDHEADER]) {
  memset(ss, 0, sizeof(*ss));
  ss->initiator = initiator;
  ss->max_frame = 65536 + HS_SS_ABYTES;
  memcpy(ss->hash, hash, HS_HASH_LEN);
  memcpy(ss->rx_key, rx, 32);

  put_u24(out, HS_SS_IDHEADER);
  hs_ss_stream_id(hash, initiator, out + 3);
  crypto_secretstream_xchacha20poly1305_init_push(&ss->push, out + 3 + 32, tx);

  // unordered message secrets
  const uint8_t *mine = initiator ? HS_NS_SS_INITIATOR : HS_NS_SS_RESPONDER;
  const uint8_t *theirs = initiator ? HS_NS_SS_RESPONDER : HS_NS_SS_INITIATOR;
  crypto_generichash_state st;
  crypto_generichash_init(&st, hash, HS_HASH_LEN, 32);
  crypto_generichash_update(&st, mine, 32);
  crypto_generichash_update(&st, HS_NS_SS_SEND, 32);
  crypto_generichash_final(&st, ss->send_secret, 32);
  crypto_generichash_init(&st, hash, HS_HASH_LEN, 32);
  crypto_generichash_update(&st, theirs, 32);
  crypto_generichash_update(&st, HS_NS_SS_SEND, 32);
  crypto_generichash_final(&st, ss->recv_secret, 32);
  randombytes_buf(ss->initial, 8);
  memcpy(ss->counter, ss->initial, 8);
}

void hs_ss_free(hs_secretstream_t *ss) {
  free(ss->frame);
  ss->frame = NULL;
  sodium_memzero(ss, sizeof(*ss));
}

size_t hs_ss_encrypt(hs_secretstream_t *ss, const uint8_t *msg, size_t len, uint8_t *out) {
  unsigned long long clen;
  crypto_secretstream_xchacha20poly1305_push(&ss->push, out + 3, &clen, msg, len, NULL, 0,
                                              crypto_secretstream_xchacha20poly1305_TAG_MESSAGE);
  put_u24(out, (uint32_t) clen);
  return 3 + (size_t) clen;
}

static int ss_incoming(hs_secretstream_t *ss, uint8_t *msg, uint32_t len, hs_ss_data_cb ondata, void *ctx) {
  if (!ss->pull_ready) {
    if (len != HS_SS_IDHEADER) return -1;
    uint8_t expected[32];
    hs_ss_stream_id(ss->hash, !ss->initiator, expected);
    if (sodium_memcmp(expected, msg, 32) != 0) return -1;
    if (crypto_secretstream_xchacha20poly1305_init_pull(&ss->pull, msg + 32, ss->rx_key) != 0) return -1;
    ss->pull_ready = true;
    return 0;
  }
  if (len < HS_SS_ABYTES) return -1;
  unsigned long long mlen;
  unsigned char tag;
  // Decrypt in place with m == c exactly (the ciphertext starts after the 1-byte tag), which
  // libsodium supports: the MAC is checked before anything is written, then the plaintext is
  // a plain stream-cipher XOR. (m one byte behind c, i.e. m == msg, corrupts the output.)
  // No second frame-sized buffer: on a microcontroller two of those may not fit.
  uint8_t *out = msg + 1;
  if (crypto_secretstream_xchacha20poly1305_pull(&ss->pull, out, &mlen, &tag, msg, len, NULL, 0) != 0) return -1;
  if (mlen > 0 && ondata) ondata(ctx, out, (size_t) mlen);
  return 0;
}

int hs_ss_feed(hs_secretstream_t *ss, const uint8_t *data, size_t len, hs_ss_data_cb ondata, void *ctx) {
  size_t off = 0;
  while (off < len) {
    if (ss->len_have < 3) {
      ss->len_buf[ss->len_have++] = data[off++];
      if (ss->len_have == 3) {
        ss->frame_len = ss->len_buf[0] | (ss->len_buf[1] << 8) | (ss->len_buf[2] << 16);
        if (ss->frame_len > ss->max_frame) return -1;
        ss->frame_have = 0;
        if (ss->frame_len == 0) {
          ss->len_have = 0;
          continue;
        }
        uint8_t *f = realloc(ss->frame, ss->frame_len);
        if (!f) return -1;
        ss->frame = f;
      }
      continue;
    }
    size_t take = ss->frame_len - ss->frame_have;
    if (take > len - off) take = len - off;
    memcpy(ss->frame + ss->frame_have, data + off, take);
    ss->frame_have += take;
    off += take;
    if (ss->frame_have == ss->frame_len) {
      ss->len_have = 0;
      if (ss_incoming(ss, ss->frame, ss->frame_len, ondata, ctx) != 0) return -1;
      if (ss->frame_len > 4096) { // don't keep big buffers around
        free(ss->frame);
        ss->frame = NULL;
      }
    }
  }
  return 0;
}

size_t hs_ss_box_message(hs_secretstream_t *ss, const uint8_t *msg, size_t len, uint8_t *out) {
  sodium_increment(ss->counter, 8);
  uint8_t nonce[24] = {0};
  memcpy(nonce, ss->counter, 8);
  memcpy(out, ss->counter, 8);
  crypto_secretbox_easy(out + 8, msg, len, nonce, ss->send_secret);
  return 8 + crypto_secretbox_MACBYTES + len;
}

int hs_ss_unbox_message(hs_secretstream_t *ss, uint8_t *buf, size_t len, const uint8_t **plain, size_t *plain_len) {
  if (len < 8 + crypto_secretbox_MACBYTES) return -1;
  uint8_t nonce[24] = {0};
  memcpy(nonce, buf, 8);
  if (crypto_secretbox_open_easy(buf + 8, buf + 8, len - 8, nonce, ss->recv_secret) != 0) return -1;
  *plain = buf + 8;
  *plain_len = len - 8 - crypto_secretbox_MACBYTES;
  return 0;
}

// ---- holepunch payload ---------------------------------------------------------

size_t hs_secure_box(const uint8_t key[32], const uint8_t *plain, size_t len, uint8_t *out) {
  randombytes_buf(out, 24);
  crypto_secretbox_easy(out + 24, plain, len, out, key);
  return 24 + crypto_secretbox_MACBYTES + len;
}

int hs_secure_unbox(const uint8_t key[32], uint8_t *buf, size_t len, uint8_t **plain) {
  if (len <= 24 + crypto_secretbox_MACBYTES) return -1;
  if (crypto_secretbox_open_easy(buf + 24, buf + 24, len - 24, buf, key) != 0) return -1;
  *plain = buf + 24;
  return (int) (len - 24 - crypto_secretbox_MACBYTES);
}

void hs_holepunch_token(const uint8_t secret[32], uint32_t host, uint8_t out[32]) {
  char s[16];
  hs_addr_t a = {.host = host, .port = 0};
  int n = hs_addr_host_str(&a, s);
  crypto_generichash(out, 32, (const uint8_t *) s, (size_t) n, secret, 32);
}

void hs_announce_signable(const uint8_t ns[32], const uint8_t target[32], const uint8_t id[32],
                          const uint8_t token[32], const uint8_t *peer_enc, size_t peer_len,
                          uint8_t out[64]) {
  memcpy(out, ns, 32);
  crypto_generichash_state st;
  crypto_generichash_init(&st, NULL, 0, 32);
  crypto_generichash_update(&st, target, 32);
  crypto_generichash_update(&st, id, 32);
  crypto_generichash_update(&st, token, 32);
  crypto_generichash_update(&st, peer_enc, peer_len);
  crypto_generichash_final(&st, out + 32, 32);
}
