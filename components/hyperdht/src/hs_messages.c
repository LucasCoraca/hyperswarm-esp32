#include "hs_messages.h"

#include <string.h>

size_t hs_msg_handshake_encode(const hs_msg_handshake_t *m, uint8_t *out, size_t cap) {
  hs_cenc_t s;
  hs_cenc_init(&s, out, 0, cap);
  hs_enc_uint(&s, (m->has_peer_address ? 1 : 0) | (m->has_relay_address ? 2 : 0));
  hs_enc_uint(&s, m->mode);
  hs_enc_buffer(&s, m->noise, m->noise_len);
  if (m->has_peer_address) hs_enc_addr(&s, &m->peer_address);
  if (m->has_relay_address) hs_enc_addr(&s, &m->relay_address);
  return s.error ? 0 : s.start;
}

bool hs_msg_handshake_decode(const uint8_t *buf, size_t len, hs_msg_handshake_t *m) {
  hs_cenc_t s;
  memset(m, 0, sizeof(*m));
  hs_cenc_init(&s, (uint8_t *) buf, 0, len);
  uint64_t flags = hs_dec_uint(&s);
  m->mode = (uint32_t) hs_dec_uint(&s);
  m->noise = hs_dec_buffer(&s, &m->noise_len);
  if (flags & 1) {
    hs_dec_addr(&s, &m->peer_address);
    m->has_peer_address = true;
  }
  if (flags & 2) {
    hs_dec_addr(&s, &m->relay_address);
    m->has_relay_address = true;
  }
  return !s.error;
}

size_t hs_msg_holepunch_encode(const hs_msg_holepunch_t *m, uint8_t *out, size_t cap) {
  hs_cenc_t s;
  hs_cenc_init(&s, out, 0, cap);
  hs_enc_uint(&s, m->has_peer_address ? 1 : 0);
  hs_enc_uint(&s, m->mode);
  hs_enc_uint(&s, m->id);
  hs_enc_buffer(&s, m->payload, m->payload_len);
  if (m->has_peer_address) hs_enc_addr(&s, &m->peer_address);
  return s.error ? 0 : s.start;
}

bool hs_msg_holepunch_decode(const uint8_t *buf, size_t len, hs_msg_holepunch_t *m) {
  hs_cenc_t s;
  memset(m, 0, sizeof(*m));
  hs_cenc_init(&s, (uint8_t *) buf, 0, len);
  uint64_t flags = hs_dec_uint(&s);
  m->mode = (uint32_t) hs_dec_uint(&s);
  m->id = (uint32_t) hs_dec_uint(&s);
  m->payload = hs_dec_buffer(&s, &m->payload_len);
  if (flags & 1) {
    hs_dec_addr(&s, &m->peer_address);
    m->has_peer_address = true;
  }
  return !s.error;
}

size_t hs_noise_payload_encode(const hs_noise_payload_t *m, uint8_t *out, size_t cap) {
  hs_cenc_t s;
  hs_cenc_init(&s, out, 0, cap);
  uint32_t flags = 0;
  if (m->has_holepunch) flags |= 1;
  if (m->naddresses4) flags |= 2;
  if (m->has_udx) flags |= 8;
  if (m->has_secret_stream) flags |= 16;
  if (m->has_relay_addresses) flags |= 64;
  hs_enc_uint(&s, 1);
  hs_enc_uint(&s, flags);
  hs_enc_uint(&s, m->error);
  hs_enc_uint(&s, m->firewall);
  if (m->has_holepunch) {
    hs_enc_uint(&s, m->holepunch_id);
    hs_enc_uint(&s, m->nrelays);
    for (size_t i = 0; i < m->nrelays; i++) {
      hs_enc_addr(&s, &m->relays[i].relay_address);
      hs_enc_addr(&s, &m->relays[i].peer_address);
    }
  }
  if (m->naddresses4) hs_enc_addr_array(&s, m->addresses4, m->naddresses4);
  if (m->has_udx) {
    hs_enc_uint(&s, 1);
    hs_enc_uint(&s, m->udx_reusable ? 1 : 0);
    hs_enc_uint(&s, m->udx_id);
    hs_enc_uint(&s, m->udx_seq);
  }
  if (m->has_secret_stream) hs_enc_uint(&s, 1);
  if (m->has_relay_addresses) hs_enc_addr_array(&s, m->relay_addresses, m->nrelay_addresses);
  return s.error ? 0 : s.start;
}

bool hs_noise_payload_decode(const uint8_t *buf, size_t len, hs_noise_payload_t *m) {
  hs_cenc_t s;
  memset(m, 0, sizeof(*m));
  hs_cenc_init(&s, (uint8_t *) buf, 0, len);
  m->version = (uint32_t) hs_dec_uint(&s);
  if (s.error) return false;
  if (m->version != 1) return true; // caller reports the incompatibility
  uint64_t flags = hs_dec_uint(&s);
  m->error = (uint32_t) hs_dec_uint(&s);
  m->firewall = (uint32_t) hs_dec_uint(&s);
  if (flags & 1) {
    m->has_holepunch = true;
    m->holepunch_id = (uint32_t) hs_dec_uint(&s);
    uint64_t n = hs_dec_uint(&s);
    if (n > 64) return false;
    for (uint64_t i = 0; i < n; i++) {
      hs_relay_info_t r;
      hs_dec_addr(&s, &r.relay_address);
      hs_dec_addr(&s, &r.peer_address);
      if (m->nrelays < HS_MAX_RELAYS) m->relays[m->nrelays++] = r;
    }
  }
  if (flags & 2) m->naddresses4 = hs_dec_addr_array(&s, m->addresses4, HS_MAX_ADDRS);
  if (flags & 4) {
    uint64_t n = hs_dec_uint(&s);
    if (n > 64) return false;
    hs_dec_raw(&s, (size_t) n * 18);
  }
  if (flags & 8) {
    m->has_udx = true;
    m->udx_version = (uint32_t) hs_dec_uint(&s);
    m->udx_reusable = (hs_dec_uint(&s) & 1) != 0;
    m->udx_id = (uint32_t) hs_dec_uint(&s);
    m->udx_seq = (uint32_t) hs_dec_uint(&s);
  }
  if (flags & 16) {
    m->has_secret_stream = true;
    hs_dec_uint(&s);
  }
  if (flags & 32) {
    m->has_relay_through = true;
    hs_dec_uint(&s);
    hs_dec_uint(&s);
    hs_dec_raw(&s, 64);
  }
  if (flags & 64) {
    m->has_relay_addresses = true;
    m->nrelay_addresses = hs_dec_addr_array(&s, m->relay_addresses, HS_MAX_ADDRS);
  }
  return !s.error;
}

size_t hs_holepunch_payload_encode(const hs_holepunch_payload_t *m, uint8_t *out, size_t cap) {
  hs_cenc_t s;
  hs_cenc_init(&s, out, 0, cap);
  uint32_t flags = (m->connected ? 1 : 0) | (m->punching ? 2 : 0) | (m->has_addresses ? 4 : 0) |
                   (m->has_remote_address ? 8 : 0) | (m->has_token ? 16 : 0) | (m->has_remote_token ? 32 : 0);
  hs_enc_uint(&s, flags);
  hs_enc_uint(&s, m->error);
  hs_enc_uint(&s, m->firewall);
  hs_enc_uint(&s, m->round);
  if (m->has_addresses) hs_enc_addr_array(&s, m->addresses, m->naddresses);
  if (m->has_remote_address) hs_enc_addr(&s, &m->remote_address);
  if (m->has_token) hs_enc_raw(&s, m->token, 32);
  if (m->has_remote_token) hs_enc_raw(&s, m->remote_token, 32);
  return s.error ? 0 : s.start;
}

bool hs_holepunch_payload_decode(const uint8_t *buf, size_t len, hs_holepunch_payload_t *m) {
  hs_cenc_t s;
  memset(m, 0, sizeof(*m));
  hs_cenc_init(&s, (uint8_t *) buf, 0, len);
  uint64_t flags = hs_dec_uint(&s);
  m->error = (uint32_t) hs_dec_uint(&s);
  m->firewall = (uint32_t) hs_dec_uint(&s);
  m->round = (uint32_t) hs_dec_uint(&s);
  m->connected = (flags & 1) != 0;
  m->punching = (flags & 2) != 0;
  if (flags & 4) {
    m->has_addresses = true;
    m->naddresses = hs_dec_addr_array(&s, m->addresses, HS_MAX_ADDRS);
  }
  if (flags & 8) {
    m->has_remote_address = true;
    hs_dec_addr(&s, &m->remote_address);
  }
  if (flags & 16) {
    const uint8_t *t = hs_dec_raw(&s, 32);
    if (t) {
      m->has_token = true;
      memcpy(m->token, t, 32);
    }
  }
  if (flags & 32) {
    const uint8_t *t = hs_dec_raw(&s, 32);
    if (t) {
      m->has_remote_token = true;
      memcpy(m->remote_token, t, 32);
    }
  }
  return !s.error;
}

size_t hs_peer_record_encode(const hs_peer_record_t *m, uint8_t *out, size_t cap) {
  hs_cenc_t s;
  hs_cenc_init(&s, out, 0, cap);
  hs_enc_raw(&s, m->public_key, 32);
  hs_enc_addr_array(&s, m->relay_addresses, m->nrelay_addresses);
  return s.error ? 0 : s.start;
}

bool hs_peer_record_decode(hs_cenc_t *s, hs_peer_record_t *m) {
  memset(m, 0, sizeof(*m));
  const uint8_t *pk = hs_dec_raw(s, 32);
  if (!pk) return false;
  memcpy(m->public_key, pk, 32);
  m->nrelay_addresses = hs_dec_addr_array(s, m->relay_addresses, HS_MAX_ADDRS);
  return !s->error;
}

size_t hs_announce_encode(const hs_peer_record_t *peer, const uint8_t signature[64], uint8_t *out, size_t cap) {
  hs_cenc_t s;
  hs_cenc_init(&s, out, 0, cap);
  hs_enc_uint(&s, 1 | 4); // peer + signature
  hs_enc_raw(&s, peer->public_key, 32);
  hs_enc_addr_array(&s, peer->relay_addresses, peer->nrelay_addresses);
  hs_enc_raw(&s, signature, 64);
  return s.error ? 0 : s.start;
}

int hs_lookup_reply_decode(const uint8_t *buf, size_t len, void (*cb)(const hs_peer_record_t *p, void *ctx), void *ctx) {
  hs_cenc_t s;
  hs_cenc_init(&s, (uint8_t *) buf, 0, len);
  uint64_t n = hs_dec_uint(&s);
  if (s.error || n > 1024) return -1;
  for (uint64_t i = 0; i < n; i++) {
    hs_peer_record_t p;
    if (!hs_peer_record_decode(&s, &p)) return -1;
    cb(&p, ctx);
  }
  return (int) n;
}
