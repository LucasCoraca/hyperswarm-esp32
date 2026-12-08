#include "hs_cenc.h"

#include <stdio.h>
#include <string.h>

static bool room(hs_cenc_t *s, size_t n) {
  if (s->error || s->end - s->start < n || s->start > s->end) {
    s->error = true;
    return false;
  }
  return true;
}

size_t hs_uint_size(uint64_t n) {
  return n <= 0xfc ? 1 : n <= 0xffff ? 3 : n <= 0xffffffffULL ? 5 : 9;
}

void hs_enc_u8(hs_cenc_t *s, uint8_t n) {
  if (!room(s, 1)) return;
  s->buf[s->start++] = n;
}

void hs_enc_u16(hs_cenc_t *s, uint16_t n) {
  if (!room(s, 2)) return;
  s->buf[s->start++] = n & 0xff;
  s->buf[s->start++] = n >> 8;
}

void hs_enc_u32(hs_cenc_t *s, uint32_t n) {
  if (!room(s, 4)) return;
  for (int i = 0; i < 4; i++) s->buf[s->start++] = (n >> (8 * i)) & 0xff;
}

void hs_enc_uint(hs_cenc_t *s, uint64_t n) {
  if (n <= 0xfc) {
    hs_enc_u8(s, (uint8_t) n);
  } else if (n <= 0xffff) {
    hs_enc_u8(s, 0xfd);
    hs_enc_u16(s, (uint16_t) n);
  } else if (n <= 0xffffffffULL) {
    hs_enc_u8(s, 0xfe);
    hs_enc_u32(s, (uint32_t) n);
  } else {
    hs_enc_u8(s, 0xff);
    hs_enc_u32(s, (uint32_t) n);
    hs_enc_u32(s, (uint32_t) (n >> 32));
  }
}

void hs_enc_raw(hs_cenc_t *s, const uint8_t *b, size_t len) {
  if (!room(s, len)) return;
  if (len) memcpy(s->buf + s->start, b, len);
  s->start += len;
}

void hs_enc_buffer(hs_cenc_t *s, const uint8_t *b, size_t len) {
  hs_enc_uint(s, len);
  hs_enc_raw(s, b, len);
}

void hs_enc_addr(hs_cenc_t *s, const hs_addr_t *a) {
  if (!room(s, 6)) return;
  memcpy(s->buf + s->start, &a->host, 4); // host already in a.b.c.d byte order
  s->start += 4;
  hs_enc_u16(s, a->port);
}

void hs_enc_addr_array(hs_cenc_t *s, const hs_addr_t *a, size_t n) {
  hs_enc_uint(s, n);
  for (size_t i = 0; i < n; i++) hs_enc_addr(s, &a[i]);
}

uint8_t hs_dec_u8(hs_cenc_t *s) {
  if (!room(s, 1)) return 0;
  return s->buf[s->start++];
}

uint16_t hs_dec_u16(hs_cenc_t *s) {
  if (!room(s, 2)) return 0;
  uint16_t v = s->buf[s->start] | (s->buf[s->start + 1] << 8);
  s->start += 2;
  return v;
}

uint32_t hs_dec_u32(hs_cenc_t *s) {
  if (!room(s, 4)) return 0;
  uint32_t v = 0;
  for (int i = 0; i < 4; i++) v |= (uint32_t) s->buf[s->start + i] << (8 * i);
  s->start += 4;
  return v;
}

uint64_t hs_dec_uint(hs_cenc_t *s) {
  uint8_t a = hs_dec_u8(s);
  if (s->error) return 0;
  if (a <= 0xfc) return a;
  if (a == 0xfd) return hs_dec_u16(s);
  if (a == 0xfe) return hs_dec_u32(s);
  uint64_t lo = hs_dec_u32(s);
  uint64_t hi = hs_dec_u32(s);
  return lo | (hi << 32);
}

const uint8_t *hs_dec_raw(hs_cenc_t *s, size_t len) {
  if (!room(s, len)) return NULL;
  const uint8_t *p = s->buf + s->start;
  s->start += len;
  return p;
}

const uint8_t *hs_dec_buffer(hs_cenc_t *s, size_t *len) {
  uint64_t n = hs_dec_uint(s);
  *len = 0;
  if (s->error) return NULL;
  if (n > s->end - s->start) {
    s->error = true;
    return NULL;
  }
  *len = (size_t) n;
  return hs_dec_raw(s, (size_t) n);
}

void hs_dec_addr(hs_cenc_t *s, hs_addr_t *a) {
  if (!room(s, 6)) {
    memset(a, 0, sizeof(*a));
    return;
  }
  memcpy(&a->host, s->buf + s->start, 4);
  s->start += 4;
  a->port = hs_dec_u16(s);
}

size_t hs_dec_addr_array(hs_cenc_t *s, hs_addr_t *out, size_t max) {
  uint64_t n = hs_dec_uint(s);
  if (s->error) return 0;
  if (n > 0x100000) {
    s->error = true;
    return 0;
  }
  size_t got = 0;
  for (uint64_t i = 0; i < n; i++) {
    hs_addr_t tmp;
    hs_dec_addr(s, &tmp);
    if (s->error) return 0;
    if (got < max) out[got++] = tmp;
  }
  return got;
}

hs_addr_t hs_addr_make(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint16_t port) {
  hs_addr_t r;
  uint8_t *p = (uint8_t *) &r.host;
  p[0] = a;
  p[1] = b;
  p[2] = c;
  p[3] = d;
  r.port = port;
  return r;
}

bool hs_addr_parse(const char *str, hs_addr_t *out) {
  unsigned a, b, c, d, port = 0;
  int n = sscanf(str, "%u.%u.%u.%u:%u", &a, &b, &c, &d, &port);
  if (n < 4 || a > 255 || b > 255 || c > 255 || d > 255 || port > 65535) return false;
  *out = hs_addr_make(a, b, c, d, (uint16_t) port);
  return true;
}

int hs_addr_host_str(const hs_addr_t *a, char *out) {
  const uint8_t *p = (const uint8_t *) &a->host;
  return snprintf(out, 16, "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
}
