// compact-encoding primitives (subset used by HyperDHT)
#ifndef HS_CENC_H
#define HS_CENC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
  uint32_t host; // IPv4 in network byte order as bytes a.b.c.d packed: host = a | b<<8 | c<<16 | d<<24
  uint16_t port;
} hs_addr_t;

typedef struct {
  uint8_t *buf;
  size_t start;
  size_t end;
  bool error; // sticky error flag (overflow on encode / out of bounds on decode)
} hs_cenc_t;

static inline void hs_cenc_init(hs_cenc_t *s, uint8_t *buf, size_t start, size_t end) {
  s->buf = buf;
  s->start = start;
  s->end = end;
  s->error = false;
}

// encoding: writes at start, fails (error=true) if start would exceed end
void hs_enc_uint(hs_cenc_t *s, uint64_t n);
void hs_enc_u8(hs_cenc_t *s, uint8_t n);
void hs_enc_u16(hs_cenc_t *s, uint16_t n);
void hs_enc_u32(hs_cenc_t *s, uint32_t n);
void hs_enc_raw(hs_cenc_t *s, const uint8_t *b, size_t len);
void hs_enc_buffer(hs_cenc_t *s, const uint8_t *b, size_t len);
void hs_enc_addr(hs_cenc_t *s, const hs_addr_t *a);
void hs_enc_addr_array(hs_cenc_t *s, const hs_addr_t *a, size_t n);

size_t hs_uint_size(uint64_t n);

// decoding: reads at start; on failure sets error and returns 0 / NULL
uint64_t hs_dec_uint(hs_cenc_t *s);
uint8_t hs_dec_u8(hs_cenc_t *s);
uint16_t hs_dec_u16(hs_cenc_t *s);
uint32_t hs_dec_u32(hs_cenc_t *s);
const uint8_t *hs_dec_raw(hs_cenc_t *s, size_t len);
// returns pointer into buffer (NULL + len 0 for empty buffer, error flag on failure)
const uint8_t *hs_dec_buffer(hs_cenc_t *s, size_t *len);
void hs_dec_addr(hs_cenc_t *s, hs_addr_t *a);
// decodes up to max entries into out; returns count actually present (excess skipped)
size_t hs_dec_addr_array(hs_cenc_t *s, hs_addr_t *out, size_t max);

// helpers
hs_addr_t hs_addr_make(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint16_t port);
bool hs_addr_parse(const char *str, hs_addr_t *out); // "a.b.c.d:port" or "a.b.c.d"
// writes "a.b.c.d" (max 16 bytes incl NUL); returns length
int hs_addr_host_str(const hs_addr_t *a, char *out);
static inline bool hs_addr_eq(const hs_addr_t *a, const hs_addr_t *b) {
  return a->host == b->host && a->port == b->port;
}

#endif
