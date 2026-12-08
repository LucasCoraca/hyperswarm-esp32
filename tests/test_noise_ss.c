// Interop driver: performs a Noise IK handshake + secret stream with a peer over
// stdin/stdout lines ("TAG hex"). Used by tests/interop_noise.js.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hs_crypto.h"

static uint8_t buf[70000];

static void print_hex(const char *tag, const uint8_t *b, size_t n) {
  printf("%s ", tag);
  for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
  printf("\n");
  fflush(stdout);
}

static size_t read_line(const char *tag, uint8_t *out) {
  static char line[200000];
  if (!fgets(line, sizeof(line), stdin)) exit(2);
  size_t tl = strlen(tag);
  if (strncmp(line, tag, tl) != 0) {
    fprintf(stderr, "expected %s got %s\n", tag, line);
    exit(3);
  }
  char *h = line + tl + 1;
  size_t n = 0;
  while (h[0] && h[0] != '\n' && h[1]) {
    unsigned v;
    sscanf(h, "%2x", &v);
    out[n++] = (uint8_t) v;
    h += 2;
  }
  return n;
}

static void ondata(void *ctx, const uint8_t *d, size_t n) {
  printf("GOT %.*s\n", (int) n, d);
  fflush(stdout);
}

int main(int argc, char **argv) {
  hs_crypto_init();
  bool initiator = strcmp(argv[1], "init") == 0;
  hs_keypair_t kp;
  uint8_t seed[32];
  memset(seed, initiator ? 1 : 2, 32);
  hs_keypair_from_seed(&kp, seed);
  print_hex("PK", kp.public_key, 32);

  hs_noise_t n;
  uint8_t payload[256];
  int pl;
  if (initiator) {
    uint8_t rpk[32];
    read_line("RPK", rpk);
    hs_noise_init(&n, true, &kp, HS_NS_PEER_HANDSHAKE, 32, rpk);
    int m = hs_noise_send(&n, (const uint8_t *) "hello-from-c", 12, buf, sizeof(buf));
    print_hex("MSG1", buf, m);
    size_t l = read_line("MSG2", buf);
    pl = hs_noise_recv(&n, buf, l, payload, sizeof(payload));
    if (pl < 0) { fprintf(stderr, "recv failed\n"); return 1; }
    print_hex("PAYLOAD", payload, pl);
  } else {
    hs_noise_init(&n, false, &kp, HS_NS_PEER_HANDSHAKE, 32, NULL);
    size_t l = read_line("MSG1", buf);
    pl = hs_noise_recv(&n, buf, l, payload, sizeof(payload));
    if (pl < 0) { fprintf(stderr, "recv failed\n"); return 1; }
    print_hex("PAYLOAD", payload, pl);
    int m = hs_noise_send(&n, (const uint8_t *) "reply-from-c", 12, buf, sizeof(buf));
    print_hex("MSG2", buf, m);
  }
  print_hex("TX", n.tx, 32);
  print_hex("RX", n.rx, 32);
  print_hex("HASH", n.hash, 64);
  uint8_t hp[32];
  hs_noise_holepunch_secret(n.hash, hp);
  print_hex("HPSECRET", hp, 32);

  hs_secretstream_t ss;
  uint8_t hdr[3 + HS_SS_IDHEADER];
  hs_ss_init(&ss, initiator, n.tx, n.rx, n.hash, hdr);
  size_t fl = hs_ss_encrypt(&ss, (const uint8_t *) "ping-from-c", 11, buf + sizeof(hdr));
  memcpy(buf, hdr, sizeof(hdr));
  print_hex("SSOUT", buf, sizeof(hdr) + fl);

  size_t l = read_line("SSIN", buf);
  if (hs_ss_feed(&ss, buf, l, ondata, NULL) != 0) { fprintf(stderr, "ss feed failed\n"); return 1; }

  // unordered message
  size_t bl = hs_ss_box_message(&ss, (const uint8_t *) "udp-msg", 7, buf);
  print_hex("BOX", buf, bl);
  l = read_line("BOXIN", buf);
  const uint8_t *p;
  size_t plen;
  if (hs_ss_unbox_message(&ss, buf, l, &p, &plen) != 0) { fprintf(stderr, "unbox failed\n"); return 1; }
  printf("UNBOX %.*s\n", (int) plen, p);
  printf("DONE\n");
  fflush(stdout);
  hs_ss_free(&ss);
  return 0;
}
