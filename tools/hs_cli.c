// hs_cli: command line client/server for testing the C HyperDHT port.
//   hs_cli connect <bootstrap ip:port|public> <server-pubkey-hex> [bytes]
//   hs_cli listen  <bootstrap ip:port|public> <seed-hex-or-word>
// connect: opens a connection, sends `bytes` of pattern data (default: a hello line), expects
// the server to echo it, verifies, prints a RESULT line and exits.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hs_hyperdht.h"
#include "hs_swarm.h"

#include <sodium.h>

static hs_loop_t loop;
static hs_hyperdht_t hd;
static size_t to_send, sent, echoed;
static int exit_code = 1;
static uint64_t t0, t_open;
static const char *mode;

static uint8_t pat(size_t i) { return (uint8_t) ((i * 13 + 7) & 0xff); }

static int hex2bin(const char *h, uint8_t *out, size_t n) {
  if (strlen(h) != n * 2) return -1;
  for (size_t i = 0; i < n; i++) {
    unsigned v;
    if (sscanf(h + 2 * i, "%2x", &v) != 1) return -1;
    out[i] = (uint8_t) v;
  }
  return 0;
}

static void print_hex(const uint8_t *b, size_t n) {
  for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
}

static void pump(hs_conn_t *c) {
  uint8_t buf[8192];
  while (sent < to_send) {
    size_t n = to_send - sent > sizeof(buf) ? sizeof(buf) : to_send - sent;
    for (size_t i = 0; i < n; i++) buf[i] = pat(sent + i);
    sent += n;
    if (hs_conn_write(c, buf, n) <= 0) return;
  }
}

static void c_open(hs_conn_t *c) {
  t_open = hs_now_ms();
  printf("OPEN after %llums (remote ", (unsigned long long) (t_open - t0));
  char h[16];
  hs_addr_host_str(&c->stream->remote, h);
  printf("%s:%u, relayed=%d, server_fw=%u, lan=%u direct=%u open=%u consistent=%u random=%u)\n", h, c->stream->remote.port,
         c->relayed, (unsigned) c->remote_payload.firewall, (unsigned) hd.stats.lan, (unsigned) hd.stats.direct,
         (unsigned) hd.stats.punches_open, (unsigned) hd.stats.punches_consistent, (unsigned) hd.stats.punches_random);
  fflush(stdout);
  pump(c);
}

static void c_data(hs_conn_t *c, const uint8_t *d, size_t n) {
  for (size_t i = 0; i < n; i++) {
    if (d[i] != pat(echoed + i)) {
      printf("RESULT FAIL echo mismatch at %zu\n", echoed + i);
      exit(1);
    }
  }
  echoed += n;
  if (echoed == to_send) {
    uint64_t now = hs_now_ms();
    printf("RESULT OK connect_ms=%llu transfer_ms=%llu bytes=%zu retransmits=%u\n", (unsigned long long) (t_open - t0),
           (unsigned long long) (now - t_open), echoed, c->stream ? (unsigned) c->stream->retransmits : 0u);
    fflush(stdout);
    exit_code = 0;
    hs_conn_end(c);
    hs_loop_stop(&loop);
  }
}

static void c_drain(hs_conn_t *c) { pump(c); }

static void c_close(hs_conn_t *c, int err) {
  if (exit_code != 0) {
    printf("RESULT FAIL %s after %llums\n", hs_strerror(err), (unsigned long long) (hs_now_ms() - t0));
    fflush(stdout);
  }
  hs_loop_stop(&loop);
}

static hs_conn_callbacks_t client_cb = {
  .on_open = c_open, .on_data = c_data, .on_drain = c_drain, .on_close = c_close};

static uint8_t remote_pk[32];

static void on_ready(hs_hyperdht_t *h) {
  printf("BOOTSTRAPPED nodes=%d after %llums\n", h->dht.nnodes, (unsigned long long) (hs_now_ms() - t0));
  fflush(stdout);
  if (strcmp(mode, "connect") == 0) {
    t0 = hs_now_ms();
    hs_connect(&hd, remote_pk, NULL, &client_cb, NULL);
  }
}

// ---- server ----
static void s_data(hs_conn_t *c, const uint8_t *d, size_t n) {
  int r = hs_conn_write(c, d, n);
  if (getenv("HS_TRACE")) fprintf(stderr, "s_data n=%u r=%d queued=%u paused=%d\n", (unsigned) n, r, (unsigned) c->stream->queued_bytes, c->stream->paused);
  if (r == 0) {
    hs_conn_pause(c); // echo queue is full: stop reading until it drains
  } else if (r < 0) {
    printf("SERVER_ECHO_OVERFLOW n=%u queued=%u paused=%d held=%u\n", (unsigned) n, c->stream ? (unsigned) c->stream->queued_bytes : 0u, c->stream ? c->stream->paused : -1, c->stream ? (unsigned) c->stream->held_bytes : 0u); // only if the client ignores the receive window
    hs_conn_destroy(c);
  }
}
static void s_drain(hs_conn_t *c) {
  if (getenv("HS_TRACE")) fprintf(stderr, "s_drain queued=%u\n", (unsigned) c->stream->queued_bytes);
  hs_conn_resume(c);
}
static void s_end(hs_conn_t *c) { hs_conn_end(c); }
static void s_open(hs_conn_t *c) {
  printf("SERVER_CONNECTION from ");
  print_hex(c->remote_public_key, 32);
  printf("\n");
  fflush(stdout);
}
static void s_close(hs_conn_t *c, int err) {
  printf("SERVER_CONNECTION_CLOSED %s\n", hs_strerror(err));
  fflush(stdout);
}
static hs_conn_callbacks_t server_conn_cb = {.on_open = s_open, .on_data = s_data, .on_end = s_end, .on_drain = s_drain, .on_close = s_close};
static void on_connection(hs_server_t *s, hs_conn_t *c) { c->cb = server_conn_cb; }
static void on_listening(hs_server_t *s) {
  printf("LISTENING ");
  print_hex(s->keypair.public_key, 32);
  printf("\n");
  fflush(stdout);
}

// ---- swarm: every peer says hello once per connection ----
static hs_swarm_t swarm;
static int hellos;
static void hexs(const uint8_t *b, size_t n, char *out) {
  for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", b[i]);
}
static uint64_t sw_t0;
// liveness: when did each peer last send us something
static struct {
  uint8_t pk[32];
  uint64_t last_rx;
} sw_seen[HS_SWARM_MAX_PEERS * 2];
static void sw_touch(const uint8_t *pk) {
  int slot = -1;
  for (int i = 0; i < (int) (sizeof(sw_seen) / sizeof(sw_seen[0])); i++) {
    if (memcmp(sw_seen[i].pk, pk, 32) == 0) {
      slot = i;
      break;
    }
    if (slot < 0 && sw_seen[i].last_rx == 0) slot = i;
  }
  if (slot < 0) return;
  memcpy(sw_seen[slot].pk, pk, 32);
  sw_seen[slot].last_rx = hs_now_ms();
}
static uint64_t sw_last_rx(const uint8_t *pk) {
  for (int i = 0; i < (int) (sizeof(sw_seen) / sizeof(sw_seen[0])); i++) {
    if (sw_seen[i].last_rx && memcmp(sw_seen[i].pk, pk, 32) == 0) return sw_seen[i].last_rx;
  }
  return 0;
}
static void fmt_addr(const hs_addr_t *a, char *out) {
  uint32_t h = a->host;
  sprintf(out, "%u.%u.%u.%u:%u", (unsigned) (h & 255), (unsigned) ((h >> 8) & 255), (unsigned) ((h >> 16) & 255),
          (unsigned) (h >> 24), (unsigned) a->port);
}
static void sw_conn(hs_swarm_t *sw, hs_conn_t *c) {
  char h[65];
  hexs(c->remote_public_key, 32, h);
  printf("SWARM_CONNECTION %s initiator=%d peers=%d\n", h, c->is_initiator, sw->npeers);
}
static void sw_open(hs_conn_t *c) {
  char line[100], h[65], via[24] = "?";
  hexs(c->remote_public_key, 32, h);
  if (c->stream) fmt_addr(&c->stream->remote, via);
  printf("SWARM_OPEN %s via=%s initiator=%d t=%u\n", h, via, c->is_initiator,
         (unsigned) ((hs_now_ms() - sw_t0) / 1000));
  hexs(swarm.keypair.public_key, 32, h);
  int n = snprintf(line, sizeof(line), "hello from %s\n", h);
  hs_conn_write(c, (const uint8_t *) line, (size_t) n);
}
static void sw_data(hs_conn_t *c, const uint8_t *d, size_t n) {
  sw_touch(c->remote_public_key);
  if (n == 5 && memcmp(d, "tick\n", 5) == 0) return; // liveness only
  char h[65];
  hexs(c->remote_public_key, 32, h);
  printf("SWARM_DATA %s %.*s", h, (int) n, (const char *) d);
  if (n && d[n - 1] != '\n') printf("\n");
  hellos++;
}
static void sw_close(hs_conn_t *c, int err) {
  char h[65];
  hexs(c->remote_public_key, 32, h);
  printf("SWARM_CLOSE %s %s\n", h, hs_strerror(err));
}
static void sw_update(hs_swarm_t *sw, const uint8_t *topic, int peers) {
  printf("SWARM_UPDATE found=%d peers=%d announces=%u\n", peers, sw->npeers, (unsigned) sw->stats.announces);
}
static void sw_failed(hs_swarm_t *sw, const uint8_t *pk, int err, int attempt) {
  char h[65];
  hexs(pk, 32, h);
  printf("SWARM_FAIL %s %s attempt=%d\n", h, hs_strerror(err), attempt);
}
// every 5 s: send a tick on every open connection and print who we hear from
static hs_timer_t status_timer;
static void on_status_timer(hs_timer_t *t) {
  char line[48 + HS_SWARM_MAX_PEERS * 16];
  int n = 0, open = 0;
  uint64_t now = hs_now_ms();
  for (int i = 0; i < swarm.npeers; i++) {
    hs_conn_t *c = swarm.peers[i].conn;
    if (c->state != HS_CONN_OPEN) continue;
    open++;
    hs_conn_write(c, (const uint8_t *) "tick\n", 5);
    uint64_t last = sw_last_rx(c->remote_public_key);
    char h[9];
    hexs(c->remote_public_key, 4, h);
    n += snprintf(line + n, sizeof(line) - n, " %s:%d", h, last ? (int) ((now - last) / 1000) : -1);
  }
  line[n] = 0;
  printf("SWARM_STATUS t=%u open=%d lan_rx=%u lan_connects=%u dht_nodes=%d%s\n", (unsigned) ((now - sw_t0) / 1000), open,
         (unsigned) swarm.stats.lan_beacons_rx, (unsigned) swarm.stats.lan_connects, swarm.hd->dht.nnodes, line);
  hs_timer_start(t, 5000);
}
// "allow=a+b+c": only peers whose seed names are listed may connect
static uint8_t allow_pks[8][32];
static int nallow = -1;
static bool sw_firewall(hs_swarm_t *sw, const uint8_t *pk) {
  if (nallow < 0) return true;
  for (int i = 0; i < nallow; i++) {
    if (memcmp(allow_pks[i], pk, 32) == 0) return true;
  }
  return false;
}
static hs_timer_t swarm_timer;
static void on_swarm_timer(hs_timer_t *t) {
  int open = 0;
  for (int i = 0; i < swarm.npeers; i++) open += swarm.peers[i].conn->state == HS_CONN_OPEN;
  printf("SWARM_SUMMARY open=%d peers=%d hellos=%d client_opened=%u server_opened=%u duplicates=%u failed=%u retries=%u lan_connects=%u\n", open,
         swarm.npeers, hellos, (unsigned) swarm.stats.client_opened, (unsigned) swarm.stats.server_opened,
         (unsigned) swarm.stats.duplicates, (unsigned) swarm.stats.failed, (unsigned) swarm.stats.retries,
         (unsigned) swarm.stats.lan_connects);
  exit_code = 0;
  hs_loop_stop(&loop);
}

int main(int argc, char **argv) {
  if (argc < 4) {
    fprintf(stderr, "usage: hs_cli connect <bootstrap> <pubkey> [bytes]\n"
                    "       hs_cli listen <bootstrap> <seed>\n"
                    "       hs_cli swarm <bootstrap> <topic> <seconds> [seed [refresh_ms [nolan,allow=a+b]]]\n");
    return 2;
  }
  setvbuf(stdout, NULL, _IOLBF, 0);
  mode = argv[1];
  hs_addr_t bs[4];
  int nbs = 0;
  hs_hyperdht_opts_t opts = {0};
  if (strcmp(argv[2], "public") != 0) {
    char *list = strdup(argv[2]);
    for (char *tok = strtok(list, ","); tok && nbs < 4; tok = strtok(NULL, ",")) {
      if (!hs_addr_parse(tok, &bs[nbs])) {
        fprintf(stderr, "bad bootstrap %s\n", tok);
        return 2;
      }
      nbs++;
    }
    opts.bootstrap = bs;
    opts.nbootstrap = nbs;
  }
  if (getenv("HS_TIMEOUT")) opts.connect_timeout_ms = atoi(getenv("HS_TIMEOUT"));
  hs_loop_init(&loop);
  hs_crypto_init();
  hs_keypair_t kp;
  if (strcmp(mode, "swarm") == 0) {
    // swarm <bootstrap> <topic-word> <seconds> [seed]
    uint8_t seed[32];
    if (argc > 5) hs_hash(seed, (const uint8_t *) argv[5], strlen(argv[5]));
    else randombytes_buf(seed, 32);
    hs_keypair_from_seed(&kp, seed);
    opts.keypair = &kp;
  } else if (strcmp(mode, "listen") == 0) {
    uint8_t seed[32];
    if (hex2bin(argv[3], seed, 32) != 0) hs_hash(seed, (const uint8_t *) argv[3], strlen(argv[3]));
    hs_keypair_from_seed(&kp, seed);
    opts.keypair = &kp;
  } else {
    if (hex2bin(argv[3], remote_pk, 32) != 0) {
      fprintf(stderr, "bad public key\n");
      return 2;
    }
    to_send = argc > 4 ? strtoul(argv[4], 0, 10) : 64;
  }
  hd.on_ready = on_ready;
  t0 = hs_now_ms();
  if (hs_hyperdht_init(&hd, &loop, &opts) != 0) {
    fprintf(stderr, "init failed\n");
    return 1;
  }
  if (strcmp(mode, "swarm") == 0) {
    uint8_t topic[32];
    hs_hash(topic, (const uint8_t *) argv[3], strlen(argv[3]));
    hs_swarm_callbacks_t swcb = {
      .on_connection = sw_conn, .on_update = sw_update, .on_connect_failed = sw_failed, .firewall = sw_firewall};
    hs_conn_callbacks_t ccb = {.on_open = sw_open, .on_data = sw_data, .on_close = sw_close};
    hs_swarm_init(&swarm, &hd, &kp, &swcb, &ccb, NULL);
    if (getenv("HS_SWARM_REFRESH")) swarm.refresh_ms = atoi(getenv("HS_SWARM_REFRESH"));
    if (argc > 6) swarm.refresh_ms = (uint32_t) atoi(argv[6]); // swarm ... <seed> <refresh_ms>
    // swarm ... <seed> <refresh_ms> <options>: comma separated, "nolan", "allow=name1+name2"
    const char *opt = argc > 7 ? argv[7] : getenv("HS_SWARM_OPTS");
    if (opt) {
      if (strstr(opt, "nolan")) swarm.lan = false;
      const char *a = strstr(opt, "allow=");
      if (a) {
        nallow = 0;
        a += 6;
        while (*a && *a != ',' && nallow < 8) {
          size_t len = strcspn(a, "+,");
          uint8_t seed[32];
          hs_keypair_t akp;
          hs_hash(seed, (const uint8_t *) a, len);
          hs_keypair_from_seed(&akp, seed);
          memcpy(allow_pks[nallow++], akp.public_key, 32);
          a += len;
          if (*a == '+') a++;
        }
      }
    }
    char h[65];
    hexs(kp.public_key, 32, h);
    printf("SWARM_KEY %s\n", h);
    sw_t0 = hs_now_ms();
    hs_swarm_join(&swarm, topic, true, true);
    hs_timer_init(&loop, &status_timer, on_status_timer, NULL);
    hs_timer_start(&status_timer, 5000);
    hs_timer_init(&loop, &swarm_timer, on_swarm_timer, NULL);
    hs_timer_start(&swarm_timer, (uint32_t) atoi(argv[4]) * 1000);
    hs_loop_run(&loop, 0);
    hs_swarm_destroy(&swarm);
    hs_hyperdht_destroy(&hd);
    return exit_code;
  }
  if (strcmp(mode, "listen") == 0) {
    hs_server_callbacks_t scb = {.on_connection = on_connection, .on_listening = on_listening};
    hs_server_t *s = hs_server_create(&hd, &scb, NULL);
    hs_server_listen(s, &kp);
    hs_loop_run(&loop, 0);
    return 0;
  }
  uint32_t limit = getenv("HS_RUN_MS") ? atoi(getenv("HS_RUN_MS")) : 60000;
  hs_loop_run(&loop, limit);
  if (exit_code != 0 && echoed < to_send) printf("RESULT FAIL timeout echoed=%zu/%zu\n", echoed, to_send);
  hs_hyperdht_destroy(&hd);
  return exit_code;
}
