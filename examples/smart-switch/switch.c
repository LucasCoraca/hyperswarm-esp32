// Smart switch example (see README.md). Protocol: newline-terminated text lines.
//   controller -> switch: "on" | "off" | "toggle" | "status"
//   switch -> controller: "state=on" | "state=off" (on connect and after every command)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "switch.h"

static const switch_config_t *cfg;
static hs_loop_t loop;
static hs_hyperdht_t hd;
static hs_swarm_t swarm;
static hs_timer_t stop_timer;
static bool state;
static int replies;

typedef struct {
  char buf[64];
  size_t len;
} line_buf_t;

static void hex(const uint8_t *b, size_t n, char *out) {
  for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", b[i]);
}

// Who may talk to us. The topic only tells devices where to meet; this is the actual
// access control. Both incoming and outgoing connections are checked.
static bool allow(hs_swarm_t *sw, const uint8_t pk[32]) {
  if (!cfg->allowed || cfg->nallowed == 0) return true;
  for (int i = 0; i < cfg->nallowed; i++) {
    if (memcmp(cfg->allowed[i], pk, 32) == 0) return true;
  }
  return false;
}

static void send_line(hs_conn_t *c, const char *s) {
  hs_conn_write(c, (const uint8_t *) s, strlen(s));
  hs_conn_write(c, (const uint8_t *) "\n", 1);
}

static void send_state(hs_conn_t *c) {
  send_line(c, state ? "state=on" : "state=off");
}

static void handle_line(hs_conn_t *c, const char *line) {
  char who[17];
  hex(c->remote_public_key, 8, who);
  if (cfg->controller) {
    printf("REPLY %s %s\n", who, line);
    replies++;
    return;
  }
  if (strcmp(line, "on") == 0 || strcmp(line, "off") == 0 || strcmp(line, "toggle") == 0) {
    state = strcmp(line, "toggle") == 0 ? !state : strcmp(line, "on") == 0;
    if (cfg->set_output) cfg->set_output(state);
    printf("COMMAND %s from %s -> state=%s\n", line, who, state ? "on" : "off");
  } else if (strcmp(line, "status") != 0) {
    send_line(c, "error=unknown-command");
    return;
  }
  send_state(c);
}

static void on_open(hs_conn_t *c) {
  c->data = calloc(1, sizeof(line_buf_t));
  char who[17];
  hex(c->remote_public_key, 8, who);
  printf("CONNECTED %s\n", who);
  if (cfg->controller) send_line(c, cfg->command);
  else send_state(c);
}

static void on_data(hs_conn_t *c, const uint8_t *d, size_t n) {
  line_buf_t *lb = c->data;
  if (!lb) return;
  for (size_t i = 0; i < n; i++) {
    if (d[i] == '\n') {
      lb->buf[lb->len] = 0;
      handle_line(c, lb->buf);
      if (c->state == HS_CONN_CLOSED) return;
      lb->len = 0;
    } else if (lb->len < sizeof(lb->buf) - 1) {
      lb->buf[lb->len++] = (char) d[i];
    }
  }
}

static void on_close(hs_conn_t *c, int err) {
  free(c->data); // the connection itself is freed by the library after this returns
  c->data = NULL;
}

static void on_stop(hs_timer_t *t) {
  hs_loop_stop(&loop);
}

int switch_run(const switch_config_t *config) {
  cfg = config;
  if (hs_loop_init(&loop) != 0 || hs_crypto_init() != 0) return 1;

  hs_keypair_t kp;
  hs_keypair_from_seed(&kp, cfg->seed);
  char h[65];
  hex(kp.public_key, 32, h);
  printf("KEY %s\n", h);

  hs_hyperdht_opts_t opts = {.bootstrap = cfg->bootstrap, .nbootstrap = cfg->nbootstrap, .keypair = &kp};
  if (hs_hyperdht_init(&hd, &loop, &opts) != 0) return 1;

  hs_swarm_callbacks_t scb = {.firewall = allow};
  hs_conn_callbacks_t ccb = {.on_open = on_open, .on_data = on_data, .on_close = on_close};
  hs_swarm_init(&swarm, &hd, &kp, &scb, &ccb, NULL);

  uint8_t topic[32];
  hs_hash(topic, (const uint8_t *) cfg->home, strlen(cfg->home));
  // the switch is found (server), the controller looks (client)
  if (hs_swarm_join(&swarm, topic, !cfg->controller, cfg->controller) != 0) return 1;

  if (cfg->seconds) {
    hs_timer_init(&loop, &stop_timer, on_stop, NULL);
    hs_timer_start(&stop_timer, cfg->seconds * 1000);
  }
  hs_loop_run(&loop, 0);

  hs_swarm_destroy(&swarm);
  hs_hyperdht_destroy(&hd);
  if (cfg->controller) printf("DONE replies=%d\n", replies);
  return cfg->controller && replies == 0 ? 1 : 0;
}
