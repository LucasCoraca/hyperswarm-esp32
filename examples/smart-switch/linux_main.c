// Linux front end for the smart switch example.
//   smart_switch switch  <bootstrap|public> <home-secret> <name> [allowed-key-hex ...]
//   smart_switch control <bootstrap|public> <home-secret> <name> <on|off|toggle|status> [allowed-key-hex ...]
// <name> picks the identity (seed = BLAKE2b-256(name)) so keys are stable between runs; a real
// device should generate a random seed once and store it.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "switch.h"

static void set_output(bool on) {
  printf("OUTPUT %s\n", on ? "on" : "off");
}

static bool unhex(const char *s, uint8_t out[32]) {
  if (strlen(s) != 64) return false;
  for (int i = 0; i < 32; i++) {
    unsigned v;
    if (sscanf(s + 2 * i, "%2x", &v) != 1) return false;
    out[i] = (uint8_t) v;
  }
  return true;
}

int main(int argc, char **argv) {
  bool controller = argc > 1 && strcmp(argv[1], "control") == 0;
  int first_key = controller ? 6 : 5;
  if (argc < (controller ? 6 : 5) || (!controller && strcmp(argv[1], "switch") != 0)) {
    fprintf(stderr, "usage: smart_switch switch  <bootstrap|public> <home-secret> <name> [allowed-key-hex ...]\n"
                    "       smart_switch control <bootstrap|public> <home-secret> <name> <on|off|toggle|status> "
                    "[allowed-key-hex ...]\n");
    return 2;
  }
  setvbuf(stdout, NULL, _IOLBF, 0);
  switch_config_t cfg = {.controller = controller, .home = argv[3], .set_output = set_output};
  hs_hash(cfg.seed, (const uint8_t *) argv[4], strlen(argv[4]));
  hs_addr_t bs;
  if (strcmp(argv[2], "public") != 0) {
    if (!hs_addr_parse(argv[2], &bs)) {
      fprintf(stderr, "bad bootstrap address %s\n", argv[2]);
      return 2;
    }
    cfg.bootstrap = &bs;
    cfg.nbootstrap = 1;
  }
  if (controller) {
    cfg.command = argv[5];
    cfg.seconds = getenv("SECONDS_TO_WAIT") ? (uint32_t) atoi(getenv("SECONDS_TO_WAIT")) : 15;
  }
  static uint8_t allowed[16][32];
  int n = 0;
  for (int i = first_key; i < argc && n < 16; i++) {
    if (!unhex(argv[i], allowed[n])) {
      fprintf(stderr, "bad public key %s\n", argv[i]);
      return 2;
    }
    n++;
  }
  cfg.allowed = n ? (const uint8_t(*)[32]) allowed : NULL;
  cfg.nallowed = n;
  return switch_run(&cfg);
}
