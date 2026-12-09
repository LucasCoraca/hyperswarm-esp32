// Smart switch example: a device that joins a "home" topic and obeys paired controllers.
// The same code runs on Linux (linux_main.c) and on an ESP32 (esp32/main/main.c).
#ifndef SWITCH_H
#define SWITCH_H

#include <stdbool.h>
#include <stdint.h>

#include "hs_swarm.h"

typedef struct {
  bool controller;        // false: be the switch; true: send `command` to every switch found
  const char *home;       // home secret: the topic is BLAKE2b-256(home)
  uint8_t seed[32];       // identity: the keypair is derived from it (keep it, e.g. in NVS)
  const hs_addr_t *bootstrap; // NULL = public HyperDHT bootstrap nodes
  int nbootstrap;
  const uint8_t (*allowed)[32]; // public keys allowed to talk to us; NULL/0 = anyone with the secret
  int nallowed;
  const char *command;    // controller: "on", "off", "toggle" or "status"
  uint32_t seconds;       // controller: how long to keep listening for replies (switch: 0 = forever)
  void (*set_output)(bool on); // switch: drive the relay / LED
} switch_config_t;

// Prints "KEY <hex>" (our public key) and runs until done. Returns 0 on success.
int switch_run(const switch_config_t *cfg);

#endif
