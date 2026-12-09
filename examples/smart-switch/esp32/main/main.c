// Smart switch firmware: connects to the network, loads (or creates) its identity from NVS
// and runs the switch (../../switch.c) with the settings from menuconfig.
#include <stdio.h>
#include <string.h>

#include "driver/gpio.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "protocol_examples_common.h"

#include "switch.h"

#define MAX_ALLOWED 8

// The seed is the device's identity: its public key is derived from it, and controllers pair
// with that key. Created once on first boot, then kept in NVS.
static void load_seed(uint8_t seed[32]) {
  nvs_handle_t h;
  size_t len = 32;
  ESP_ERROR_CHECK(nvs_open("switch", NVS_READWRITE, &h));
  if (nvs_get_blob(h, "seed", seed, &len) != ESP_OK || len != 32) {
    esp_fill_random(seed, 32);
    ESP_ERROR_CHECK(nvs_set_blob(h, "seed", seed, 32));
    ESP_ERROR_CHECK(nvs_commit(h));
  }
  nvs_close(h);
}

static void set_output(bool on) {
  gpio_set_level(CONFIG_SWITCH_GPIO, on ? 1 : 0);
  printf("OUTPUT %s\n", on ? "on" : "off");
}

// "hex,hex,..." -> keys; returns how many were parsed
static int parse_keys(const char *list, uint8_t out[][32], int max) {
  int n = 0;
  while (*list && n < max) {
    while (*list == ',' || *list == ' ') list++;
    int i = 0;
    for (; i < 32; i++) {
      unsigned v;
      if (sscanf(list + 2 * i, "%2x", &v) != 1) break;
      out[n][i] = (uint8_t) v;
    }
    if (i == 32) n++;
    while (*list && *list != ',') list++;
  }
  return n;
}

static void switch_task(void *arg) {
  int rc = switch_run(arg);
  printf("switch stopped (%d)\n", rc);
  vTaskDelete(NULL);
}

void app_main(void) {
  esp_err_t err = nvs_flash_init();
  if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
    ESP_ERROR_CHECK(nvs_flash_erase());
    err = nvs_flash_init();
  }
  ESP_ERROR_CHECK(err);
  ESP_ERROR_CHECK(esp_netif_init());
  ESP_ERROR_CHECK(esp_event_loop_create_default());
  ESP_ERROR_CHECK(example_connect()); // Wi-Fi (or Ethernet in QEMU), see menuconfig

  gpio_reset_pin(CONFIG_SWITCH_GPIO);
  gpio_set_direction(CONFIG_SWITCH_GPIO, GPIO_MODE_OUTPUT);
  gpio_set_level(CONFIG_SWITCH_GPIO, 0);

  static switch_config_t cfg;
  static uint8_t allowed[MAX_ALLOWED][32];
  static hs_addr_t bootstrap;
  cfg.home = CONFIG_SWITCH_HOME;
  cfg.set_output = set_output;
  load_seed(cfg.seed);
  if (strlen(CONFIG_SWITCH_BOOTSTRAP) > 0 && hs_addr_parse(CONFIG_SWITCH_BOOTSTRAP, &bootstrap)) {
    cfg.bootstrap = &bootstrap;
    cfg.nbootstrap = 1;
  }
  cfg.nallowed = parse_keys(CONFIG_SWITCH_ALLOWED, allowed, MAX_ALLOWED);
  cfg.allowed = cfg.nallowed ? (const uint8_t(*)[32]) allowed : NULL;
  printf("SWITCH home=%s allowed=%d\n", cfg.home, cfg.nallowed);

  // HyperDHT runs entirely in this one task (single-threaded event loop)
  xTaskCreate(switch_task, "switch", 24576, &cfg, 5, NULL);
}
