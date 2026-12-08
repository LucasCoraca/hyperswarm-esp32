// hs-node: HyperDHT node firmware for tests. After getting an IP address it prints
// HS_READY and reads one command line from UART0, e.g.
//   listen 10.0.0.2:49737 my-seed
//   connect 10.0.0.2:49737 <server-pubkey-hex> 100000
// which runs exactly like `hs_cli` on Linux (same output lines).
#include <stdio.h>
#include <string.h>

#include "driver/uart.h"
#include "esp_event.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"
#include "protocol_examples_common.h"

int hs_cli_main(int argc, char **argv);

static char line[256];

static void read_line(void) {
  size_t n = 0;
  while (n < sizeof(line) - 1) {
    uint8_t ch;
    if (uart_read_bytes(UART_NUM_0, &ch, 1, portMAX_DELAY) != 1) continue;
    if (ch == '\r' || ch == '\n') {
      if (n == 0) continue;
      break;
    }
    line[n++] = (char) ch;
  }
  line[n] = 0;
}

static void report_task(void *arg) {
  for (;;) {
    vTaskDelay(pdMS_TO_TICKS(10000));
    printf("HS_HEAP free=%u min=%u\n", (unsigned) esp_get_free_heap_size(), (unsigned) esp_get_minimum_free_heap_size());
  }
}

static void node_task(void *arg) {
  char *argv[12] = {"hs_cli"};
  int argc = 1;
  for (char *tok = strtok(line, " "); tok && argc < 12; tok = strtok(NULL, " ")) argv[argc++] = tok;
  int rc = hs_cli_main(argc, argv);
  printf("HS_DONE rc=%d heap_min=%u stack_hw=%u\n", rc, (unsigned) esp_get_minimum_free_heap_size(),
         (unsigned) uxTaskGetStackHighWaterMark(NULL));
  vTaskDelete(NULL);
}

void app_main(void) {
  ESP_ERROR_CHECK(nvs_flash_init());
  ESP_ERROR_CHECK(esp_netif_init());
  ESP_ERROR_CHECK(esp_event_loop_create_default());
  ESP_ERROR_CHECK(uart_driver_install(UART_NUM_0, 512, 0, 0, NULL, 0));
  esp_log_level_set("opencores.emac", ESP_LOG_ERROR); // QEMU-only NIC: RX drop warnings garble test output
  printf("HS_BOOT heap=%u\n", (unsigned) esp_get_free_heap_size());
  ESP_ERROR_CHECK(example_connect());
  esp_netif_ip_info_t ip;
  esp_netif_get_ip_info(get_example_netif(), &ip);
  printf("HS_READY ip=" IPSTR " heap=%u\n", IP2STR(&ip.ip), (unsigned) esp_get_free_heap_size());
  read_line();
  printf("HS_CMD %s\n", line);
  xTaskCreate(report_task, "report", 3072, NULL, 3, NULL);
  xTaskCreate(node_task, "hyperdht", 24576, NULL, 5, NULL);
}
