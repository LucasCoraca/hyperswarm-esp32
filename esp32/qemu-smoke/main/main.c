// QEMU smoke test: Ethernet (openeth) + DHCP + UDP round trip to the host.
#include <string.h>
#include <stdio.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "nvs_flash.h"
#include "protocol_examples_common.h"
#include "lwip/sockets.h"
#include "lwip/inet.h"

static const char *TAG = "smoke";

void app_main(void)
{
    int64_t t0 = esp_timer_get_time();
    ESP_ERROR_CHECK(nvs_flash_init());
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    ESP_ERROR_CHECK(example_connect());   // blocks until DHCP lease (IPv4)

    esp_netif_t *netif = get_example_netif();
    esp_netif_ip_info_t ip;
    esp_netif_get_ip_info(netif, &ip);
    ESP_LOGI(TAG, "SMOKE_GOT_IP ip=" IPSTR " gw=" IPSTR " t_app_ms=%lld",
             IP2STR(&ip.ip), IP2STR(&ip.gw), (esp_timer_get_time() - t0) / 1000);

    char host[16];
    if (strlen(CONFIG_SMOKE_TARGET_HOST) > 0) {
        snprintf(host, sizeof(host), "%s", CONFIG_SMOKE_TARGET_HOST);
    } else {
        snprintf(host, sizeof(host), IPSTR, IP2STR(&ip.gw));
    }

    struct sockaddr_in dst = {
        .sin_family = AF_INET,
        .sin_port = htons(CONFIG_SMOKE_TARGET_PORT),
        .sin_addr.s_addr = inet_addr(host),
    };
    int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    int ok = 0;
    for (int i = 0; i < CONFIG_SMOKE_ROUNDS; i++) {
        char msg[96], buf[128];
        int n = snprintf(msg, sizeof(msg), "hello from esp32 " IPSTR " #%d", IP2STR(&ip.ip), i);
        int64_t ts = esp_timer_get_time();
        sendto(s, msg, n, 0, (struct sockaddr *)&dst, sizeof(dst));
        struct sockaddr_in src; socklen_t sl = sizeof(src);
        int r = recvfrom(s, buf, sizeof(buf) - 1, 0, (struct sockaddr *)&src, &sl);
        if (r > 0) {
            buf[r] = 0;
            ESP_LOGI(TAG, "SMOKE_REPLY from %s:%d rtt_ms=%lld: %s", inet_ntoa(src.sin_addr),
                     ntohs(src.sin_port), (esp_timer_get_time() - ts) / 1000, buf);
            ok++;
        } else {
            ESP_LOGW(TAG, "no reply to round %d (errno %d)", i, errno);
        }
        vTaskDelay(pdMS_TO_TICKS(200));
    }
    close(s);
    if (ok > 0) {
        ESP_LOGI(TAG, "SMOKE_UDP_ECHO_OK %d/%d to %s:%d", ok, CONFIG_SMOKE_ROUNDS, host, CONFIG_SMOKE_TARGET_PORT);
    } else {
        ESP_LOGE(TAG, "SMOKE_UDP_ECHO_FAIL to %s:%d", host, CONFIG_SMOKE_TARGET_PORT);
    }
    // stay idle (for RAM/CPU measurement)
    while (1) vTaskDelay(pdMS_TO_TICKS(10000));
}
