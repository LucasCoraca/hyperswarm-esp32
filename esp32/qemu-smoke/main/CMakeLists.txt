idf_component_register(SRCS "main.c"
                       PRIV_REQUIRES esp_netif esp_event nvs_flash esp_timer protocol_examples_common lwip)
