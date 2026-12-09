idf_component_register(SRCS "main.c" "../../switch.c"
                       INCLUDE_DIRS "../.."
                       PRIV_REQUIRES hyperdht esp_netif esp_event nvs_flash esp_driver_gpio
                                     protocol_examples_common)
