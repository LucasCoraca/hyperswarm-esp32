# The firmware runs the same command line tool as Linux (tools/hs_cli.c); its command
# line is read from the UART at boot.
idf_component_register(SRCS "main.c" "../../../tools/hs_cli.c"
                       PRIV_REQUIRES hyperdht esp_netif esp_event nvs_flash esp_timer
                                     protocol_examples_common esp_driver_uart)
set_source_files_properties("../../../tools/hs_cli.c" PROPERTIES COMPILE_DEFINITIONS "main=hs_cli_main")
