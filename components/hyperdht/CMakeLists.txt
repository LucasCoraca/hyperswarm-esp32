# ESP-IDF component. (The Linux build in the repository root compiles the same sources.)
# Needs the libsodium component: `idf.py add-dependency espressif/libsodium`, or put
# idf-extra-components/libsodium in EXTRA_COMPONENT_DIRS.
idf_component_register(SRC_DIRS "src"
                       INCLUDE_DIRS "include"
                       REQUIRES libsodium lwip
                       PRIV_REQUIRES esp_timer)
target_compile_definitions(${COMPONENT_LIB} PUBLIC
    HS_DHT_MAX_NODES=${CONFIG_HS_DHT_MAX_NODES}
    HS_BIRTHDAY_SOCKETS=${CONFIG_HS_BIRTHDAY_SOCKETS}
    HS_SS_MAX_FRAME=${CONFIG_HS_SS_MAX_FRAME}
    HS_MAX_SEND_FRAME=${CONFIG_HS_MAX_SEND_FRAME}
    HS_UDX_MAX_QUEUED=${CONFIG_HS_UDX_MAX_QUEUED}
    HS_UDX_MAX_QUEUED_HARD=${CONFIG_HS_UDX_MAX_QUEUED_HARD}
    HS_UDX_WINDOW=${CONFIG_HS_UDX_WINDOW})
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-unused-parameter)
