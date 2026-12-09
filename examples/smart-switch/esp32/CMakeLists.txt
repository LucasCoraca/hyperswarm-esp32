cmake_minimum_required(VERSION 3.16)
# libsodium: espressif/idf-extra-components/libsodium. Point LIBSODIUM_COMPONENT_DIR at it, or
# remove it from the list below and run `idf.py add-dependency espressif/libsodium`.
if(NOT DEFINED ENV{LIBSODIUM_COMPONENT_DIR})
    set(ENV{LIBSODIUM_COMPONENT_DIR} /opt/esp/extra/idf-extra-components/libsodium)
endif()
set(EXTRA_COMPONENT_DIRS
    $ENV{IDF_PATH}/examples/common_components/protocol_examples_common
    ${CMAKE_CURRENT_LIST_DIR}/../../../components/hyperdht
    $ENV{LIBSODIUM_COMPONENT_DIR})
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(smart_switch)
