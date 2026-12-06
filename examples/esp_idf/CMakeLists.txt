cmake_minimum_required(VERSION 3.16)

# CI links this checkout in as components/tesla_ble before building.
set(EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/components")

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(tesla_ble_esp_idf_probe)
