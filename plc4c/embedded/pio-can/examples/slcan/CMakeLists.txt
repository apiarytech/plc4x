# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

# A CAN adapter out of a Pico 2 and a transceiver (slcan.c).
#
#   cmake -S . -B build -DPICO_SDK_PATH=/path/to/pico-sdk -DPICO_BOARD=pico2
#   cmake --build build
#
# SLCAN_USB=OFF puts the adapter on UART0 (GPIO 0, 1) instead of USB; the simulation uses that.
cmake_minimum_required(VERSION 3.20)
set(PICO_BOARD pico2 CACHE STRING "Board")
include($ENV{PICO_SDK_PATH}/external/pico_sdk_import.cmake OPTIONAL RESULT_VARIABLE imported)
if (NOT imported)
    include(${PICO_SDK_PATH}/external/pico_sdk_import.cmake)
endif ()
project(slcan C CXX ASM)
set(CMAKE_C_STANDARD 11)
pico_sdk_init()

option(SLCAN_USB "Adapter on USB; else on UART0" ON)
set(SLCAN_BAUD 921600 CACHE STRING "Baud rate on UART0")
add_subdirectory(${CMAKE_CURRENT_LIST_DIR}/../.. pio-can)
add_executable(slcan slcan.c)
target_compile_options(slcan PRIVATE -Wall -Wextra)
target_compile_definitions(slcan PRIVATE PICO_DEFAULT_UART_BAUD_RATE=${SLCAN_BAUD} PICO_STDIO_ENABLE_CRLF_SUPPORT=0)
target_link_libraries(slcan pico_stdlib pico_multicore plc4c_pio_can)
if (SLCAN_USB)
    pico_enable_stdio_usb(slcan 1)
    pico_enable_stdio_uart(slcan 0)
    pico_add_extra_outputs(slcan)
else ()
    pico_enable_stdio_usb(slcan 0)
    pico_enable_stdio_uart(slcan 1)
    pico_add_hex_output(slcan)
endif ()
