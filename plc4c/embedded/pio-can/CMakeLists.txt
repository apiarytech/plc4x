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

# The RP2350 CAN controller as a library for a pico-sdk project:
#
#   add_subdirectory(.../plc4c/embedded/pio-can pio-can)
#   target_link_libraries(firmware plc4c_pio_can)
#
# Without the pico-sdk (cmake -S . -B build) it builds and runs the protocol's test on this machine.
cmake_minimum_required(VERSION 3.20)

if (COMMAND pico_sdk_init)
    add_library(plc4c_pio_can INTERFACE)
    target_sources(plc4c_pio_can INTERFACE
            ${CMAKE_CURRENT_LIST_DIR}/src/can_engine.c
            ${CMAKE_CURRENT_LIST_DIR}/src/pio_can.c)
    target_include_directories(plc4c_pio_can INTERFACE ${CMAKE_CURRENT_LIST_DIR}/include)
    # The protocol runs from RAM: a wait for the flash can take longer than a bit.
    target_compile_definitions(plc4c_pio_can INTERFACE
            "PLC4C_CAN_FAST=__attribute__((section(\".time_critical.plc4c_can\")))")
    pico_generate_pio_header(plc4c_pio_can ${CMAKE_CURRENT_LIST_DIR}/src/pio_can.pio)
    target_link_libraries(plc4c_pio_can INTERFACE
            hardware_pio hardware_clocks hardware_gpio hardware_sync hardware_timer)
    return()
endif ()

project(plc4c_pio_can_test C)
set(CMAKE_C_STANDARD 11)
enable_testing()
add_executable(can_engine_test src/can_engine.c test/can_engine_test.c)
target_include_directories(can_engine_test PRIVATE include)
if (NOT MSVC)
    target_compile_options(can_engine_test PRIVATE -Wall -Wextra -Werror -O2)
endif ()
add_test(NAME can_engine_test COMMAND can_engine_test)
