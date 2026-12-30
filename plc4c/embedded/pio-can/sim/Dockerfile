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

# Builds the slcan example and runs it on an emulated RP2350, with CAN simulators around it. Test
# tools only; nothing in this image goes into plc4x.
#
# pico-sdk (BSD-3-Clause) 2.3.1, rp2350js (MIT) 2.0.1, python-can (LGPL-3.0) 4.7.0, canopen (MIT)
# 2.4.1.
FROM ubuntu:24.04 AS firmware
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
      ca-certificates git cmake ninja-build gcc g++ libc6-dev python3 \
      gcc-arm-none-eabi libnewlib-arm-none-eabi libstdc++-arm-none-eabi-newlib \
    && rm -rf /var/lib/apt/lists/*
RUN git init -q /pico-sdk && cd /pico-sdk \
    && git fetch -q --depth 1 https://github.com/raspberrypi/pico-sdk 079c6f39023649b154152db30f1d781e884879bc \
    && git checkout -q FETCH_HEAD
ENV PICO_SDK_PATH=/pico-sdk
WORKDIR /pio-can
COPY CMakeLists.txt ./
COPY include include
COPY src src
COPY test test
COPY examples examples
RUN cmake -G Ninja -S . -B /engine && cmake --build /engine && ctest --test-dir /engine --output-on-failure
RUN cmake -G Ninja -S examples/slcan -B /slcan -DSLCAN_USB=OFF -DCMAKE_BUILD_TYPE=Release && cmake --build /slcan

FROM node:22-trixie-slim AS emulator
WORKDIR /sim
COPY sim/package.json sim/package-lock.json ./
RUN npm ci --no-audit --no-fund

FROM python:3.13-slim-trixie
COPY --from=emulator /usr/local/bin/node /usr/local/bin/node
WORKDIR /sim
COPY sim/simulators/requirements.txt simulators/
RUN pip install -q --no-cache-dir --root-user-action=ignore -r simulators/requirements.txt
COPY sim/ ./
COPY --from=emulator /sim/node_modules node_modules
COPY --from=firmware /slcan/slcan.hex /slcan.hex
ENV PYTHONUNBUFFERED=1
CMD ["node", "test.mjs", "/slcan.hex"]
