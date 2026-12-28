<!--
  Licensed to the Apache Software Foundation (ASF) under one
  or more contributor license agreements.  See the NOTICE file
  distributed with this work for additional information
  regarding copyright ownership.  The ASF licenses this file
  to you under the Apache License, Version 2.0 (the
  "License"); you may not use this file except in compliance
  with the License.  You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing,
  software distributed under the License is distributed on an
  "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
  KIND, either express or implied.  See the License for the
  specific language governing permissions and limitations
  under the License.
-->
# pio-can: a CAN controller for the RP2350

The RP2350 (Raspberry Pi Pico 2) has no CAN controller. This makes one out of
a PIO block and a loop on the second core. Classic CAN (2.0 A and B), no CAN
FD. A transceiver goes on two pins.

It is written from the CAN specification, not from another implementation, and
is under the Apache License like the rest of PLC4X.

**It has run on an emulated RP2350 only, never on a chip.** What was tested is
below.

## Use

```cmake
add_subdirectory(plc4x/plc4c/embedded/pio-can pio-can)
target_link_libraries(firmware plc4c_pio_can pico_multicore)
```

```c
static plc4c_pio_can can;

static void __not_in_flash_func(core1)(void) {
  while (true) plc4c_pio_can_poll(&can);
}

plc4c_pio_can_config config = {.pio = pio0, .pin_txd = 4 /* RXD on 5 */, .bitrate = 500000};
plc4c_pio_can_start(&can, &config);
multicore_launch_core1(core1);

plc4c_can_frame frame = {.id = 0x123, .length = 2, .data = {0xaa, 0xbb}};
plc4c_pio_can_send(&can, &frame);
```

It takes a whole PIO block (all 32 instructions, three state machines) and the
second core. `examples/slcan` is a complete program: a CAN adapter for
python-can, slcand and others.

## How it works

| Part | Does |
|---|---|
| `src/pio_can.pio` | Finds and samples the bits; drives a prepared list of bits and lets go of the bus at the first one that does not read back as expected; starts that list at a given bit |
| `src/can_engine.c` | The protocol, in portable C: stuffing, CRC, arbitration, acknowledgement, error flags, error counters, bus off, repetition |
| `src/pio_can.c` | Joins the two on the RP2350, with a queue each way |

The software is some bits behind the bus. Acknowledgement and arbitration
cannot wait for it, so it plans ahead. When the data of a frame is in, the CRC
that must follow is known: the PIO gets it as a list to compare with, and the
acknowledgement at its end. A frame to be sent is a list too, and losing the
arbitration is simply the first bit that differs.

## Limits

- 5 kbit/s to 1 Mbit/s. At 1 Mbit/s the protocol takes about 100 of the 150
  processor cycles there are for a bit (150 MHz, counted by the emulator). At
  500 kbit/s and below there is ample room.
- The bit clock follows an edge in full; the standard limits the step (SJW).
  The sample point is fixed at 81 %.
- A receiver that sees a disturbance after the CRC keeps the frame, where the
  standard rejects it. The sender may then send it once more, so a frame can
  arrive twice, as it can on any CAN bus.
- Frames are sent in the order they were queued, not by priority.
- No receive filters.

## Tests

| Test | What | Run |
|---|---|---|
| Protocol | Up to four engines on a simulated bus: random traffic, noise, bus off, a node alone | `cmake -S . -B build && cmake --build build && ctest --test-dir build` |
| Bits | The slcan example on an emulated RP2350 against a second CAN implementation (`sim/can.mjs`) that records every violation of the standard: 10 kbit/s to 1 Mbit/s, clocks 0.4 % off, slow transceivers, disturbances, bus off | `docker compose -f sim/compose.yaml run --rm --build bits` |
| Devices | The same, with simulated devices written with python-can and python canopen, each in its own container | `docker compose -f sim/compose.yaml run --rm --build devices` |

The Docker tests need no CAN support in the kernel and no hardware, so they
run on Windows and macOS too. `sim/simulators/check.py` also takes the serial
port of a real adapter, with the simulated devices on a real bus.

The emulator is rp2350js 2.0.1. It lacks one feature of the PIO that the
controller uses (the receive FIFO as numbered registers); `sim/chip.mjs` adds
it from the datasheet's description. So that detail, and the exact cycles, are
the first things to check on a chip.
