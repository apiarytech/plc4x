/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

// An emulated RP2350 (rp2350js) with a CAN transceiver on GPIO 4 and 5 and UART0 for the outside.

import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

const { RP2350, GPIOPinState } = createRequire(import.meta.url)('rp2350js');

export const CLOCK = 150e6;
const RXF0_PUTGET0 = 0x128;
const TXD = 4;
const RXD = 5;

// rp2350js 2.0.1 does not have the receive FIFO as four numbered registers (FJOIN_RX_GET: the
// processor writes RXFx_PUTGETy, the state machine reads them with "mov osr, rxfifo[y]"). This
// adds it, as the RP2350 datasheet describes it.
function addNumberedFifo(pio) {
  const storage = Array.from({ length: 4 }, () => new Uint32Array(4));
  const write = pio.writeUint32.bind(pio);
  pio.writeUint32 = (offset, value) => {
    const entry = (offset - RXF0_PUTGET0) >> 2;
    if (entry >= 0 && entry < 16) storage[entry >> 2][entry & 3] = value;
    else write(offset, value);
  };
  pio.machines.forEach((machine, index) => {
    const execute = machine.executeInstruction.bind(machine);
    machine.executeInstruction = (opcode) => {
      if ((opcode & 0xe0f8) === 0x8098) {
        machine.outputShiftReg = storage[index][opcode & 3];
        machine.outputShiftCount = 0;
      } else {
        execute(opcode);
      }
    };
  });
}

export class Chip {
  constructor(hex, bus, { transceiverDelay = 50e-9, coreArch = 'arm' } = {}) {
    const mcu = new RP2350({ coreArch, loadFirmware: hex });
    if (mcu.logger) mcu.logger.currentLogLevel = 3; // errors only
    this.mcu = mcu;
    mcu.pio.forEach(addNumberedFifo);
    this.bus = bus;
    this.output = '';
    this.onText = (text) => (this.output += text);
    this.input = [];
    mcu.uart[0].onByte = (value) => this.onText(String.fromCharCode(value));
    const drive = bus.driver(transceiverDelay * CLOCK);
    mcu.gpio[TXD].addListener((state) => {
      const level = state === GPIOPinState.Low ? 0 : 1; // not driven: the transceiver's pull-up
      mcu.gpio[TXD].setInputValue(!!level);
      bus.now = Math.max(bus.now, mcu.cycles);
      drive(level);
    });
    mcu.gpio[TXD].setInputValue(true);
    mcu.gpio[RXD].setInputValue(true);
    bus.reader((level) => mcu.gpio[RXD].setInputValue(!!level), transceiverDelay * CLOCK);
  }

  /** Run for a time in seconds, or until the condition holds. */
  run(seconds, until) {
    const { mcu, bus } = this;
    const end = mcu.cycles + seconds * CLOCK;
    let next = bus.next;
    let check = 0;
    while (mcu.cycles < end) {
      mcu.step();
      if (mcu.cycles >= bus.next) bus.run(mcu.cycles);
      if (++check >= 1000) {
        check = 0;
        this.feed();
        if (until?.()) return true;
      }
    }
    return until ? until() : true;
  }

  feed() {
    // about 921600 baud, so that the firmware's FIFO keeps up
    if (this.input.length && this.mcu.cycles >= (this.nextInput ?? 0)) {
      this.mcu.uart[0].feedByte(this.input.shift());
      this.nextInput = this.mcu.cycles + CLOCK / 92160;
    }
  }

  write(text) {
    for (const c of text) this.input.push(c.charCodeAt(0));
  }
}

export { readFileSync };
