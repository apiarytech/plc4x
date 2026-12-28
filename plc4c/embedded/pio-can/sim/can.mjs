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

// A CAN bus in simulated time, and a CAN node on it that shares no code with the controller under
// test: its own framing, its own bit timing with the standard's resynchronisation limit (SJW).
// It keeps to the standard strictly and records every violation it sees.

const EOF_BITS = 7;

function crc15(bits) {
  let crc = 0;
  for (const bit of bits) {
    const invert = bit ^ ((crc >> 14) & 1);
    crc = (crc << 1) & 0x7fff;
    if (invert) crc ^= 0x4599;
  }
  return crc;
}

const toBits = (value, count) => Array.from({ length: count }, (_, i) => Math.floor(value / 2 ** (count - 1 - i)) % 2);
const fromBits = (bits) => bits.reduce((value, bit) => value * 2 + bit, 0);

/** The bits of a frame up to its CRC, unstuffed, and where arbitration ends (stuffed, exclusive). */
export function encode({ id, extended = false, remote = false, data = [], length = data.length }) {
  const head = extended
    ? [0, ...toBits(id >>> 18, 11), 1, 1, ...toBits(id % 2 ** 18, 18), +remote, 0, 0]
    : [0, ...toBits(id, 11), +remote, 0, 0];
  const plain = [...head, ...toBits(length, 4), ...(remote ? [] : data.flatMap((byte) => toBits(byte, 8)))];
  plain.push(...toBits(crc15(plain), 15));
  const arbitration = extended ? 33 : 13;
  const stuffed = [];
  let arbitrationEnd = 0;
  let run = 0;
  let last = -1;
  plain.forEach((bit, i) => {
    stuffed.push(bit);
    run = bit === last ? run + 1 : 1;
    last = bit;
    if (run === 5) {
      last = 1 - bit;
      run = 1;
      stuffed.push(last);
    }
    if (i + 1 === arbitration) arbitrationEnd = stuffed.length;
  });
  return { stuffed, arbitrationEnd };
}

/** Wired-AND of its drivers. Each driver and reader is on a transceiver with a delay. */
export class Bus {
  constructor() {
    this.drivers = [];
    this.readers = [];
    this.level = 1;
    this.forced = null; // 0 or 1: a short, or a cut wire
    this.queue = []; // [time, function]
    this.now = 0;
    this.trace = null;
  }

  driver(delay = 0) {
    const driver = { level: 1 };
    this.drivers.push(driver);
    return (level) => this.at(this.now + delay, () => {
      driver.level = level;
      this.update();
    });
  }

  reader(callback, delay = 0) {
    this.readers.push({ callback, delay });
  }

  at(time, action) {
    let i = this.queue.length;
    while (i > 0 && this.queue[i - 1][0] > time) i--;
    this.queue.splice(i, 0, [time, action]);
  }

  force(level) {
    this.forced = level;
    this.update();
  }

  update() {
    const level = this.forced ?? this.drivers.reduce((all, driver) => all & driver.level, 1);
    if (level === this.level) return;
    this.level = level;
    this.trace?.push([this.now, level]);
    for (const { callback, delay } of this.readers) this.at(this.now + delay, () => callback(level));
  }

  /** The time of the next thing to happen on the bus. */
  get next() {
    return this.queue.length ? this.queue[0][0] : Infinity;
  }

  run(until) {
    while (this.queue.length && this.queue[0][0] <= until) {
      const [time, action] = this.queue.shift();
      this.now = Math.max(this.now, time);
      action();
    }
    this.now = until;
  }
}

export class Node {
  /**
   * bit: length of a bit in the bus's unit of time, with this node's clock error in it.
   */
  constructor(bus, { bit, samplePoint = 0.75, sjw = 0.125, delay = 0, name = 'node' }) {
    Object.assign(this, { bus, bit, samplePoint, sjw, name });
    this.drive = bus.driver(delay);
    this.level = 1;
    this.queue = [];
    this.received = [];
    this.sent = [];
    this.errors = [];
    this.onFrame = () => {};
    this.acknowledge = true;
    this.phase = 'wait';
    this.quiet = 0;
    this.lastSample = 1;
    this.raw = [];
    this.out = null; // {frame, stuffed, arbitrationEnd, at}
    this.flag = 0;
    this.output = 1;
    this.serial = 0;
    bus.reader((level) => this.edge(level), delay);
    this.startBit(bus.now);
  }

  send(frame) {
    this.queue.push(frame);
  }

  get idle() {
    return this.queue.length === 0 && this.phase === 'idle' && !this.out;
  }

  // --- bit timing

  startBit(time) {
    this.bitStart = time;
    this.sampled = false;
    this.synced = false;
    const serial = ++this.serial;
    this.bus.at(time, () => serial === this.serial && this.boundary());
    this.scheduleSample(time + this.bit * this.samplePoint);
  }

  scheduleSample(time) {
    const serial = ++this.serial2 || (this.serial2 = 1);
    this.sampleTime = time;
    this.bus.at(time, () => serial === this.serial2 && this.sample());
  }

  sample() {
    this.sampled = true;
    this.lastSample = this.level;
    this.bitDone(this.level);
    this.endTime = this.bitStart + this.bit;
    const serial = ++this.serial;
    this.bus.at(this.endTime, () => serial === this.serial && this.startBit(this.bus.now));
  }

  edge(level) {
    const falling = this.level === 1 && level === 0;
    this.level = level;
    if (!falling || this.lastSample === 0 || this.synced) return;
    const now = this.bus.now;
    if (this.phase === 'idle' || this.phase === 'wait') {
      this.startBit(now); // hard synchronisation
      this.synced = true;
      return;
    }
    const limit = this.sjw * this.bit;
    if (!this.sampled) {
      const late = now - this.bitStart;
      if (this.output === 0) return; // our own edge, or behind it
      const shift = Math.min(late, limit);
      this.bitStart += shift;
      this.scheduleSample(this.bitStart + this.bit * this.samplePoint);
      this.synced = true;
    } else {
      const early = this.bitStart + this.bit - now;
      const serial = ++this.serial;
      const next = Math.max(now, this.bitStart + this.bit - limit);
      this.bus.at(next, () => {
        if (serial !== this.serial) return;
        this.startBit(this.bus.now);
        this.synced = true;
      });
      this.maxEarly = Math.max(this.maxEarly ?? 0, early / this.bit);
    }
  }

  // --- protocol

  set(level) {
    if (level !== this.output) this.drive(level);
    this.output = level;
  }

  boundary() {
    if (this.flag > 0) {
      this.flag--;
      this.set(0);
      return;
    }
    if (this.phase === 'idle' && this.queue.length && !this.out) {
      const frame = this.queue[0];
      this.out = { frame, ...encode(frame), at: 0 };
    }
    if (this.out && this.out.at < this.out.stuffed.length) {
      this.set(this.out.stuffed[this.out.at]);
    } else if (this.phase === 'ack' && this.acknowledge && !this.out && this.crcRight) {
      this.set(0);
    } else {
      this.set(1);
    }
  }

  error(kind) {
    this.errors.push(`${this.name}: ${kind} at ${this.phase} bit ${this.raw.length}`);
    this.out = null;
    this.flag = 6;
    this.phase = 'wait';
    this.quiet = 0;
  }

  bitDone(level) {
    if (this.phase === 'wait') {
      this.quiet = level ? this.quiet + 1 : 0;
      if (this.quiet >= 11) this.phase = 'idle';
      return;
    }
    if (this.phase === 'idle' || (this.phase === 'intermission' && this.quiet === 2 && !level)) {
      if (level) {
        if (this.out) this.error('start of frame did not appear');
        return;
      }
      this.phase = 'frame';
      this.raw = [];
      this.plain = [];
      this.run = 0;
      this.last = -1;
      this.end = Infinity;
      if (!this.out && this.queue.length) {
        // another node started on the third bit of the intermission: join in with the next bit
        const frame = this.queue[0];
        this.out = { frame, ...encode(frame), at: 0 };
      }
    }
    if (this.out && this.out.at < this.out.stuffed.length) {
      const sent = this.out.stuffed[this.out.at];
      if (sent !== level) {
        if (sent === 1 && this.out.at < this.out.arbitrationEnd) {
          this.out = null; // lost arbitration
        } else {
          return this.error('bit error');
        }
      } else {
        this.out.at++;
      }
    }
    this.raw.push(level);
    switch (this.phase) {
      case 'frame':
        return this.frameBit(level);
      case 'delimiter':
        if (!level) return this.error('form error');
        this.phase = 'ack';
        return;
      case 'ack':
        if (this.out && level) return this.error('no acknowledgement');
        this.phase = 'ack delimiter';
        return;
      case 'ack delimiter':
        if (!level) return this.error('form error');
        if (!this.crcRight) return this.error('CRC error');
        this.phase = 'end';
        this.quiet = 0;
        return;
      case 'end':
        if (!level) return this.error('form error');
        this.quiet++;
        if (this.quiet === EOF_BITS) {
          if (this.out) {
            this.sent.push(this.queue.shift());
            this.out = null;
          } else {
            this.received.push(this.frame);
            this.onFrame(this.frame);
          }
          this.phase = 'intermission';
          this.quiet = 0;
        }
        return;
      case 'intermission':
        if (!level) return this.error('dominant in the intermission');
        if (++this.quiet === 3) this.phase = 'idle';
    }
  }

  frameBit(level) {
    if (this.run === 5) {
      if (level === this.last) return this.error('stuff error');
      this.last = level;
      this.run = 1;
      if (this.plain.length === this.end) this.finish();
      return;
    }
    this.run = level === this.last ? this.run + 1 : 1;
    this.last = level;
    const plain = this.plain;
    plain.push(level);
    if (plain.length === 19 && !plain[13]) this.header(false);
    else if (plain.length === 39 && plain[13]) this.header(true);
    if (plain.length === this.end && this.run !== 5) this.finish();
  }

  header(extended) {
    const plain = this.plain;
    const id = extended ? fromBits(plain.slice(1, 12)) * 2 ** 18 + fromBits(plain.slice(14, 32)) : fromBits(plain.slice(1, 12));
    const remote = !!plain[extended ? 32 : 12];
    const length = Math.min(8, fromBits(plain.slice(-4)));
    this.dataStart = plain.length;
    this.frame = { id, extended, remote, length, data: [] };
    this.end = plain.length + (remote ? 0 : 8 * length) + 15;
  }

  finish() {
    const body = this.plain.slice(0, -15);
    this.crcRight = crc15(body) === fromBits(this.plain.slice(-15));
    for (let i = this.dataStart; i < body.length; i += 8) this.frame.data.push(fromBits(body.slice(i, i + 8)));
    this.phase = 'delimiter';
  }
}
