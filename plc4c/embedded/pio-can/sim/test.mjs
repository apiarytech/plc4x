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

// The slcan example on an emulated RP2350 against independent CAN nodes, down to the bit.
//
//   node test.mjs slcan.hex            all tests, several at a time
//   node test.mjs slcan.hex NAME       one

import { spawn } from 'node:child_process';
import { availableParallelism } from 'node:os';
import { fileURLToPath } from 'node:url';
import { Bus, Node } from './can.mjs';
import { Chip, CLOCK } from './chip.mjs';

const [, , hex, only] = process.argv;
const RATES = { 10000: 0, 125000: 4, 250000: 5, 500000: 6, 800000: 7, 1000000: 8 };

function check(condition, message) {
  if (!condition) throw new Error(message);
}

// A small generator with a seed, so that a failure comes back.
let seed = 1;
function random(limit) {
  seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
  return Math.floor((seed / 2 ** 32) * limit);
}

function randomFrame(source, number) {
  const extended = random(2) === 1;
  const id = (extended ? random(2 ** 26) * 4 : random(2 ** 8) * 4) + source;
  const remote = random(10) === 0;
  const length = random(9);
  const pattern = random(3);
  const data = Array.from({ length: remote ? 0 : length }, (_, i) =>
    i === 0 ? number & 255 : pattern === 0 ? random(256) : pattern === 1 ? 0 : 255);
  return { id, extended, remote, length, data };
}

const text = ({ id, extended, remote, length, data }) =>
  (remote ? (extended ? 'R' : 'r') : extended ? 'T' : 't') +
  id.toString(16).toUpperCase().padStart(extended ? 8 : 3, '0') + length +
  data.map((byte) => byte.toString(16).toUpperCase().padStart(2, '0')).join('');

// the last piece has not got its end yet
const frames = (output) => output.split('\r').slice(0, -1).filter((line) => /^[tTrR]/.test(line));

function open(bitrate, { mode = 'O', delay } = {}) {
  const bus = new Bus();
  const chip = new Chip(hex, bus, delay === undefined ? {} : { transceiverDelay: delay });
  chip.write(`S${RATES[bitrate]}\r${mode}\r`);
  check(chip.run(0.02, () => chip.output === '\r\r'), `not open: ${JSON.stringify(chip.output)}`);
  chip.run(20 / bitrate);
  chip.output = '';
  return { bus, chip };
}

function counters(chip) {
  const seen = chip.output.length;
  chip.write('E\r');
  check(chip.run(0.02, () => /E.*\r/.test(chip.output.slice(seen))), 'no counters');
  const line = chip.output.slice(seen).match(/E(rx=.*?)\r/)[1];
  return Object.fromEntries(line.split(' ').map((pair) => pair.split('=')).map(([name, value]) => [name, +value]));
}

const nothingWrong = (c) => c.bit + c.stuff + c.form + c.crc + c.ack + c.off + c.late + c.lost === 0;

/** Three nodes send to each other, all at once. The clocks of the two others are off by ppm. */
function traffic(bitrate, { ppm = 0, count = 30, delay = 50e-9 } = {}) {
  const { bus, chip } = open(bitrate, { delay });
  const nodes = [ppm, -ppm].map((off, i) =>
    new Node(bus, { bit: (CLOCK / bitrate) * (1 + off / 1e6), delay: delay * CLOCK, name: `node ${i + 1}` }));
  bus.now = chip.mcu.cycles;
  chip.run(15 / bitrate);
  const sent = [0, 1, 2].map((source) => Array.from({ length: count }, (_, n) => randomFrame(source, n)));
  chip.write(sent[0].map((frame) => text(frame) + '\r').join(''));
  nodes.forEach((node, i) => sent[i + 1].forEach((frame) => node.send(frame)));
  const limit = (count * 3 * 170) / bitrate + (count * 30) / 92160 + 0.01;
  chip.run(limit, () => nodes.every((n) => n.idle) && nodes.every((n) => n.received.length >= 2 * count) &&
    frames(chip.output).length >= 2 * count);
  const c = counters(chip);
  check(nodes.every((n) => n.errors.length === 0), `errors: ${nodes.flatMap((n) => n.errors).slice(0, 3)} ${JSON.stringify(c)}`);
  check(nothingWrong(c), JSON.stringify(c));
  const heard = [frames(chip.output), ...nodes.map((n) => n.received.map(text))];
  heard.forEach((list, receiver) => [0, 1, 2].filter((source) => source !== receiver).forEach((source) => {
    const from = list.filter((line) => parseInt(line.slice(1, /^[TR]/.test(line) ? 9 : 4), 16) % 4 === source);
    check(from.join() === sent[source].map(text).join(), `node ${receiver} did not get what node ${source} sent`);
  }));
  check(c.tx === count && c.rx === 2 * count, JSON.stringify(c));
  return `${count * 3} frames, arbitration lost ${c.arb} times`;
}

const tests = {
  'traffic 10k': () => traffic(10000, { count: 3 }),
  'traffic 125k': () => traffic(125000, { count: 12 }),
  'traffic 250k': () => traffic(250000, { count: 20 }),
  'traffic 500k': () => traffic(500000),
  'traffic 800k': () => traffic(800000),
  'traffic 1M': () => traffic(1000000),
  'clocks 0.4 % off, 500k': () => traffic(500000, { ppm: 4000 }),
  'clocks 0.4 % off, 1M': () => traffic(1000000, { ppm: 4000 }),
  'slow transceivers, 500k': () => traffic(500000, { delay: 150e-9 }),
  'slow transceivers, 1M': () => traffic(1000000, { delay: 90e-9 }),

  'no gap between frames': () => {
    const { bus, chip } = open(1000000);
    const node = new Node(bus, { bit: 150, name: 'node' });
    chip.run(15e-6);
    const starts = [];
    // Queue the frames while the bus is held, then let go.
    bus.force(1);
    node.acknowledge = false;
    chip.write(Array.from({ length: 8 }, (_, i) => `t10${i}81122334455667788\r`).join(''));
    chip.run(0.003);
    node.acknowledge = true;
    node.errors = [];
    const begin = node.frameBit.bind(node);
    node.frameBit = (level) => {
      if (node.plain.length === 0) starts.push(bus.now);
      begin(level);
    };
    node.phase = 'wait';
    bus.force(null);
    chip.run(0.01, () => node.received.length >= 8);
    check(node.received.length >= 8, `received ${node.received.length}: ${node.errors.slice(0, 3)}`);
    const gaps = starts.slice(1).map((s, i) => (s - starts[i]) / 150).slice(-6);
    check(gaps.every((g) => g < 132), `bits from start to start: ${gaps}`);
    return `bits from start to start: ${gaps.map(Math.round)}`;
  },

  disturbance: () => {
    const bitrate = 500000;
    const { bus, chip } = open(bitrate);
    const node = new Node(bus, { bit: CLOCK / bitrate, name: 'node' });
    chip.run(15 / bitrate);
    const count = 40;
    const sent = [0, 1].map((source) => Array.from({ length: count }, (_, n) => randomFrame(source, n)));
    chip.write(sent[0].map((frame) => text(frame) + '\r').join(''));
    sent[1].forEach((frame) => node.send(frame));
    let hits = 0;
    const done = () => node.idle && node.received.length >= count && frames(chip.output).length >= count;
    while (!done() && chip.mcu.cycles < 0.2 * CLOCK) {
      chip.run((600 + random(600)) / bitrate, done);
      if (done()) break;
      bus.force(random(2));
      chip.run((0.5 + random(3)) / bitrate);
      bus.force(null);
      hits++;
    }
    chip.run(300 / bitrate);
    // Frames may come twice, but none may be missing, changed or out of order.
    const once = (list) => list.filter((line, i) => line !== list[i - 1]);
    check(once(node.received.map(text)).join() === once(sent[0].map(text)).join(), 'the node misses frames');
    check(once(frames(chip.output)).join() === once(sent[1].map(text)).join(), 'the chip misses frames');
    const c = counters(chip);
    check(hits > 5 && !nothingWrong(c), 'no disturbance?');
    return `${hits} disturbances; ${JSON.stringify(c)}`;
  },

  'alone on the bus': () => {
    const bitrate = 500000;
    const { bus, chip } = open(bitrate);
    chip.write('t1232AABB\r');
    chip.run(0.02);
    chip.write('F\r');
    check(chip.run(0.01, () => chip.output.includes('F20\r')), `not error passive: ${JSON.stringify(chip.output)}`);
    let c = counters(chip);
    check(c.ack > 20 && c.tec === 128 && c.off === 0 && c.tx === 0, JSON.stringify(c));
    const node = new Node(bus, { bit: CLOCK / bitrate, name: 'node' });
    check(chip.run(0.005, () => node.received.length > 0), 'not sent when a node came');
    chip.run(20 / bitrate);
    c = counters(chip);
    check(c.tx === 1 && c.tec === 127, JSON.stringify(c));
  },

  'bus off': () => {
    const bitrate = 500000;
    const { bus, chip } = open(bitrate);
    bus.force(1); // TXD has no effect
    chip.write('t1232AABB\r');
    check(chip.run(0.03, () => (chip.write('F\r'), chip.run(0.0005), chip.output.includes('F80\r'))), 'not bus off');
    bus.force(null);
    const node = new Node(bus, { bit: CLOCK / bitrate, name: 'node' });
    check(chip.run(0.01, () => node.received.length > 0), 'did not come back');
    check(chip.mcu.cycles / CLOCK > (128 * 11) / bitrate, 'came back too early');
    check(node.errors.length === 0, `${node.errors}`);
  },

  'listen only': () => {
    const bitrate = 500000;
    const { bus, chip } = open(bitrate, { mode: 'L' });
    const [a, b] = ['a', 'b'].map((name) => new Node(bus, { bit: CLOCK / bitrate, name }));
    chip.run(15 / bitrate);
    chip.write('t0010\r');
    a.send({ id: 0x123, data: [1, 2] });
    chip.run(0.002, () => frames(chip.output).length > 0);
    check(b.received.length === 1 && frames(chip.output)[0] === 't12320102', 'the frame did not arrive');
    b.acknowledge = false;
    a.send({ id: 0x124, data: [] });
    chip.run(0.002);
    check(a.sent.length === 1 && a.errors[0].includes('no acknowledgement'), 'the chip acknowledged');
    check(b.received.length === 1, 'the chip sent');
  },
};

function runAll() {
  const names = Object.keys(tests);
  let failed = 0;
  let running = 0;
  const next = () => {
    while (running < Math.min(4, availableParallelism()) && names.length) {
      const name = names.shift();
      running++;
      let output = '';
      const child = spawn(process.execPath, [fileURLToPath(import.meta.url), hex, name]);
      child.stdout.on('data', (d) => (output += d));
      child.stderr.on('data', (d) => (output += d));
      child.on('close', (code) => {
        running--;
        if (code) failed++;
        console.log(`${code ? 'FAILED' : 'ok    '} ${name}${output.trim() ? ': ' + output.trim() : ''}`);
        next();
      });
    }
    if (!running && !names.length) {
      console.log(failed ? `${failed} failed` : 'all passed');
      process.exitCode = failed ? 1 : 0;
    }
  };
  next();
}

if (only) {
  try {
    console.log(tests[only]() ?? '');
  } catch (error) {
    console.log(error.message);
    process.exitCode = 1;
  }
} else {
  runAll();
}
