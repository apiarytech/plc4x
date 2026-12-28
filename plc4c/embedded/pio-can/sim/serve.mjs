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

// The emulated adapter and its CAN bus, open to other programs over TCP, for CAN simulators:
//
//   4000   the adapter's serial line, as a computer would have it on USB
//   4001   every connection is one more node on the bus, with an adapter of the same kind (slcan)
//
//   node serve.mjs slcan.hex [bit rate of the nodes]
//
// The chip runs slower than real time; give what talks to it long timeouts.

import { createServer } from 'node:net';
import { Bus, Node } from './can.mjs';
import { Chip, CLOCK } from './chip.mjs';

const [, , hex, rate = '500000'] = process.argv;
const bitrate = Number(rate);
const bus = new Bus();
const chip = new Chip(hex, bus);

let serial = null;
chip.onText = (text) => serial?.write(text);
createServer((socket) => {
  serial?.destroy();
  serial = socket;
  socket.setNoDelay(true);
  socket.on('data', (data) => chip.write(data.toString('latin1')));
  socket.on('error', () => {});
  socket.on('close', () => {
    if (serial === socket) serial = null;
  });
}).listen(4000);

function parse(line) {
  const match = /^(?:([tr])([0-9A-F]{3})|([TR])([0-9A-F]{8}))([0-8])((?:[0-9A-F]{2})*)$/i.exec(line);
  if (!match) return null;
  const kind = match[1] ?? match[3];
  const length = Number(match[5]);
  const remote = kind.toLowerCase() === 'r';
  const data = (match[6].match(/../g) ?? []).map((byte) => parseInt(byte, 16));
  if (data.length !== (remote ? 0 : length)) return null;
  return { id: parseInt(match[2] ?? match[4], 16), extended: match[3] !== undefined, remote, length, data };
}

const format = ({ id, extended, remote, length, data }) =>
  (remote ? (extended ? 'R' : 'r') : extended ? 'T' : 't') +
  id.toString(16).toUpperCase().padStart(extended ? 8 : 3, '0') + length +
  data.map((byte) => byte.toString(16).toUpperCase().padStart(2, '0')).join('') + '\r';

let connections = 0;
createServer((socket) => {
  bus.now = chip.mcu.cycles;
  const node = new Node(bus, { bit: CLOCK / bitrate, name: `node ${++connections}` });
  node.onFrame = (frame) => socket.write(format(frame));
  let line = '';
  socket.setNoDelay(true);
  socket.on('data', (data) => {
    for (const c of data.toString('latin1')) {
      if (c !== '\r') {
        line += c;
        continue;
      }
      const frame = parse(line);
      if (frame) node.send(frame);
      line = '';
    }
  });
  socket.on('error', () => {});
  socket.on('close', () => {
    // it falls silent; the bus has no way to take a node off
    node.queue = [];
    node.acknowledge = false;
    node.onFrame = () => {};
    if (node.errors.length) console.log(`${node.name} left; it saw`, node.errors);
  });
}).listen(4001);

function slice() {
  chip.run(0.0005);
  setImmediate(slice);
}
console.log(`adapter on port 4000, bus (${bitrate} bit/s) on port 4001`);
slice();
