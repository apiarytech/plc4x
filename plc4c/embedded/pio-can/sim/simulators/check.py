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
"""Talks to the simulated devices through the controller under test.

    python3 check.py socket://bus:4000

The URL is the adapter's serial line. With a real one, COM5 or /dev/ttyACM0, and the devices on a
real bus, the same checks run on hardware.
"""
import struct
import sys
import threading
import time

import can
import canopen

from devices import connect

FRAMES = 100


def main(url):
    bus = connect(url)
    network = canopen.Network(bus)
    seen = {}
    network.subscribe(0x181, lambda i, data, t: seen.setdefault(i, []).append(bytes(data)))
    network.subscribe(0x18FEE900, lambda i, data, t: seen.setdefault(i, []).append(bytes(data)))
    replies = []
    reply = threading.Event()
    network.subscribe(0x7E8, lambda i, data, t: (replies.append(bytes(data)), reply.set()))
    network.connect()

    node = network.add_node(0x22, canopen.ObjectDictionary())
    node.sdo.RESPONSE_TIMEOUT = 5
    node.sdo.MAX_RETRIES = 5  # the device may still be starting

    assert struct.unpack("<I", node.sdo.upload(0x1000, 0))[0] == 0x00020192
    print("ok  CANopen: read the device type")
    assert node.sdo.upload(0x1008, 0) == b"a simulated CANopen device"
    print("ok  CANopen: read a text in segments")
    text = "written through our own CAN controller, " * 5
    node.sdo.download(0x2000, 0, text.encode())
    assert node.sdo.upload(0x2000, 0) == text.encode()
    print(f"ok  CANopen: write and read back {len(text)} characters")
    for value in (0, -1, 2**31 - 1, -(2**31)):
        node.sdo.download(0x2001, 0, struct.pack("<i", value))
        assert struct.unpack("<i", node.sdo.upload(0x2001, 0))[0] == value
    print("ok  CANopen: write and read back numbers")
    try:
        node.sdo.upload(0x5555, 0)
        raise AssertionError("an object that is not there was read")
    except canopen.SdoAbortedError as error:
        assert error.code == 0x06020000, error
    print("ok  CANopen: the device's refusal arrives")
    node.nmt.state = "OPERATIONAL"
    node.sdo.download(0x1017, 0, struct.pack("<H", 200))
    assert node.nmt.wait_for_heartbeat(timeout=10) == "OPERATIONAL"
    print("ok  CANopen: started; its heartbeat says operational")

    for i in range(FRAMES):
        data = struct.pack(">HI", i, i * 0x01010101 & 0xFFFFFFFF)
        reply.clear()
        network.send_message(0x7DF, data)
        assert reply.wait(5), f"no answer to frame {i}"
        assert replies[-1] == data[::-1], (data, replies[-1])
    print(f"ok  {FRAMES} frames there and back")

    deadline = time.monotonic() + 20
    while len(seen.get(0x18FEE900, [])) < 20 and time.monotonic() < deadline:
        time.sleep(0.1)
    counts = [struct.unpack(">Q", data)[0] for data in seen[0x18FEE900]]
    assert len(counts) >= 20 and counts == list(range(counts[0], counts[0] + len(counts))), counts
    assert all(200 < struct.unpack("<h", data)[0] < 230 for data in seen[0x181])
    print(f"ok  sensors: {len(counts)} values in a row, none missing")
    network.disconnect()
    print("all passed")


if __name__ == "__main__":
    main(sys.argv[1])
