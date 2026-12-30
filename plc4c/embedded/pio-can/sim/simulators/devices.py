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
"""Simulated devices on the CAN bus, each a node of its own.

    python3 devices.py canopen socket://bus:4001     a CANopen device, node 0x22
    python3 devices.py sensors socket://bus:4001     a device that sends values all the time

Both use python-can and python canopen, which know nothing of the controller under test.
"""
import struct
import sys
import time

import can
import canopen
from canopen import objectdictionary as od

BITRATE = 500000


def connect(url):
    for _ in range(60):
        try:
            return can.Bus(interface="slcan", channel=url, bitrate=BITRATE, sleep_after_open=0)
        except (can.CanError, OSError) as error:
            last = error
            time.sleep(0.5)
    raise last


def variable(index, name, data_type, default, subindex=0, access="rw"):
    v = od.ODVariable(name, index, subindex)
    v.data_type, v.default, v.access_type = data_type, default, access
    return v


def canopen_device(url):
    d = od.ObjectDictionary()
    d.add_object(variable(0x1000, "Device type", od.UNSIGNED32, 0x00020192, access="ro"))
    d.add_object(variable(0x1008, "Name", od.VISIBLE_STRING, "a simulated CANopen device", access="ro"))
    d.add_object(variable(0x1017, "Heartbeat time", od.UNSIGNED16, 0))
    d.add_object(variable(0x2000, "Text", od.VISIBLE_STRING, ""))
    d.add_object(variable(0x2001, "Number", od.INTEGER32, -7))
    network = canopen.Network(connect(url))
    network.connect()
    node = canopen.LocalNode(0x22, d)
    network.add_node(node)
    node.nmt.send_command(0)
    print("CANopen device 0x22 on the bus", flush=True)
    while True:
        time.sleep(1)


def sensors(url):
    """Temperature in 0x181, a counter in the extended 0x18FEE900; replies to 0x7DF."""
    bus = connect(url)
    print("sensors on the bus", flush=True)
    count = 0
    while True:
        bus.send(can.Message(arbitration_id=0x181, data=struct.pack("<h", 215 + count % 10), is_extended_id=False))
        bus.send(can.Message(arbitration_id=0x18FEE900, data=struct.pack(">Q", count), is_extended_id=True))
        count += 1
        end = time.monotonic() + 0.2
        while (left := end - time.monotonic()) > 0:
            message = bus.recv(left)
            if message and message.arbitration_id == 0x7DF:
                bus.send(can.Message(arbitration_id=0x7E8, data=bytes(reversed(message.data)), is_extended_id=False))


if __name__ == "__main__":
    {"canopen": canopen_device, "sensors": sensors}[sys.argv[1]](sys.argv[2])
