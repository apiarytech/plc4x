# Licensed to the Apache Software Foundation (ASF) under one or more contributor license
# agreements. See the NOTICE file distributed with this work for additional information regarding
# copyright ownership. The ASF licenses this file to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance with the License. You may obtain a
# copy of the License at https://www.apache.org/licenses/LICENSE-2.0. Unless required by
# applicable law or agreed to in writing, software distributed under the License is distributed on
# an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#
# Test peer only: a CANopen master from the python canopen library for pkg/server/canopen's
# peer_linux_test.go. It knows the device only from the EDS file the server writes, reads and writes
# its objects, maps a PDO its own way and exchanges PDOs. It exits with an error at the first thing
# that isn't as it should be.
#
#   python3 python_master.py <interface> <node id> <EDS file>
import sys
import time

import canopen


def expect(what, got, want):
    if got != want:
        sys.exit(f"{what}: got {got!r}, want {want!r}")
    print(f"{what}: {got!r}")


def abort_of(action):
    try:
        action()
    except canopen.SdoAbortedError as error:
        return error.code
    return 0


def main(network, node_id, eds):
    node = network.add_node(node_id, eds)
    node.nmt.state = "PRE-OPERATIONAL"
    expect("name", node.sdo["Manufacturer device name"].raw, "drone field unit")
    expect("vendor", node.sdo["Identity object"]["Vendor-ID"].raw, 0x191)
    expect("level", node.sdo["Object 2000"]["level"].raw, 1000)
    expect("text", node.sdo["text"].raw, "a longer text")
    expect("big", node.sdo["big"].raw, -2)
    expect("read only", abort_of(lambda: node.sdo.download(0x2000, 1, b"\1\0")), 0x06010002)
    expect("missing", abort_of(lambda: node.sdo.upload(0x3000, 0)), 0x06020000)

    text = "written by python in several segments"
    node.sdo["text"].raw = text
    expect("text back", node.sdo["text"].raw, text)
    node.sdo["big"].raw = -(1 << 40)
    expect("big back", node.sdo["big"].raw, -(1 << 40))

    # The heartbeat the master asks for.
    node.sdo["Producer heartbeat time"].raw = 50
    node.nmt.wait_for_heartbeat(1)
    expect("state", node.nmt.state, "PRE-OPERATIONAL")

    # TPDO 1 and RPDO 1 as the server maps them, TPDO 2 as the master wants it.
    node.tpdo.read()
    node.rpdo.read()
    expect("TPDO 1", [v.name for v in node.tpdo[1]], ["Object 2000.level", "Object 2000.pump", "Object 2000.alarm"])
    node.tpdo[2].clear()
    node.tpdo[2].add_variable("Object 2002", "mode")
    node.tpdo[2].add_variable("Object 2000", "level")
    node.tpdo[2].cob_id = 0x280 + node_id
    node.tpdo[2].trans_type = 254
    node.tpdo[2].event_timer = 50
    node.tpdo[2].enabled = True
    node.tpdo[2].save()
    node.nmt.state = "OPERATIONAL"
    if node.tpdo[1].wait_for_reception(1) is None:
        sys.exit("no TPDO 1")
    expect("TPDO 1 level", node.tpdo[1]["Object 2000.level"].raw, 1000)
    expect("TPDO 1 pump", node.tpdo[1]["Object 2000.pump"].raw, True)
    expect("TPDO 1 alarm", node.tpdo[1]["Object 2000.alarm"].raw, False)

    node.rpdo[1]["setpoint"].raw = 12.5
    node.rpdo[1]["Object 2002.start"].raw = True
    node.rpdo[1]["Object 2002.mode"].raw = -3
    node.rpdo[1].transmit()
    for _ in range(3):
        if node.tpdo[2].wait_for_reception(1) is None:
            sys.exit("no TPDO 2")
    expect("TPDO 2 mode", node.tpdo[2]["Object 2002.mode"].raw, -3)
    expect("TPDO 2 level", node.tpdo[2]["Object 2000.level"].raw, 1000)
    expect("setpoint back", node.sdo["setpoint"].raw, 12.5)

    # A synchronous PDO.
    node.nmt.state = "PRE-OPERATIONAL"
    node.tpdo[2].trans_type = 1
    node.tpdo[2].event_timer = 0
    node.tpdo[2].save()
    node.nmt.state = "OPERATIONAL"
    network.sync.start(0.05)
    if node.tpdo[2].wait_for_reception(1) is None:
        sys.exit("no synchronous TPDO 2")
    network.sync.stop()

    # An emergency: an RPDO that is too short.
    network.send_message(0x200 + node_id, b"\1")
    emergency = node.emcy.wait(0x8210, 1)
    if emergency is None:
        sys.exit("no emergency message")
    expect("emergency register", emergency.register, 0x11)

    node.nmt.state = "RESET COMMUNICATION"
    node.nmt.wait_for_bootup(1)
    print("ok")


if __name__ == "__main__":
    network = canopen.Network()
    network.connect(channel=sys.argv[1], interface="socketcan")
    try:
        main(network, int(sys.argv[2], 0), sys.argv[3])
    finally:
        network.disconnect()
