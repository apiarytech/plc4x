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

package canopen

import (
	"encoding/binary"
	"fmt"
	"time"

	"github.com/apache/plc4x/plc4go/spi/errors"
	"github.com/apache/plc4x/plc4go/spi/transports/can"
)

// pdo is what a transmit and a receive PDO have in common: a communication parameter record and a
// mapping record in the dictionary.
type pdo struct {
	server        *Server
	number        int
	communication uint16
	mapping       uint16

	// mapped are the entries it carries; nil for the filler of a dummy mapping.
	mapped []mappedEntry
}

type mappedEntry struct {
	entry *entry
	bits  uint
}

type transmitPDO struct {
	pdo
	sent     []byte    // the data last sent, nil since the node became operational
	sentAt   time.Time // when it was sent
	syncs    uint64    // SYNCs since it was sent
	outdated bool      // a change waits for the inhibit time
}

type receivePDO struct {
	pdo
	// waiting is the data of a synchronous PDO until the next SYNC.
	waiting []byte
}

func (s *Server) addPDOs(transmit, receive [pdoCount][]uint32) {
	for i := range pdoCount {
		receivePDO := &receivePDO{pdo: pdo{server: s, number: i + 1, communication: 0x1400 + uint16(i), mapping: 0x1600 + uint16(i)}}
		transmitPDO := &transmitPDO{pdo: pdo{server: s, number: i + 1, communication: 0x1800 + uint16(i), mapping: 0x1A00 + uint16(i)}}
		s.rpdos[i], s.tpdos[i] = receivePDO, transmitPDO
		receivePDO.add("RPDO", 0x200+uint32(i)*0x100, receive[i])
		transmitPDO.add("TPDO", cobNoRemote|(0x180+uint32(i)*0x100), transmit[i])

		d := &s.dict
		d.number(transmitPDO.communication, 3, "Inhibit time", UNSIGNED16, true, uint64(s.cfg.InhibitTime/(100*time.Microsecond)))
		d.number(transmitPDO.communication, 5, "Event timer", UNSIGNED16, true, uint64(s.cfg.EventTimer/time.Millisecond))
	}
}

func (p *pdo) transmits() bool {
	return p.communication >= 0x1800
}

func (p *pdo) add(kind string, cobID uint32, mapping []uint32) {
	d := &p.server.dict
	name := fmt.Sprintf("%s %d", kind, p.number)
	highest := uint8(2)
	if p.transmits() {
		highest = 5
	}
	d.record(p.communication, name+" communication parameter", objectRecord, highest)
	if len(mapping) == 0 {
		cobID |= cobInvalid
	}
	id := d.number(p.communication, 1, "COB-ID", UNSIGNED32, true, uint64(cobID+uint32(p.server.cfg.NodeID)))
	id.eds = fmt.Sprintf("$NODEID+0x%X", cobID)
	id.check = p.checkCOBID
	transmission := d.number(p.communication, 2, "Transmission type", UNSIGNED8, true, defaultTransmission)
	transmission.check = func(value uint64) AbortCode {
		if value > 240 && value < 254 {
			// 241..251 are reserved, 252 and 253 are for remote requests.
			return abortValue
		}
		return noAbort
	}

	d.indexes[p.mapping] = indexInfo{name + " mapping parameter", objectRecord}
	count := d.number(p.mapping, 0, "Number of mapped objects", UNSIGNED8, true, uint64(len(mapping)))
	count.check = p.checkCount
	count.changed = p.configure
	for i := range maxMapped {
		value := uint32(0)
		if i < len(mapping) {
			value = mapping[i]
		}
		mapped := d.number(p.mapping, uint8(i+1), fmt.Sprintf("Mapped object %d", i+1), UNSIGNED32, true, uint64(value))
		mapped.check = func(value uint64) AbortCode {
			if p.enabled() || count.uint() != 0 {
				return abortDeviceState
			}
			_, code := p.resolve(uint32(value))
			return code
		}
	}
}

func (p *pdo) cobID() uint32 {
	return uint32(p.server.dict.at(p.communication, 1).uint())
}

func (p *pdo) enabled() bool {
	return p.cobID()&cobInvalid == 0
}

func (p *pdo) transmission() uint64 {
	return p.server.dict.at(p.communication, 2).uint()
}

// checkCOBID lets the identifier change only while the PDO is off, before or after the change.
func (p *pdo) checkCOBID(value uint64) AbortCode {
	id := uint32(value)
	if id&cobExtended != 0 || id&^(cobInvalid|cobNoRemote) > cobIDMask {
		return abortValue
	}
	if id&cobInvalid != 0 {
		return noAbort
	}
	if p.enabled() && id&cobIDMask != p.cobID()&cobIDMask {
		return abortDeviceState
	}
	return p.server.checkCOBID(id & cobIDMask)
}

func (p *pdo) checkCount(value uint64) AbortCode {
	if p.enabled() {
		return abortDeviceState
	}
	if value > maxMapped {
		return abortMappingTooLong
	}
	bits := uint(0)
	for i := range uint8(value) {
		mapped, code := p.resolve(uint32(p.server.dict.at(p.mapping, i+1).uint()))
		if code != noAbort {
			return code
		}
		bits += mapped.bits
	}
	if bits > can.MaxDataLength*8 {
		return abortMappingTooLong
	}
	return noAbort
}

// resolve finds the entry a mapping names. The indexes of the data types are fillers a receive PDO
// skips (dummy mapping).
func (p *pdo) resolve(mapping uint32) (mappedEntry, AbortCode) {
	index, sub, bits := uint16(mapping>>16), uint8(mapping>>8), uint(mapping&0xFF)
	if index <= 0x0007 {
		for _, info := range types {
			if info.code == index && sub == 0 && info.bits == bits && !p.transmits() {
				return mappedEntry{nil, bits}, noAbort
			}
		}
		return mappedEntry{}, abortNotMappable
	}
	e, code := p.server.dict.find(address{index, sub})
	switch {
	case code != noAbort:
		return mappedEntry{}, code
	case !e.mappable || (!p.transmits() && !e.writable):
		return mappedEntry{}, abortNotMappable
	case bits != types[e.dataType].bits:
		return mappedEntry{}, abortNotMappable
	}
	return mappedEntry{e, bits}, noAbort
}

// configure takes the mapping from the dictionary.
func (p *pdo) configure() {
	count := uint8(p.server.dict.at(p.mapping, 0).uint())
	p.mapped = nil
	for i := range count {
		if mapped, code := p.resolve(uint32(p.server.dict.at(p.mapping, i+1).uint())); code == noAbort {
			p.mapped = append(p.mapped, mapped)
		}
	}
}

func (p *pdo) bits() uint {
	bits := uint(0)
	for _, mapped := range p.mapped {
		bits += mapped.bits
	}
	return bits
}

// startPDOs makes every transmit PDO due, so the master learns the values when the node starts.
func (s *Server) startPDOs() {
	for _, p := range s.tpdos {
		p.sent, p.sentAt, p.syncs, p.outdated = nil, time.Time{}, 0, false
	}
	for _, p := range s.rpdos {
		p.waiting = nil
	}
}

// data reads the mapped values. One that can't be read keeps its last value: a PDO has no way to
// say that a part of it is missing.
func (p *transmitPDO) data() []byte {
	var frame uint64
	offset := uint(0)
	for _, mapped := range p.mapped {
		e := mapped.entry
		if value, ok := p.server.cfg.Source.Read(e.tag); ok {
			if data, err := encode(e.dataType, value); err == nil {
				e.data = data
			} else {
				p.server.report(errors.Wrapf(err, "%s (%s)", e.address, e.name))
			}
		}
		frame |= toUint(e.data) << offset
		offset += mapped.bits
	}
	return binary.LittleEndian.AppendUint64(nil, frame)[:(offset+7)/8]
}

func (p *transmitPDO) transmit(data []byte, now time.Time) {
	p.sent, p.sentAt, p.syncs = data, now, 0
	p.server.send(p.cobID()&cobIDMask, data)
}

// transmitPDOs sends the PDOs a change or the event timer makes due.
func (s *Server) transmitPDOs(now time.Time) {
	for _, p := range s.tpdos {
		if !p.enabled() || len(p.mapped) == 0 || p.transmission() < 254 {
			continue
		}
		inhibit := time.Duration(s.dict.at(p.communication, 3).uint()) * 100 * time.Microsecond
		if p.sent != nil && now.Sub(p.sentAt) < inhibit {
			continue
		}
		event := time.Duration(s.dict.at(p.communication, 5).uint()) * time.Millisecond
		data := p.data()
		if p.sent == nil || string(data) != string(p.sent) || (event != 0 && now.Sub(p.sentAt) >= event) {
			p.transmit(data, now)
		}
	}
}

// sync applies the synchronous receive PDOs and sends the transmit PDOs that are due.
func (s *Server) sync(now time.Time) {
	for _, p := range s.rpdos {
		if p.waiting != nil {
			p.apply(p.waiting)
			p.waiting = nil
		}
	}
	for _, p := range s.tpdos {
		if !p.enabled() || len(p.mapped) == 0 || p.transmission() > 240 {
			continue
		}
		data := p.data()
		p.syncs++
		every := p.transmission()
		if (every == 0 && string(data) != string(p.sent)) || (every != 0 && p.syncs >= every) {
			p.transmit(data, now)
		}
	}
}

// receivePDO takes a frame that is none of the other services'.
func (s *Server) receivePDO(frame can.Frame) {
	for _, p := range s.rpdos {
		if !p.enabled() || len(p.mapped) == 0 || p.cobID()&cobIDMask != frame.ID {
			continue
		}
		if uint(len(frame.Data))*8 < p.bits() {
			s.report(errors.Errorf("RPDO %d has %d bytes, its mapping needs %d", p.number, len(frame.Data), (p.bits()+7)/8))
			s.raiseError(0x8210, 0x10)
			continue
		}
		s.clearError(0x8210)
		if p.transmission() <= 240 {
			p.waiting = frame.Data
			continue
		}
		p.apply(frame.Data)
	}
}

func (p *receivePDO) apply(data []byte) {
	frame := toUint(data)
	offset := uint(0)
	for _, mapped := range p.mapped {
		if e := mapped.entry; e != nil {
			bits := frame >> offset
			if mapped.bits < 64 {
				bits &= 1<<mapped.bits - 1
			}
			p.server.write(e, fmt.Sprintf("RPDO %d", p.number), binary.LittleEndian.AppendUint64(nil, bits)[:e.dataType.size()])
		}
		offset += mapped.bits
	}
}
