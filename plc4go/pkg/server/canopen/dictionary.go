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
	"slices"

	"github.com/apache/plc4x/plc4go/spi/errors"
)

// AbortCode is why an SDO transfer was refused (CiA 301, 7.2.4.3.17).
type AbortCode uint32

const (
	abortToggle         AbortCode = 0x05030000
	abortTimeout        AbortCode = 0x05040000
	abortCommand        AbortCode = 0x05040001
	abortWriteOnly      AbortCode = 0x06010001
	abortReadOnly       AbortCode = 0x06010002
	abortNoObject       AbortCode = 0x06020000
	abortNotMappable    AbortCode = 0x06040041
	abortMappingTooLong AbortCode = 0x06040042
	abortIncompatible   AbortCode = 0x06040043
	abortLength         AbortCode = 0x06070010
	abortLengthTooHigh  AbortCode = 0x06070012
	abortLengthTooLow   AbortCode = 0x06070013
	abortNoSubIndex     AbortCode = 0x06090011
	abortValue          AbortCode = 0x06090030
	abortCannotStore    AbortCode = 0x08000020
	abortDeviceState    AbortCode = 0x08000022
	abortNoData         AbortCode = 0x08000024
	noAbort             AbortCode = 0
	maxStringLength               = 4096
	objectVar                     = 0x7
	objectArray                   = 0x8
	objectRecord                  = 0x9
	pdoCount                      = 4
	maxMapped                     = 8
	heartbeatConsumers            = 4
	errorHistory                  = 8
	cobInvalid                    = uint32(1) << 31
	cobNoRemote                   = uint32(1) << 30
	cobExtended                   = uint32(1) << 29
	cobIDMask                     = uint32(0x7FF)
	defaultTransmission           = 255
)

type address struct {
	index uint16
	sub   uint8
}

func (a address) String() string {
	return fmt.Sprintf("0x%04X/%d", a.index, a.sub)
}

// entry is one entry of the object dictionary: a communication parameter the server keeps itself, or
// a tag of the Source.
type entry struct {
	address
	name     string
	dataType Type
	writable bool
	// mappable says a PDO may carry the entry.
	mappable bool

	// tag is the Source's name of the value; empty for the server's own entries.
	tag string
	// data is the value of the server's own entries and, for a tag, the last value read.
	data []byte
	// initial is what a communication reset restores.
	initial []byte
	// check accepts or refuses a new value of an own entry.
	check func(value uint64) AbortCode
	// changed runs after a new value of an own entry was taken.
	changed func()

	// eds is the default value as an EDS spells it, where that is not the plain value.
	eds string
}

func (e *entry) uint() uint64 {
	return toUint(e.data)
}

func (e *entry) set(value uint64) {
	e.data = binary.LittleEndian.AppendUint64(nil, value)[:e.dataType.size()]
}

// indexInfo is what the EDS says of an index as a whole.
type indexInfo struct {
	name       string
	objectType int
}

type dictionary struct {
	entries map[address]*entry
	indexes map[uint16]indexInfo
}

func (d *dictionary) add(e *entry) *entry {
	e.initial = e.data
	d.entries[e.address] = e
	return e
}

func (d *dictionary) number(index uint16, sub uint8, name string, t Type, writable bool, value uint64) *entry {
	e := &entry{address: address{index, sub}, name: name, dataType: t, writable: writable}
	e.set(value)
	return d.add(e)
}

func (d *dictionary) text(index uint16, name, value string) {
	d.indexes[index] = indexInfo{name, objectVar}
	d.add(&entry{address: address{index, 0}, name: name, dataType: VISIBLE_STRING, data: []byte(value)})
}

func (d *dictionary) single(index uint16, name string, t Type, writable bool, value uint64) *entry {
	d.indexes[index] = indexInfo{name, objectVar}
	return d.number(index, 0, name, t, writable, value)
}

func (d *dictionary) record(index uint16, name string, objectType int, highestSub uint8) {
	d.indexes[index] = indexInfo{name, objectType}
	d.number(index, 0, "Highest sub-index supported", UNSIGNED8, false, uint64(highestSub))
}

func (d *dictionary) at(index uint16, sub uint8) *entry {
	return d.entries[address{index, sub}]
}

// find is the entry of an SDO request, or why there is none.
func (d *dictionary) find(a address) (*entry, AbortCode) {
	if e, ok := d.entries[a]; ok {
		return e, noAbort
	}
	if _, ok := d.indexes[a.index]; ok {
		return nil, abortNoSubIndex
	}
	return nil, abortNoObject
}

func (d *dictionary) sortedIndexes() []uint16 {
	indexes := make([]uint16, 0, len(d.indexes))
	for index := range d.indexes {
		indexes = append(indexes, index)
	}
	slices.Sort(indexes)
	return indexes
}

// subs are the entries of an index in order.
func (d *dictionary) subs(index uint16) []*entry {
	var entries []*entry
	for a, e := range d.entries {
		if a.index == index {
			entries = append(entries, e)
		}
	}
	slices.SortFunc(entries, func(a, b *entry) int { return int(a.sub) - int(b.sub) })
	return entries
}

// addObjects puts the configured objects in the dictionary and returns the default mapping of each
// PDO.
func (d *dictionary) addObjects(objects []Object) (transmit, receive [pdoCount][]uint32, err error) {
	highest := map[uint16]uint8{}
	whole := map[uint16]bool{}
	for _, object := range objects {
		a := address{object.Index, object.Sub}
		fail := func(format string, args ...any) error {
			return errors.Errorf("object %s (%s): %s", a, object.Tag, fmt.Sprintf(format, args...))
		}
		info, ok := types[object.Type]
		switch {
		case object.Tag == "":
			return transmit, receive, fail("no tag")
		case !ok:
			return transmit, receive, fail("unknown data type %q", object.Type)
		case object.Index < 0x2000 || object.Index > 0xBFFF:
			return transmit, receive, fail("the index of a tag is in 0x2000..0xBFFF")
		case object.Sub == 0xFF:
			return transmit, receive, fail("sub-index 255 is reserved")
		case d.entries[a] != nil:
			return transmit, receive, fail("%s is there already", d.entries[a].tag)
		}
		if object.Sub == 0 {
			whole[object.Index] = true
		}
		highest[object.Index] = max(highest[object.Index], object.Sub)
		name := object.Name
		if name == "" {
			name = object.Tag
		}
		d.add(&entry{
			address: a, name: name, dataType: object.Type, writable: object.Writable, mappable: info.bits != 0,
			tag: object.Tag, data: make([]byte, object.Type.size()),
		})
		mapped := uint32(object.Index)<<16 | uint32(object.Sub)<<8 | uint32(info.bits)
		for _, pdo := range []struct {
			number   int
			mappings *[pdoCount][]uint32
			name     string
		}{{object.TPDO, &transmit, "TPDO"}, {object.RPDO, &receive, "RPDO"}} {
			switch {
			case pdo.number == 0:
				continue
			case pdo.number < 0 || pdo.number > pdoCount:
				return transmit, receive, fail("there is no %s %d, only 1..%d", pdo.name, pdo.number, pdoCount)
			case info.bits == 0:
				return transmit, receive, fail("a PDO can't carry a %s", object.Type)
			case pdo.name == "RPDO" && !object.Writable:
				return transmit, receive, fail("an RPDO writes the object, and it is read only")
			}
			mapping := &pdo.mappings[pdo.number-1]
			// The BOOLEANs, one bit each, go last: many masters only handle numbers that start on a
			// whole byte.
			at := len(*mapping)
			if info.bits%8 == 0 {
				if first := slices.IndexFunc(*mapping, func(m uint32) bool { return m&0xFF%8 != 0 }); first >= 0 {
					at = first
				}
			}
			*mapping = slices.Insert(*mapping, at, mapped)
			bits := uint32(0)
			for _, m := range *mapping {
				bits += m & 0xFF
			}
			if len(*mapping) > maxMapped || bits > 64 {
				return transmit, receive, fail("%s %d is full: it carries %d objects and 8 bytes at most", pdo.name, pdo.number, maxMapped)
			}
		}
	}
	for index, sub := range highest {
		if sub == 0 {
			d.indexes[index] = indexInfo{d.at(index, 0).name, objectVar}
			continue
		}
		if whole[index] {
			return transmit, receive, errors.Errorf("object 0x%04X: sub-index 0 of an object with several is their number, it can't hold %s", index, d.at(index, 0).tag)
		}
		d.record(index, fmt.Sprintf("Object %04X", index), objectRecord, sub)
	}
	return transmit, receive, nil
}
