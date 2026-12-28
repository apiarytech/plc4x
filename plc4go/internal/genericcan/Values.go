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

package genericcan

import (
	"encoding/binary"
	"math"

	apiValues "github.com/apache/plc4x/plc4go/pkg/api/values"
	"github.com/apache/plc4x/plc4go/spi/errors"
	"github.com/apache/plc4x/plc4go/spi/transports/can"
	spiValues "github.com/apache/plc4x/plc4go/spi/values"
)

func mask(bits uint) uint64 {
	if bits >= 64 {
		return math.MaxUint64
	}
	return 1<<bits - 1
}

// shift is how far element i of a placed tag sits from the bottom of the frame's 8 bytes, read as
// one number in the tag's byte order.
func (t Tag) shift(i int) uint {
	offset := uint(i) * t.elementBits()
	if t.bigEndianLayout() {
		start := uint(t.Byte)*8 + 7 - uint(t.Bit)
		return 64 - start - offset - t.elementBits()
	}
	return uint(t.Byte)*8 + uint(t.Bit) + offset
}

func (t Tag) byteOrder() binary.ByteOrder {
	if t.bigEndianLayout() {
		return binary.BigEndian
	}
	return binary.LittleEndian
}

// decode reads a placed tag out of the data of a frame.
func (t Tag) decode(data []byte) (apiValues.PlcValue, error) {
	if t.toEndOfFrame() {
		if int(t.Byte) > len(data) {
			return nil, errors.Errorf("the frame has %d bytes, %s starts after them", len(data), t.GetAddressString())
		}
		return spiValues.NewPlcRawByteArray(append([]byte{}, data[t.Byte:]...)), nil
	}
	if end := t.endByte(); end > uint(len(data)) {
		return nil, errors.Errorf("the frame has %d bytes, %s needs %d", len(data), t.GetAddressString(), end)
	}
	if t.Type == RAW {
		return spiValues.NewPlcRawByteArray(append([]byte{}, data[t.Byte:t.endByte()]...)), nil
	}
	var padded [can.MaxDataLength]byte
	copy(padded[:], data)
	number := t.byteOrder().Uint64(padded[:])
	if t.Count == 0 {
		return t.fromBits(number >> t.shift(0) & mask(t.elementBits())), nil
	}
	values := make([]apiValues.PlcValue, t.Count)
	for i := range values {
		values[i] = t.fromBits(number >> t.shift(i) & mask(t.elementBits()))
	}
	return spiValues.NewPlcList(values), nil
}

func (t Tag) fromBits(bits uint64) apiValues.PlcValue {
	info := dataTypes[t.Type]
	if info.signed {
		unused := 64 - t.elementBits()
		number := int64(bits<<unused) >> unused
		switch info.valueType {
		case apiValues.SINT:
			return spiValues.NewPlcSINT(int8(number))
		case apiValues.INT:
			return spiValues.NewPlcINT(int16(number))
		case apiValues.DINT:
			return spiValues.NewPlcDINT(int32(number))
		}
		return spiValues.NewPlcLINT(number)
	}
	switch info.valueType {
	case apiValues.BOOL:
		return spiValues.NewPlcBOOL(bits != 0)
	case apiValues.BYTE:
		return spiValues.NewPlcBYTE(uint8(bits))
	case apiValues.USINT:
		return spiValues.NewPlcUSINT(uint8(bits))
	case apiValues.UINT:
		return spiValues.NewPlcUINT(uint16(bits))
	case apiValues.UDINT:
		return spiValues.NewPlcUDINT(uint32(bits))
	case apiValues.REAL:
		return spiValues.NewPlcREAL(math.Float32frombits(uint32(bits)))
	case apiValues.LREAL:
		return spiValues.NewPlcLREAL(math.Float64frombits(bits))
	}
	return spiValues.NewPlcULINT(bits)
}

func (t Tag) toBits(value apiValues.PlcValue) (uint64, error) {
	bits := t.elementBits()
	switch info := dataTypes[t.Type]; {
	case t.Type == BOOLEAN:
		if !value.IsBool() {
			return 0, errors.Errorf("%s is not a BOOLEAN", value)
		}
		if value.GetBool() {
			return 1, nil
		}
		return 0, nil
	case t.Type == REAL32:
		if !value.IsFloat32() {
			return 0, errors.Errorf("%s is not a REAL32", value)
		}
		return uint64(math.Float32bits(value.GetFloat32())), nil
	case t.Type == REAL64:
		if !value.IsFloat64() {
			return 0, errors.Errorf("%s is not a REAL64", value)
		}
		return math.Float64bits(value.GetFloat64()), nil
	case info.signed:
		limit := int64(mask(bits - 1))
		if !value.IsInt64() || value.GetInt64() > limit || value.GetInt64() < -limit-1 {
			return 0, errors.Errorf("%s is not a whole number that fits %d signed bits", value, bits)
		}
		return uint64(value.GetInt64()) & mask(bits), nil
	}
	if !value.IsUint64() || value.GetUint64() > mask(bits) {
		return 0, errors.Errorf("%s is not a whole number that fits %d unsigned bits", value, bits)
	}
	return value.GetUint64(), nil
}

// frameBuilder collects the fields of one frame a write request sends.
type frameBuilder struct {
	data   [can.MaxDataLength]byte
	used   [can.MaxDataLength]byte
	end    uint
	length uint8
}

var errOverlap = errors.New("two tags of the request write the same bits of the frame")

// put writes a placed tag's value into the frame.
func (b *frameBuilder) put(t Tag, value apiValues.PlcValue) error {
	if value == nil {
		return errors.New("no value")
	}
	if t.Length != 0 {
		if b.length != 0 && b.length != t.Length {
			return errors.Errorf("tags of one frame ask for %d and for %d bytes", b.length, t.Length)
		}
		b.length = t.Length
	}
	var data, used [can.MaxDataLength]byte
	end := t.endByte()
	if t.Type == RAW {
		if !value.IsRaw() {
			return errors.Errorf("%s is not RAW", value)
		}
		raw := value.GetRaw()
		if room := int(end) - int(t.Byte); len(raw) > room || (!t.toEndOfFrame() && len(raw) != room) {
			return errors.Errorf("%d bytes given, %s holds %d", len(raw), t.GetAddressString(), room)
		}
		end = uint(t.Byte) + uint(len(raw))
		copy(data[t.Byte:], raw)
		for i := range raw {
			used[int(t.Byte)+i] = 0xFF
		}
	} else {
		values := []apiValues.PlcValue{value}
		if t.Count != 0 {
			if !value.IsList() || len(value.GetList()) != int(t.Count) {
				return errors.Errorf("%s is not a list of %d values", value, t.Count)
			}
			values = value.GetList()
		}
		var number, taken uint64
		for i, element := range values {
			bits, err := t.toBits(element)
			if err != nil {
				return err
			}
			number |= bits << t.shift(i)
			taken |= mask(t.elementBits()) << t.shift(i)
		}
		t.byteOrder().PutUint64(data[:], number)
		t.byteOrder().PutUint64(used[:], taken)
	}
	for i := range used {
		if used[i]&b.used[i] != 0 {
			return errOverlap
		}
	}
	for i := range used {
		b.used[i] |= used[i]
		b.data[i] |= data[i]
	}
	b.end = max(b.end, end)
	return nil
}

// bytes is the data of the finished frame: as long as a tag asked for, else up to the last field.
func (b *frameBuilder) bytes() ([]byte, error) {
	if b.length == 0 {
		return b.data[:b.end], nil
	}
	if b.end > uint(b.length) {
		return nil, errors.Errorf("the fields need %d bytes, the frame has %d", b.end, b.length)
	}
	return b.data[:b.length], nil
}
