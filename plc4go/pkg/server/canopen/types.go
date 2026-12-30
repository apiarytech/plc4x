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
	"math"
	"reflect"

	"github.com/apache/plc4x/plc4go/spi/errors"
)

// Type is the CANopen data type of an object (CiA 301, 7.4.7). The names are the canopen driver's.
type Type string

const (
	BOOLEAN        Type = "BOOLEAN"
	INTEGER8       Type = "INTEGER8"
	INTEGER16      Type = "INTEGER16"
	INTEGER24      Type = "INTEGER24"
	INTEGER32      Type = "INTEGER32"
	INTEGER40      Type = "INTEGER40"
	INTEGER48      Type = "INTEGER48"
	INTEGER56      Type = "INTEGER56"
	INTEGER64      Type = "INTEGER64"
	UNSIGNED8      Type = "UNSIGNED8"
	UNSIGNED16     Type = "UNSIGNED16"
	UNSIGNED24     Type = "UNSIGNED24"
	UNSIGNED32     Type = "UNSIGNED32"
	UNSIGNED40     Type = "UNSIGNED40"
	UNSIGNED48     Type = "UNSIGNED48"
	UNSIGNED56     Type = "UNSIGNED56"
	UNSIGNED64     Type = "UNSIGNED64"
	REAL32         Type = "REAL32"
	REAL64         Type = "REAL64"
	VISIBLE_STRING Type = "VISIBLE_STRING"
	OCTET_STRING   Type = "OCTET_STRING"
)

type kind uint8

const (
	kindBool kind = iota
	kindSigned
	kindUnsigned
	kindReal
	kindString
	kindBytes
)

type typeInfo struct {
	// code is the type's index in the object dictionary, which is how an EDS names it.
	code uint16
	// bits is the width in a PDO, 0 for a type of variable length, which no PDO carries.
	bits uint
	kind kind
}

var types = map[Type]typeInfo{
	BOOLEAN:        {0x0001, 1, kindBool},
	INTEGER8:       {0x0002, 8, kindSigned},
	INTEGER16:      {0x0003, 16, kindSigned},
	INTEGER32:      {0x0004, 32, kindSigned},
	UNSIGNED8:      {0x0005, 8, kindUnsigned},
	UNSIGNED16:     {0x0006, 16, kindUnsigned},
	UNSIGNED32:     {0x0007, 32, kindUnsigned},
	REAL32:         {0x0008, 32, kindReal},
	VISIBLE_STRING: {0x0009, 0, kindString},
	OCTET_STRING:   {0x000A, 0, kindBytes},
	INTEGER24:      {0x0010, 24, kindSigned},
	REAL64:         {0x0011, 64, kindReal},
	INTEGER40:      {0x0012, 40, kindSigned},
	INTEGER48:      {0x0013, 48, kindSigned},
	INTEGER56:      {0x0014, 56, kindSigned},
	INTEGER64:      {0x0015, 64, kindSigned},
	UNSIGNED24:     {0x0016, 24, kindUnsigned},
	UNSIGNED40:     {0x0018, 40, kindUnsigned},
	UNSIGNED48:     {0x0019, 48, kindUnsigned},
	UNSIGNED56:     {0x001A, 56, kindUnsigned},
	UNSIGNED64:     {0x001B, 64, kindUnsigned},
}

// size is the number of bytes of an SDO transfer of the type, 0 for a variable one.
func (t Type) size() int {
	return int(types[t].bits+7) / 8
}

// encode lays a Go value out as the type. Numbers convert as long as the type can hold them; a
// fraction is rounded.
func encode(t Type, value any) ([]byte, error) {
	info := types[t]
	v := reflect.ValueOf(value)
	mismatch := func() error { return errors.Errorf("%v (%T) is not a %s", value, value, t) }
	if !v.IsValid() {
		return nil, mismatch()
	}
	switch info.kind {
	case kindBool:
		if v.Kind() != reflect.Bool {
			return nil, mismatch()
		}
		if v.Bool() {
			return []byte{1}, nil
		}
		return []byte{0}, nil
	case kindString, kindBytes:
		switch {
		case v.Kind() == reflect.String:
			return []byte(v.String()), nil
		case v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8:
			return append([]byte{}, v.Bytes()...), nil
		}
		return nil, mismatch()
	case kindReal:
		var number float64
		switch {
		case v.CanFloat():
			number = v.Float()
		case v.CanInt():
			number = float64(v.Int())
		case v.CanUint():
			number = float64(v.Uint())
		default:
			return nil, mismatch()
		}
		if t == REAL32 {
			return binary.LittleEndian.AppendUint32(nil, math.Float32bits(float32(number))), nil
		}
		return binary.LittleEndian.AppendUint64(nil, math.Float64bits(number)), nil
	}

	outside := func() error { return errors.Errorf("%v is outside the range of %s", value, t) }
	var bits uint64
	negative := false
	switch {
	case v.CanInt():
		bits, negative = uint64(v.Int()), v.Int() < 0
	case v.CanUint():
		bits = v.Uint()
	case v.CanFloat():
		number := math.Round(v.Float())
		switch {
		case number >= -math.MaxInt64 && number < 0:
			bits, negative = uint64(int64(number)), true
		case number >= 0 && number < math.MaxUint64:
			bits = uint64(number)
		default:
			return nil, outside()
		}
	default:
		return nil, mismatch()
	}
	if info.kind == kindSigned {
		limit := uint64(1) << (info.bits - 1)
		if (negative && int64(bits) < -int64(limit-1)-1) || (!negative && bits >= limit) {
			return nil, outside()
		}
	} else if negative || (info.bits < 64 && bits>>info.bits != 0) {
		return nil, outside()
	}
	return binary.LittleEndian.AppendUint64(nil, bits)[:t.size()], nil
}

// decode is the Go value of the type's bytes: bool, the smallest intN or uintN that holds it,
// float32, float64, string or []byte.
func decode(t Type, data []byte) any {
	info := types[t]
	switch info.kind {
	case kindBool:
		return data[0]&1 != 0
	case kindString:
		return string(data)
	case kindBytes:
		return append([]byte{}, data...)
	}
	bits := toUint(data)
	switch t {
	case REAL32:
		return math.Float32frombits(uint32(bits))
	case REAL64:
		return math.Float64frombits(bits)
	}
	if info.kind == kindSigned {
		number := int64(bits<<(64-info.bits)) >> (64 - info.bits)
		switch {
		case info.bits <= 8:
			return int8(number)
		case info.bits <= 16:
			return int16(number)
		case info.bits <= 32:
			return int32(number)
		}
		return number
	}
	switch {
	case info.bits <= 8:
		return uint8(bits)
	case info.bits <= 16:
		return uint16(bits)
	case info.bits <= 32:
		return uint32(bits)
	}
	return bits
}

func toUint(data []byte) uint64 {
	var padded [8]byte
	copy(padded[:], data)
	return binary.LittleEndian.Uint64(padded[:])
}
