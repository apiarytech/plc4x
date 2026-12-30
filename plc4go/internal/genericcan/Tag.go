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
	"context"
	"fmt"
	"strings"
	"time"

	apiModel "github.com/apache/plc4x/plc4go/pkg/api/model"
	apiValues "github.com/apache/plc4x/plc4go/pkg/api/values"
	spiModel "github.com/apache/plc4x/plc4go/spi/model"
	"github.com/apache/plc4x/plc4go/spi/transports/can"
	"github.com/apache/plc4x/plc4go/spi/utils"
)

// DataType is the type of a field in a CAN frame. The names are plc4j's GenericCANDataType.
type DataType string

type dataTypeInfo struct {
	bits      uint
	signed    bool
	valueType apiValues.PlcValueType
}

const (
	BYTE       DataType = "BYTE"
	BOOLEAN    DataType = "BOOLEAN"
	UNSIGNED8  DataType = "UNSIGNED8"
	UNSIGNED16 DataType = "UNSIGNED16"
	UNSIGNED24 DataType = "UNSIGNED24"
	UNSIGNED32 DataType = "UNSIGNED32"
	UNSIGNED40 DataType = "UNSIGNED40"
	UNSIGNED48 DataType = "UNSIGNED48"
	UNSIGNED56 DataType = "UNSIGNED56"
	UNSIGNED64 DataType = "UNSIGNED64"
	INTEGER8   DataType = "INTEGER8"
	INTEGER16  DataType = "INTEGER16"
	INTEGER24  DataType = "INTEGER24"
	INTEGER32  DataType = "INTEGER32"
	INTEGER40  DataType = "INTEGER40"
	INTEGER48  DataType = "INTEGER48"
	INTEGER56  DataType = "INTEGER56"
	INTEGER64  DataType = "INTEGER64"
	REAL32     DataType = "REAL32"
	REAL64     DataType = "REAL64"
	// RAW is the bytes as they are: RAW[n] is n bytes, RAW the rest of the frame.
	RAW DataType = "RAW"
)

// dataTypes follows the DataItem of genericcan.mspec for the value types.
var dataTypes = map[DataType]dataTypeInfo{
	BYTE:       {8, false, apiValues.BYTE},
	BOOLEAN:    {1, false, apiValues.BOOL},
	UNSIGNED8:  {8, false, apiValues.USINT},
	UNSIGNED16: {16, false, apiValues.UINT},
	UNSIGNED24: {24, false, apiValues.UDINT},
	UNSIGNED32: {32, false, apiValues.UDINT},
	UNSIGNED40: {40, false, apiValues.ULINT},
	UNSIGNED48: {48, false, apiValues.ULINT},
	UNSIGNED56: {56, false, apiValues.ULINT},
	UNSIGNED64: {64, false, apiValues.ULINT},
	INTEGER8:   {8, true, apiValues.SINT},
	INTEGER16:  {16, true, apiValues.INT},
	INTEGER24:  {24, true, apiValues.DINT},
	INTEGER32:  {32, true, apiValues.DINT},
	INTEGER40:  {40, true, apiValues.LINT},
	INTEGER48:  {48, true, apiValues.LINT},
	INTEGER56:  {56, true, apiValues.LINT},
	INTEGER64:  {64, true, apiValues.LINT},
	REAL32:     {32, false, apiValues.REAL},
	REAL64:     {64, false, apiValues.LREAL},
	RAW:        {8, false, apiValues.RAW_BYTE_ARRAY},
}

// frameKey is what identifies a frame on the bus. A standard and an extended frame with the same
// number are two different frames.
type frameKey struct {
	id       uint32
	extended bool
}

func (k frameKey) String() string {
	if k.extended {
		return fmt.Sprintf("0x%08X", k.id)
	}
	return fmt.Sprintf("0x%03X", k.id)
}

// Tag is one field of one CAN frame:
//
//	<id>[/<byte>[.<bit>]]:<TYPE>[[<count>]][{byte-order: BIG_ENDIAN, bits: <n>, length: <n>}]
//
//	0x181/0:UNSIGNED16                          bytes 0 and 1, little-endian
//	0x181/2.3:BOOLEAN                           bit 3 of byte 2
//	0x18FEF100/1:UNSIGNED16                     an extended frame
//	0x200/0:INTEGER16{byte-order: BIG_ENDIAN}   high byte first
//	0x200/1.4:UNSIGNED16{bits: 10}              a 10 bit number from bit 4 of byte 1
//	512:UNSIGNED16                              plc4j's form, placed after the tag before it
//
// The identifier is decimal or 0x hexadecimal. It is an extended (29 bit) identifier when it is
// above 0x7FF or written with 8 hexadecimal digits, as can-utils does.
type Tag struct {
	ID       uint32
	Extended bool
	Type     DataType
	// Count is the number of elements, 0 for a single value. For RAW it is the number of bytes, 0
	// for the rest of the frame.
	Count uint8

	// Placed says the address gave a position. A tag without one starts on the next whole byte
	// after the tag of the same frame that comes before it in the request.
	Placed bool
	// Byte and Bit are where the field starts. Bit 0 is the least significant bit of a byte. In a
	// little-endian field they name its least significant bit, in a big-endian one its most
	// significant bit, as DBC files do.
	Byte uint8
	Bit  uint8

	BigEndian bool
	// Bits narrows an integer to less than its type's width, 0 for the full width.
	Bits uint8
	// Length is the data length of the frame a write sends, 0 to end it with its last field.
	Length uint8
}

var (
	_ apiModel.PlcSubscriptionTag = Tag{}
	_ utils.Serializable          = Tag{}
)

func (t Tag) key() frameKey {
	return frameKey{id: t.ID, extended: t.Extended}
}

// elementBits is the width of one element.
func (t Tag) elementBits() uint {
	if t.Bits != 0 {
		return uint(t.Bits)
	}
	return dataTypes[t.Type].bits
}

// toEndOfFrame says the tag is a RAW without a count.
func (t Tag) toEndOfFrame() bool {
	return t.Type == RAW && t.Count == 0
}

// totalBits is the width of all elements. For toEndOfFrame tags it is only known with a frame.
func (t Tag) totalBits() uint {
	return t.elementBits() * uint(max(t.Count, 1))
}

func (t Tag) defaultBit() uint8 {
	if t.bigEndianLayout() {
		return 7
	}
	return 0
}

// bigEndianLayout says whether the bits are counted from the top. Byte order means nothing for
// BOOLEAN and RAW, so their bits are always counted from the bottom.
func (t Tag) bigEndianLayout() bool {
	return t.BigEndian && t.Type != BOOLEAN && t.Type != RAW
}

// GetAddressString spells the tag so that the tag handler parses it back into the same tag.
func (t Tag) GetAddressString() string {
	var address strings.Builder
	address.WriteString(t.key().String())
	if t.Placed {
		fmt.Fprintf(&address, "/%d", t.Byte)
		if t.Type == BOOLEAN || t.Bit != t.defaultBit() {
			fmt.Fprintf(&address, ".%d", t.Bit)
		}
	}
	fmt.Fprintf(&address, ":%s", t.Type)
	if t.Count != 0 {
		fmt.Fprintf(&address, "[%d]", t.Count)
	}
	var settings []string
	if t.BigEndian {
		settings = append(settings, "byte-order: BIG_ENDIAN")
	}
	if t.Bits != 0 {
		settings = append(settings, fmt.Sprintf("bits: %d", t.Bits))
	}
	if t.Length != 0 {
		settings = append(settings, fmt.Sprintf("length: %d", t.Length))
	}
	if len(settings) != 0 {
		fmt.Fprintf(&address, "{%s}", strings.Join(settings, ", "))
	}
	return address.String()
}

func (t Tag) GetValueType() apiValues.PlcValueType {
	return dataTypes[t.Type].valueType
}

func (t Tag) GetArrayInfo() []apiModel.ArrayInfo {
	if t.Count == 0 || t.Type == RAW {
		return []apiModel.ArrayInfo{}
	}
	return []apiModel.ArrayInfo{&spiModel.DefaultArrayInfo{LowerBound: 0, UpperBound: uint32(t.Count)}}
}

// GetPlcSubscriptionType is event: CAN pushes, nothing is polled.
func (t Tag) GetPlcSubscriptionType() apiModel.PlcSubscriptionType {
	return apiModel.SubscriptionEvent
}

func (t Tag) GetDuration() time.Duration {
	return 0
}

func (t Tag) Serialize() ([]byte, error) {
	wb := utils.NewWriteBufferByteBased()
	if err := t.SerializeWithWriteBuffer(context.Background(), wb); err != nil {
		return nil, err
	}
	return wb.GetBytes(), nil
}

func (t Tag) SerializeWithWriteBuffer(_ context.Context, wb utils.WriteBuffer) error {
	contexts := []string{"PlcTagItem", "tag", "GenericCANTag"}
	for _, name := range contexts {
		if err := wb.PushContext(name); err != nil {
			return err
		}
	}
	address := t.GetAddressString()
	if err := wb.WriteString("address", uint32(len(address)*8), address, utils.WithEncoding("UTF-8")); err != nil {
		return err
	}
	for i := len(contexts) - 1; i >= 0; i-- {
		if err := wb.PopContext(contexts[i]); err != nil {
			return err
		}
	}
	return nil
}

func (t Tag) String() string {
	return "genericcan.Tag{" + t.GetAddressString() + "}"
}

// castToTag narrows a tag out of a request. A tag wrapped by the subscription request builder
// doesn't expose its inner tag, so it is parsed again from its address.
func castToTag(tag apiModel.PlcTag) (Tag, bool) {
	if tag == nil {
		return Tag{}, false
	}
	if canTag, ok := tag.(Tag); ok {
		return canTag, true
	}
	parsed, err := NewTagHandler().ParseTag(tag.GetAddressString())
	if err != nil {
		return Tag{}, false
	}
	canTag, ok := parsed.(Tag)
	return canTag, ok
}

// place gives the tags of one request their positions, in request order: a tag without a position
// starts on the next whole byte after the tag of the same frame before it. That is how plc4j packs
// the tags of a request.
type placer map[frameKey]uint

func (p placer) place(tag Tag) (Tag, bool) {
	if !tag.Placed {
		next := p[tag.key()]
		if next >= can.MaxDataLength {
			return Tag{}, false
		}
		tag.Placed, tag.Byte, tag.Bit = true, uint8(next), tag.defaultBit()
	}
	if !tag.fits() {
		return Tag{}, false
	}
	p[tag.key()] = tag.endByte()
	return tag, true
}

// endByte is the first byte after a placed tag.
func (t Tag) endByte() uint {
	if t.toEndOfFrame() {
		if t.Length != 0 {
			return uint(t.Length)
		}
		return can.MaxDataLength
	}
	start := uint(t.Byte)*8 + uint(t.Bit)
	if t.bigEndianLayout() {
		start = uint(t.Byte)*8 + 7 - uint(t.Bit)
	}
	return (start + t.totalBits() + 7) / 8
}

// fits says whether a placed tag lies in a frame of its length.
func (t Tag) fits() bool {
	length := uint(can.MaxDataLength)
	if t.Length != 0 {
		length = uint(t.Length)
	}
	return uint(t.Byte) < length && t.endByte() <= length
}
