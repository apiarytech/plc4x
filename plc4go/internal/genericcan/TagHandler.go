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
	"regexp"
	"strconv"
	"strings"

	apiModel "github.com/apache/plc4x/plc4go/pkg/api/model"
	"github.com/apache/plc4x/plc4go/spi/errors"
	"github.com/apache/plc4x/plc4go/spi/transports/can"
)

var addressPattern = regexp.MustCompile(
	`^(?P<id>0[xX][0-9a-fA-F]+|\d+)(?:/(?P<byte>\d+)(?:\.(?P<bit>\d+))?)?:(?P<dataType>\w+)(?:\[(?P<count>\d+)\])?(?:\{(?P<settings>[^{}]*)\})?$`)

type TagHandler struct{}

func NewTagHandler() TagHandler {
	return TagHandler{}
}

func (m TagHandler) ParseTag(tagAddress string) (apiModel.PlcTag, error) {
	match := addressPattern.FindStringSubmatch(strings.TrimSpace(tagAddress))
	if match == nil {
		return nil, errors.Errorf("unable to parse CAN address %q: expected <id>[/<byte>[.<bit>]]:<type>, for example 0x181/0:UNSIGNED16", tagAddress)
	}
	group := func(name string) string {
		return match[addressPattern.SubexpIndex(name)]
	}

	tag := Tag{Type: DataType(group("dataType"))}
	info, ok := dataTypes[tag.Type]
	if !ok {
		return nil, errors.Errorf("unknown CAN data type %s in %q", tag.Type, tagAddress)
	}
	var err error
	if tag.ID, tag.Extended, err = parseID(group("id")); err != nil {
		return nil, err
	}
	if err := tag.parseSettings(group("settings"), info); err != nil {
		return nil, errors.Wrapf(err, "bad CAN address %q", tagAddress)
	}
	if text := group("count"); text != "" {
		count, err := strconv.ParseUint(text, 10, 8)
		if err != nil || count < 1 || count > 64 {
			return nil, errors.Errorf("%s elements in %q don't fit a CAN frame", text, tagAddress)
		}
		// plc4j reads [1] as a single value.
		if count > 1 || tag.Type == RAW {
			tag.Count = uint8(count)
		}
	}
	if text := group("byte"); text != "" {
		tag.Placed, tag.Bit = true, tag.defaultBit()
		position, err := strconv.ParseUint(text, 10, 8)
		if err != nil || position >= can.MaxDataLength {
			return nil, errors.Errorf("byte %s in %q is not in 0..%d", text, tagAddress, can.MaxDataLength-1)
		}
		tag.Byte = uint8(position)
	}
	if text := group("bit"); text != "" {
		position, err := strconv.ParseUint(text, 10, 8)
		if err != nil || position > 7 {
			return nil, errors.Errorf("bit %s in %q is not in 0..7", text, tagAddress)
		}
		if tag.Type == RAW && position != 0 {
			return nil, errors.Errorf("RAW starts on a whole byte, %q doesn't", tagAddress)
		}
		tag.Bit = uint8(position)
	}
	probe := tag
	if !tag.Placed {
		probe.Placed, probe.Bit = true, probe.defaultBit()
	}
	if !probe.fits() {
		return nil, errors.Errorf("%q reaches past the end of its CAN frame", tagAddress)
	}
	return tag, nil
}

// parseID reads a CAN identifier and whether it is an extended one.
func parseID(text string) (uint32, bool, error) {
	digits, base, extended := text, 10, false
	if strings.HasPrefix(text, "0x") || strings.HasPrefix(text, "0X") {
		digits, base = text[2:], 16
		extended = len(digits) == 8
	}
	id, err := strconv.ParseUint(digits, base, 32)
	if err != nil || id > uint64(can.ExtendedIDMask) {
		return 0, false, errors.Errorf("CAN identifier %s is above 0x%X", text, can.ExtendedIDMask)
	}
	return uint32(id), extended || id > uint64(can.StandardIDMask), nil
}

func (t *Tag) parseSettings(text string, info dataTypeInfo) error {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	for setting := range strings.SplitSeq(text, ",") {
		name, value, _ := strings.Cut(setting, ":")
		name, value = strings.TrimSpace(name), strings.Trim(strings.TrimSpace(value), `"'`)
		switch name {
		case "byte-order":
			switch value {
			case "BIG_ENDIAN":
				t.BigEndian = true
			case "LITTLE_ENDIAN":
			default:
				return errors.Errorf("byte-order %q is neither BIG_ENDIAN nor LITTLE_ENDIAN", value)
			}
		case "bits":
			bits, err := strconv.ParseUint(value, 10, 8)
			if err != nil || bits < 1 || uint(bits) > info.bits {
				return errors.Errorf("bits %q is not in 1..%d", value, info.bits)
			}
			switch t.Type {
			case BOOLEAN, REAL32, REAL64, RAW:
				return errors.Errorf("bits is for whole numbers, not %s", t.Type)
			}
			if uint(bits) != info.bits {
				t.Bits = uint8(bits)
			}
		case "length":
			length, err := strconv.ParseUint(value, 10, 8)
			if err != nil || length < 1 || length > can.MaxDataLength {
				return errors.Errorf("length %q is not in 1..%d", value, can.MaxDataLength)
			}
			t.Length = uint8(length)
		default:
			return errors.Errorf("unknown setting %q: byte-order, bits and length exist", name)
		}
	}
	return nil
}

// ParseQuery is not supported: nothing on a CAN bus says what its frames mean.
func (m TagHandler) ParseQuery(_ string) (apiModel.PlcQuery, error) {
	return nil, errors.New("the genericcan driver doesn't support browsing")
}
