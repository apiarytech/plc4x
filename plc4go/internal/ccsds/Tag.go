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

package ccsds

import (
	"fmt"
	"math"
	"regexp"
	"strings"

	"github.com/apiarytech/waggle/pus"

	apiModel "github.com/apache/plc4x/plc4go/pkg/api/model"
	apiValues "github.com/apache/plc4x/plc4go/pkg/api/values"
	"github.com/apache/plc4x/plc4go/spi/errors"
	spiValues "github.com/apache/plc4x/plc4go/spi/values"
)

// TagKind is what a tag addresses.
type TagKind uint8

const (
	// TagKindParam is one on-board parameter: read with TC[20,1], written with TC[20,3].
	TagKindParam TagKind = iota
	// TagKindAlive is the are-you-alive test, TC[17,1]: it reads TRUE when TM[17,2] comes back in
	// time and FALSE when nothing does.
	TagKindAlive
)

// dataType is a tag's IEC 61131-3 type and the PUS parameter kind it is on board.
type dataType struct {
	name      string
	kind      pus.Kind
	valueType apiValues.PlcValueType
}

var dataTypes = []dataType{
	{"BOOL", pus.Bool, apiValues.BOOL},
	{"USINT", pus.Uint8, apiValues.USINT},
	{"UINT", pus.Uint16, apiValues.UINT},
	{"UDINT", pus.Uint32, apiValues.UDINT},
	{"ULINT", pus.Uint64, apiValues.ULINT},
	{"SINT", pus.Int8, apiValues.SINT},
	{"INT", pus.Int16, apiValues.INT},
	{"DINT", pus.Int32, apiValues.DINT},
	{"LINT", pus.Int64, apiValues.LINT},
	{"REAL", pus.Float32, apiValues.REAL},
	{"LREAL", pus.Float64, apiValues.LREAL},
}

func dataTypeByName(name string) (dataType, bool) {
	for _, t := range dataTypes {
		if strings.EqualFold(t.name, name) {
			return t, true
		}
	}
	return dataType{}, false
}

// Tag is a parsed ccsds address:
//
//	PARAM:<id>:<type>   an on-board parameter, e.g. PARAM:2:REAL or PARAM:0x0102:UINT
//	ALIVE               the are-you-alive connection test
//
// The ID is decimal, or hexadecimal with a 0x prefix, and must fit the mission's parameter ID size.
// <type> is BOOL, USINT, UINT, UDINT, ULINT, SINT, INT, DINT, LINT, REAL or LREAL, and must be the
// parameter's type on board: PUS-C telemetry does not say a value's type, so the ground has to.
// Addresses are not case-sensitive.
type Tag struct {
	Kind TagKind
	ID   uint32
	Type dataType
}

var _ apiModel.PlcTag = Tag{}

func (t Tag) GetAddressString() string {
	if t.Kind == TagKindAlive {
		return "ALIVE"
	}
	return fmt.Sprintf("PARAM:%d:%s", t.ID, t.Type.name)
}

func (t Tag) GetValueType() apiValues.PlcValueType {
	if t.Kind == TagKindAlive {
		return apiValues.BOOL
	}
	return t.Type.valueType
}

func (t Tag) GetArrayInfo() []apiModel.ArrayInfo {
	return []apiModel.ArrayInfo{}
}

func (t Tag) String() string {
	return "ccsds.Tag{" + t.GetAddressString() + "}"
}

var (
	paramPattern = regexp.MustCompile(`(?i)^PARAM:(0x[0-9a-f]+|\d+):(\w+)$`)
	alivePattern = regexp.MustCompile(`(?i)^ALIVE$`)
)

type TagHandler struct{}

func NewTagHandler() TagHandler {
	return TagHandler{}
}

func (TagHandler) ParseTag(tagAddress string) (apiModel.PlcTag, error) {
	address := strings.TrimSpace(tagAddress)
	if alivePattern.MatchString(address) {
		return Tag{Kind: TagKindAlive}, nil
	}
	match := paramPattern.FindStringSubmatch(address)
	if match == nil {
		return nil, errors.Errorf("unable to parse ccsds address %q: expected PARAM:<id>:<type> or ALIVE", tagAddress)
	}
	id, err := parseUint(match[1], 32)
	if err != nil {
		return nil, errors.Errorf("parameter ID %q in %q is not a 32 bit number", match[1], tagAddress)
	}
	t, ok := dataTypeByName(match[2])
	if !ok {
		return nil, errors.Errorf("unknown type %q in %q: expected BOOL, USINT, UINT, UDINT, ULINT, SINT, INT, DINT, LINT, REAL or LREAL", match[2], tagAddress)
	}
	return Tag{Kind: TagKindParam, ID: uint32(id), Type: t}, nil
}

// ParseQuery is not supported: PUS-C has no standard way to list a spacecraft's parameters (that
// is what the mission database is for).
func (TagHandler) ParseQuery(string) (apiModel.PlcQuery, error) {
	return nil, errors.New("the ccsds driver doesn't support browsing")
}

// castToTag narrows a tag out of a request back to a ccsds tag, re-parsing its address when it
// arrives wrapped.
func castToTag(tag apiModel.PlcTag) (Tag, bool) {
	if tag == nil {
		return Tag{}, false
	}
	if ccsdsTag, ok := tag.(Tag); ok {
		return ccsdsTag, true
	}
	parsed, err := NewTagHandler().ParseTag(tag.GetAddressString())
	if err != nil {
		return Tag{}, false
	}
	ccsdsTag, ok := parsed.(Tag)
	return ccsdsTag, ok
}

// toPlcValue turns a parameter value read from telemetry into the tag's plc4go value.
func toPlcValue(v pus.Value) (apiValues.PlcValue, error) {
	switch v.Kind {
	case pus.Bool:
		return spiValues.NewPlcBOOL(v.Bool()), nil
	case pus.Uint8:
		return spiValues.NewPlcUSINT(uint8(v.Uint())), nil
	case pus.Uint16:
		return spiValues.NewPlcUINT(uint16(v.Uint())), nil
	case pus.Uint32:
		return spiValues.NewPlcUDINT(uint32(v.Uint())), nil
	case pus.Uint64:
		return spiValues.NewPlcULINT(v.Uint()), nil
	case pus.Int8:
		return spiValues.NewPlcSINT(int8(v.Int())), nil
	case pus.Int16:
		return spiValues.NewPlcINT(int16(v.Int())), nil
	case pus.Int32:
		return spiValues.NewPlcDINT(int32(v.Int())), nil
	case pus.Int64:
		return spiValues.NewPlcLINT(v.Int()), nil
	case pus.Float32:
		return spiValues.NewPlcREAL(float32(v.Float())), nil
	case pus.Float64:
		return spiValues.NewPlcLREAL(v.Float()), nil
	}
	return nil, errors.Errorf("unknown parameter kind %d", v.Kind)
}

// toPusValue turns a value to write into a parameter value of the tag's kind, refusing one the
// kind cannot hold.
func toPusValue(kind pus.Kind, value apiValues.PlcValue) (v pus.Value, err error) {
	defer func() {
		// plc4go's getters panic on a value that is not of their type.
		if r := recover(); r != nil {
			err = errors.Errorf("%v cannot be written as parameter kind %d: %v", value, kind, r)
		}
	}()
	if value == nil {
		return pus.Value{}, errors.New("no value")
	}
	switch kind {
	case pus.Bool:
		if !value.IsBool() {
			return pus.Value{}, errors.Errorf("%v is not a BOOL", value)
		}
		v = pus.BoolValue(value.GetBool())
	case pus.Uint8, pus.Uint16, pus.Uint32, pus.Uint64:
		if value.IsInt64() && value.GetInt64() < 0 {
			return pus.Value{}, errors.Errorf("%v is negative", value)
		}
		v = pus.UintValue(kind, value.GetUint64())
	case pus.Int8, pus.Int16, pus.Int32, pus.Int64:
		if value.IsUint64() && !value.IsInt64() && value.GetUint64() > math.MaxInt64 {
			return pus.Value{}, errors.Errorf("%v is too large", value)
		}
		v = pus.IntValue(kind, value.GetInt64())
	case pus.Float32:
		f := value.GetFloat64()
		if !math.IsInf(f, 0) && !math.IsNaN(f) && math.Abs(f) > math.MaxFloat32 {
			return pus.Value{}, errors.Errorf("%v is too large for a REAL", value)
		}
		v = pus.FloatValue(kind, f)
	case pus.Float64:
		v = pus.FloatValue(kind, value.GetFloat64())
	default:
		return pus.Value{}, errors.Errorf("unknown parameter kind %d", kind)
	}
	var check [8]byte
	if _, err := v.Put(check[:]); err != nil {
		return pus.Value{}, errors.Errorf("%v does not fit parameter kind %d", value, kind)
	}
	return v, nil
}
