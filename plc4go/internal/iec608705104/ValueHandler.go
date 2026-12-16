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

package iec608705104

import (
	apiModel "github.com/apache/plc4x/plc4go/pkg/api/model"
	apiValues "github.com/apache/plc4x/plc4go/pkg/api/values"
	"github.com/apache/plc4x/plc4go/spi/options"
	spiValues "github.com/apache/plc4x/plc4go/spi/values"
)

// ValueHandler turns the values a user hands to a request into plc values. A subscription event
// carries a struct (the value, its quality and its time); a write carries the one value of the
// command its tag's :KIND names, so a write's value is parsed as that type.
type ValueHandler struct {
	spiValues.DefaultValueHandler
}

func NewValueHandler(_options ...options.WithOption) ValueHandler {
	return ValueHandler{
		spiValues.NewDefaultValueHandler(_options...),
	}
}

// commandValueTypes is the type of a write's value, per command kind.
var commandValueTypes = map[string]apiValues.PlcValueType{
	"SP":     apiValues.BOOL,
	"DP":     apiValues.BOOL,
	"FLOAT":  apiValues.REAL,
	"SCALED": apiValues.INT,
	"NORM":   apiValues.REAL,
}

// commandValueTag is a tag seen as the value its command carries.
type commandValueTag struct {
	Tag
	valueType apiValues.PlcValueType
}

func (t commandValueTag) GetValueType() apiValues.PlcValueType {
	return t.valueType
}

// NewPlcValue parses a write's value as its command's type.
func (m ValueHandler) NewPlcValue(tag apiModel.PlcTag, value any) (apiValues.PlcValue, error) {
	if typed, ok := tag.(Tag); ok {
		if valueType, ok := commandValueTypes[typed.kind]; ok {
			return m.DefaultValueHandler.ParseSimpleType(commandValueTag{typed, valueType}, value)
		}
	}
	return m.DefaultValueHandler.NewPlcValue(tag, value)
}
