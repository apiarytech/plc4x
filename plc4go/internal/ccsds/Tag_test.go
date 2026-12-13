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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apiarytech/waggle/pus"

	apiValues "github.com/apache/plc4x/plc4go/pkg/api/values"
	spiValues "github.com/apache/plc4x/plc4go/spi/values"
)

func TestParseTag(t *testing.T) {
	for address, want := range map[string]string{
		"PARAM:2:REAL":           "PARAM:2:REAL",
		" param:0x10:uint ":      "PARAM:16:UINT",
		"Param:4294967295:LREAL": "PARAM:4294967295:LREAL",
		"alive":                  "ALIVE",
	} {
		tag, err := NewTagHandler().ParseTag(address)
		require.NoError(t, err, address)
		assert.Equal(t, want, tag.GetAddressString(), address)
		again, err := NewTagHandler().ParseTag(tag.GetAddressString())
		require.NoError(t, err)
		assert.Equal(t, tag, again)
	}
	for _, bad := range []string{"", "PARAM:1", "PARAM:x:REAL", "PARAM:1:STRING", "PARAM:4294967296:REAL", "SDO:1:2"} {
		_, err := NewTagHandler().ParseTag(bad)
		assert.Error(t, err, bad)
	}
	tag, _ := NewTagHandler().ParseTag("PARAM:1:DINT")
	assert.Equal(t, apiValues.DINT, tag.GetValueType())
}

func TestValues(t *testing.T) {
	v, err := toPusValue(pus.Uint8, spiValues.NewPlcUSINT(200))
	require.NoError(t, err)
	assert.Equal(t, uint64(200), v.Uint())
	_, err = toPusValue(pus.Uint8, spiValues.NewPlcUINT(300))
	assert.Error(t, err)
	_, err = toPusValue(pus.Int8, spiValues.NewPlcINT(-129))
	assert.Error(t, err)
	_, err = toPusValue(pus.Uint16, spiValues.NewPlcINT(-1))
	assert.Error(t, err)
	_, err = toPusValue(pus.Float32, spiValues.NewPlcLREAL(1e300))
	assert.Error(t, err)
	_, err = toPusValue(pus.Bool, nil)
	assert.Error(t, err)

	for _, v := range []pus.Value{
		pus.BoolValue(true), pus.UintValue(pus.Uint64, 1<<63), pus.IntValue(pus.Int16, -2),
		pus.FloatValue(pus.Float32, 1.5), pus.FloatValue(pus.Float64, -0.25),
	} {
		plc, err := toPlcValue(v)
		require.NoError(t, err)
		back, err := toPusValue(v.Kind, plc)
		require.NoError(t, err)
		assert.Equal(t, v, back)
	}
}
