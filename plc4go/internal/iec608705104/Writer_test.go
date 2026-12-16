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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	apiModel "github.com/apache/plc4x/plc4go/pkg/api/model"
	apiValues "github.com/apache/plc4x/plc4go/pkg/api/values"
	readWriteModel "github.com/apache/plc4x/plc4go/protocols/iec608705104/readwrite/model"
	"github.com/apache/plc4x/plc4go/spi/testutils"
	"github.com/apache/plc4x/plc4go/spi/transports/test"
	spiValues "github.com/apache/plc4x/plc4go/spi/values"
)

// The kind after the address is parsed, spelled back in capitals, and changes nothing about which
// points the tag matches.
func TestTagHandler_Kind(t *testing.T) {
	tag, err := NewTagHandler().ParseTag("1/100:float")
	require.NoError(t, err)
	assert.Equal(t, "1/100:FLOAT", tag.GetAddressString())
	assert.Equal(t, "FLOAT", tag.(Tag).GetKind())
	assert.True(t, tag.(Tag).Matches(1, 100))
	assert.False(t, tag.(Tag).Matches(1, 101))

	again, err := NewTagHandler().ParseTag(tag.GetAddressString())
	require.NoError(t, err)
	assert.Equal(t, tag, again)

	for _, address := range []string{"1/100:", "1/100:BITS", "1/100:FLOAT:SP"} {
		_, err := NewTagHandler().ParseTag(address)
		assert.Error(t, err, address)
	}
}

// Each kind of command is encoded as IEC 60870-5-101 lays it out.
func TestCommandObject_Encoding(t *testing.T) {
	tests := []struct {
		name       string
		kind       string
		value      any
		selectOnly bool
		want       []byte // the information object after its address
	}{
		{"single command on", "SP", true, false, []byte{0x01}},
		{"single command off, select", "SP", false, true, []byte{0x80}},
		{"double command on", "DP", true, false, []byte{0x02}},
		{"double command off", "DP", false, false, []byte{0x01}},
		{"short float", "FLOAT", float32(12.5), false, []byte{0x00, 0x00, 0x48, 0x41, 0x00}},
		{"short float, select", "FLOAT", float32(12.5), true, []byte{0x00, 0x00, 0x48, 0x41, 0x80}},
		{"scaled", "SCALED", int16(-2), false, []byte{0xFE, 0xFF, 0x00}},
		{"normalised half", "NORM", float32(0.5), false, []byte{0x00, 0x40, 0x00}},
		{"normalised minus one", "NORM", float32(-1), false, []byte{0x00, 0x80, 0x00}},
		{"normalised one is its largest value", "NORM", float32(1), false, []byte{0xFF, 0x7F, 0x00}},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			value, err := NewValueHandler().NewPlcValue(Tag{kind: testCase.kind}, testCase.value)
			require.NoError(t, err)
			object, err := commandObject(testCase.kind, 100, value, testCase.selectOnly)
			require.NoError(t, err)
			typeIdentification := commandKinds[testCase.kind]
			asdu := readWriteModel.NewASDU(typeIdentification, false, false, false,
				readWriteModel.CauseOfTransmission_ACTIVATION_ACT, 0, 1, []readWriteModel.InformationObject{object})
			serialized, err := asdu.Serialize()
			require.NoError(t, err)
			assert.Equal(t, asduBytes(byte(typeIdentification), 0x06, 1, informationObjectBytes(100, testCase.want...)), serialized)
		})
	}
}

// A value which doesn't fit its command is refused before anything is sent.
func TestCommandObject_RefusesWhatDoesNotFit(t *testing.T) {
	for _, testCase := range []struct {
		kind  string
		value apiValues.PlcValue
	}{
		{"SP", spiValues.NewPlcINT(1)},
		{"FLOAT", spiValues.NewPlcBOOL(true)},
		{"SCALED", spiValues.NewPlcDINT(40000)},
		{"SCALED", spiValues.NewPlcREAL(1.5)},
		{"NORM", spiValues.NewPlcREAL(1.5)},
	} {
		_, err := commandObject(testCase.kind, 1, testCase.value, false)
		assert.Error(t, err, "%s %v", testCase.kind, testCase.value)
	}
}

// startWrite runs a write request in the background.
func startWrite(t *testing.T, connection *Connection, address string, value any) <-chan apiModel.PlcWriteRequestResult {
	t.Helper()
	request, err := connection.WriteRequestBuilder().AddTagAddress("point", address, value).Build()
	require.NoError(t, err)
	return request.Execute(testutils.TestContext(t))
}

// writeCode waits for a write's answer.
func writeCode(t *testing.T, results <-chan apiModel.PlcWriteRequestResult) apiModel.PlcResponseCode {
	t.Helper()
	select {
	case result := <-results:
		require.NoError(t, result.GetErr())
		return result.GetResponse().GetResponseCode("point")
	case <-time.After(20 * time.Second):
		require.FailNow(t, "the write never answered")
		return 0
	}
}

// floatCommand is a C_SE_NC_1 for 12.5 at ASDU 1, information object 100.
func floatCommand(cause byte, qos byte) []byte {
	return asduBytes(0x32, cause, 1, informationObjectBytes(100, 0x00, 0x00, 0x48, 0x41, qos))
}

// A set point goes out as an I-format frame with cause activation; the station's positive
// confirmation is the write's success.
func TestEndToEnd_SetPointIsConfirmed(t *testing.T) {
	connection, transportInstance := newRunningConnection(t)

	results := startWrite(t, connection, "1/100:FLOAT", 12.5)
	sent := iFormatFrame(0, 0, floatCommand(0x06, 0x00))
	assert.Equal(t, sent, waitForSentFrames(t, transportInstance, uint32(len(sent))))

	transportInstance.FillReadBuffer(iFormatFrame(0, 1, floatCommand(0x07, 0x00)))
	assert.Equal(t, apiModel.PlcResponseCode_OK, writeCode(t, results))

	// The next command counts on: send sequence 1, and it acknowledges the confirmation.
	results = startWrite(t, connection, "1/100:FLOAT", 12.5)
	sent = iFormatFrame(1, 1, floatCommand(0x06, 0x00))
	assert.Equal(t, sent, waitForSentFrames(t, transportInstance, uint32(len(sent))))
	transportInstance.FillReadBuffer(iFormatFrame(1, 2, floatCommand(0x07, 0x00)))
	assert.Equal(t, apiModel.PlcResponseCode_OK, writeCode(t, results))
}

// A station which refuses a command answers with a negative confirmation, or an unknown address.
func TestEndToEnd_RefusedCommand(t *testing.T) {
	for _, testCase := range []struct {
		name  string
		cause byte
		want  apiModel.PlcResponseCode
	}{
		{"negative confirmation", 0x47, apiModel.PlcResponseCode_ACCESS_DENIED},
		{"unknown information object", 0x2F | 0x40, apiModel.PlcResponseCode_NOT_FOUND},
		{"unknown type", 0x2C | 0x40, apiModel.PlcResponseCode_UNSUPPORTED},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			connection, transportInstance := newRunningConnection(t)
			results := startWrite(t, connection, "1/100:FLOAT", 12.5)
			waitForSentFrames(t, transportInstance, uint32(len(iFormatFrame(0, 0, floatCommand(0x06, 0x00)))))
			transportInstance.FillReadBuffer(iFormatFrame(0, 1, floatCommand(testCase.cause, 0x00)))
			assert.Equal(t, testCase.want, writeCode(t, results))
		})
	}
}

// A station which never answers times the write out.
func TestEndToEnd_UnansweredCommandTimesOut(t *testing.T) {
	configuration := DefaultConfiguration()
	configuration.requestTimeout = 200 * time.Millisecond
	connection, transportInstance := newRunningConnectionWith(t, configuration)
	results := startWrite(t, connection, "1/100:SP", true)
	waitForSentFrames(t, transportInstance, uint32(len(iFormatFrame(0, 0, asduBytes(0x2D, 0x06, 1, informationObjectBytes(100, 0x01))))))
	assert.Equal(t, apiModel.PlcResponseCode_REQUEST_TIMEOUT, writeCode(t, results))
}

// With select-before-operate, the select is confirmed before the execute goes out.
func TestEndToEnd_SelectBeforeOperate(t *testing.T) {
	configuration := DefaultConfiguration()
	configuration.selectBeforeOperate = true
	connection, transportInstance := newRunningConnectionWith(t, configuration)

	results := startWrite(t, connection, "1/100:FLOAT", 12.5)
	selected := iFormatFrame(0, 0, floatCommand(0x06, 0x80))
	assert.Equal(t, selected, waitForSentFrames(t, transportInstance, uint32(len(selected))))
	transportInstance.FillReadBuffer(iFormatFrame(0, 1, floatCommand(0x07, 0x80)))

	executed := iFormatFrame(1, 1, floatCommand(0x06, 0x00))
	assert.Equal(t, executed, waitForSentFrames(t, transportInstance, uint32(len(executed))))
	transportInstance.FillReadBuffer(iFormatFrame(1, 2, floatCommand(0x07, 0x00)))
	assert.Equal(t, apiModel.PlcResponseCode_OK, writeCode(t, results))
}

// The confirmation and termination of a command are answers to it, not readings: a subscriber on
// the same point hears nothing of them.
func TestEndToEnd_ConfirmationIsNotPublished(t *testing.T) {
	connection, transportInstance := newRunningConnection(t)
	handle, responseCode := subscribe(t, connection, changeOfState, "setpoint", "1/100:FLOAT")
	require.Equal(t, apiModel.PlcResponseCode_OK, responseCode)
	collected := collectEvents(t, handle)

	results := startWrite(t, connection, "1/100:FLOAT", 12.5)
	waitForSentFrames(t, transportInstance, uint32(len(iFormatFrame(0, 0, floatCommand(0x06, 0x00)))))
	transportInstance.FillReadBuffer(append(iFormatFrame(0, 1, floatCommand(0x07, 0x00)), iFormatFrame(1, 1, floatCommand(0x0A, 0x00))...))
	assert.Equal(t, apiModel.PlcResponseCode_OK, writeCode(t, results))

	// The measured value which follows is a reading, and is published.
	transportInstance.FillReadBuffer(iFormatFrame(2, 1, asduBytes(0x0D, 0x03, 1, informationObjectBytes(100, 0x00, 0x00, 0x48, 0x41, 0x00))))
	events := collected(1)
	require.Len(t, events, 1)
	assert.Equal(t, float32(12.5), nested(t, events[0].GetValue("setpoint"), fieldValue).GetFloat32())
}

// A write needs one point and its kind; nothing is sent otherwise.
func TestEndToEnd_WriteNeedsOnePointAndItsKind(t *testing.T) {
	connection, transportInstance := newRunningConnection(t)
	for _, address := range []string{"1/100", "1/*:SP", "*/100:SP"} {
		request, err := connection.WriteRequestBuilder().AddTagAddress("point", address, true).Build()
		if err != nil {
			continue // the value handler may already refuse it
		}
		assert.Equal(t, apiModel.PlcResponseCode_INVALID_ADDRESS, writeCode(t, request.Execute(testutils.TestContext(t))), address)
	}
	_, err := connection.WriteRequestBuilder().AddTagAddress("point", "1/100:SCALED", 40000).Build()
	assert.Error(t, err, "a scaled value is an INT")
	assert.Zero(t, transportInstance.GetNumDrainableBytes())
}

var _ = test.TransportInstance{}
