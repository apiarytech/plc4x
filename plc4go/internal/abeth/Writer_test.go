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

package abeth

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	apiModel "github.com/apache/plc4x/plc4go/pkg/api/model"
	readWriteModel "github.com/apache/plc4x/plc4go/protocols/abeth/readwrite/model"
	"github.com/apache/plc4x/plc4go/spi/testutils"
	spiValues "github.com/apache/plc4x/plc4go/spi/values"
)

// writeTag runs one write through the connection, answering it with the passed DF1 status, and
// hands back the response code and the frame that went out.
func writeTag(t *testing.T, address string, value any, status uint8) (apiModel.PlcResponseCode, []byte) {
	t.Helper()
	connection, codec := newTestConnection(t, DefaultConfiguration())
	connectResult := make(chan error, 1)
	go func() {
		connectResult <- connection.Connect(testutils.TestContext(t))
	}()
	connectHandshake(t, codec)
	require.NoError(t, <-connectResult)

	writeRequest, err := connection.WriteRequestBuilder().AddTagAddress("hurz", address, value).Build()
	require.NoError(t, err)
	resultChannel := writeRequest.Execute(testutils.TestContext(t))

	request := codec.nextRequest(t)
	frame, ok := request.message.(rawPacket)
	require.True(t, ok, "%T is not a serialized write", request.message)
	transactionCounter := binary.BigEndian.Uint16(frame[34:36])

	assert.False(t, request.acceptsMessage(readWriteModel.NewCIPEncapsulationReadResponse(
		testSessionHandle, 0, emptySenderContext, 0,
		readWriteModel.NewDF1CommandResponseMessageProtectedTypedLogicalRead(df1SourceAddress, 0, 0, transactionCounter+1, nil))),
		"a response for another transaction must not be accepted")
	codec.answer(t, request, readWriteModel.NewCIPEncapsulationReadResponse(
		testSessionHandle, 0, emptySenderContext, 0,
		readWriteModel.NewDF1CommandResponseMessageProtectedTypedLogicalRead(df1SourceAddress, 0, status, transactionCounter, nil)))

	select {
	case result := <-resultChannel:
		require.NoError(t, result.GetErr())
		return result.GetResponse().GetResponseCode("hurz"), frame
	case <-time.After(5 * time.Second):
		t.Fatal("the write didn't finish")
		return 0, nil
	}
}

// The frame is the read request's header with the write's function code, byte size and data.
func TestWriter_Frames(t *testing.T) {
	tests := []struct {
		name    string
		address string
		value   any
		want    string // the DF1 command from the function code on
	}{
		{"an integer element", "N7:3:INTEGER[2]", 1234, "aa 02 07 89 03 00 d2 04"},
		{"a negative integer", "N7:3:INTEGER[2]", -2, "aa 02 07 89 03 00 fe ff"},
		{"a word", "N7:4:WORD", 0xBEEF, "aa 02 07 89 04 00 ef be"},
		{"a double word", "N7:5:DWORD", 0x01020304, "aa 04 07 89 05 00 04 03 02 01"},
		{"a float", "N8:0:FLOAT[4]", 12.5, "aa 04 08 8a 00 00 00 00 48 41"},
		{"a bit set, under its mask", "N7:6/9:SINGLEBIT", true, "ab 02 07 89 06 00 00 02 00 02"},
		{"a bit cleared, under its mask", "N7:6/9:SINGLEBIT", false, "ab 02 07 89 06 00 00 02 00 00"},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			code, frame := writeTag(t, testCase.address, testCase.value, 0)
			assert.Equal(t, apiModel.PlcResponseCode_OK, code)
			assert.Equal(t, mustDecodeHex(t, "0107"), frame[0:2], "a PCCC request")
			assert.Equal(t, uint16(len(frame)-28), binary.BigEndian.Uint16(frame[2:4]), "the length counts what follows the header")
			assert.Equal(t, testSessionHandle, binary.BigEndian.Uint32(frame[4:8]))
			assert.Equal(t, []byte{defaultStation, df1SourceAddress, 0, 0, 0x0F, 0}, frame[28:34], "a DF1 command request")
			assert.Equal(t, spaced(t, testCase.want), frame[36:])
		})
	}
}

func spaced(t *testing.T, octets string) []byte {
	t.Helper()
	compact := make([]byte, 0, len(octets))
	for i := 0; i < len(octets); i++ {
		if octets[i] != ' ' {
			compact = append(compact, octets[i])
		}
	}
	return mustDecodeHex(t, string(compact))
}

// A PLC which refuses a write answers with a status.
func TestWriter_RefusedByThePLC(t *testing.T) {
	code, _ := writeTag(t, "N7:3:INTEGER[2]", 1, 0x10)
	assert.Equal(t, apiModel.PlcResponseCode_ACCESS_DENIED, code)
}

// What a write cannot hold is refused before anything goes out.
func TestWriter_RefusesWhatItCannotWrite(t *testing.T) {
	for _, testCase := range []struct {
		address string
		value   any
		want    apiModel.PlcResponseCode
	}{
		{"N7:3:INTEGER[1]", 1, apiModel.PlcResponseCode_UNSUPPORTED},
		{"N8:0:FLOAT[2]", 1.0, apiModel.PlcResponseCode_UNSUPPORTED},
		{"N2:0:STATUS[2]", []byte{1, 2}, apiModel.PlcResponseCode_UNSUPPORTED},
	} {
		tag, err := NewTagHandler().ParseTag(testCase.address)
		require.NoError(t, err, testCase.address)
		value, err := NewValueHandler().NewPlcValue(tag, testCase.value)
		if err != nil {
			continue // the value handler refused it already
		}
		_, _, code := writeData(tag.(PlcTag), value)
		assert.Equal(t, testCase.want, code, testCase.address)
	}
	_, _, code := writeData(NewTag(4, 8, FileTypeFloat, 0, 0), spiValues.NewPlcLREAL(1e300))
	assert.Equal(t, apiModel.PlcResponseCode_INVALID_DATA, code, "past a single's range")
}

// The codec puts a serialized write on the wire as it is.
func TestMessageCodec_SendsARawPacket(t *testing.T) {
	codec, transportInstance := newTestCodec(t)
	require.NoError(t, codec.Send(testutils.TestContext(t), "write", rawPacket{1, 2, 3}))
	assert.Equal(t, []byte{1, 2, 3}, transportInstance.DrainWriteBuffer(transportInstance.GetNumDrainableBytes()))
}

// A float element reads back as the single it holds.
func TestReader_Float(t *testing.T) {
	code, response := readTag(t, "N8:0:FLOAT[4]", 0, []uint8{0x00, 0x00, 0x48, 0x41})
	require.Equal(t, apiModel.PlcResponseCode_OK, code)
	assert.Equal(t, float32(12.5), response.GetValue("hurz").GetFloat32())
}

// A write goes through the running codec: the frame reaches the wire and the PLC's answer, a
// response without data, comes back parsed.
func TestEndToEnd_WriteThroughTheRunningCodec(t *testing.T) {
	connection, transportInstance := newRunningConnection(t)

	writeRequest, err := connection.WriteRequestBuilder().AddTagAddress("hurz", "N7:3:INTEGER[2]", 1234).Build()
	require.NoError(t, err)
	resultChannel := writeRequest.Execute(testutils.TestContext(t))

	sent := waitForSentPacket(t, transportInstance)
	require.Greater(t, len(sent), 36)
	assert.Equal(t, spaced(t, "aa 02 07 89 03 00 d2 04"), sent[36:])
	transactionCounter := binary.BigEndian.Uint16(sent[34:36])
	pushPacket(t, transportInstance, readWriteModel.NewCIPEncapsulationReadResponse(
		testSessionHandle, 0, emptySenderContext, 0,
		readWriteModel.NewDF1CommandResponseMessageProtectedTypedLogicalRead(df1SourceAddress, 0, 0, transactionCounter, nil)))

	select {
	case result := <-resultChannel:
		require.NoError(t, result.GetErr())
		assert.Equal(t, apiModel.PlcResponseCode_OK, result.GetResponse().GetResponseCode("hurz"))
	case <-time.After(20 * time.Second):
		require.FailNow(t, "the write never answered")
	}
}
