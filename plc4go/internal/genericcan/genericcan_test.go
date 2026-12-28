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

package genericcan_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apache/plc4x/plc4go/internal/genericcan"
	plc4go "github.com/apache/plc4x/plc4go/pkg/api"
	"github.com/apache/plc4x/plc4go/pkg/api/drivers"
	apiModel "github.com/apache/plc4x/plc4go/pkg/api/model"
	"github.com/apache/plc4x/plc4go/spi/transports/can"
	"github.com/apache/plc4x/plc4go/spi/transports/virtualcan"
	spiValues "github.com/apache/plc4x/plc4go/spi/values"
)

func TestParseTag(t *testing.T) {
	for address, canonical := range map[string]string{
		"512:UNSIGNED16":                                 "0x200:UNSIGNED16",
		"0x181/0:UNSIGNED16":                             "0x181/0:UNSIGNED16",
		"0x181/2.3:BOOLEAN":                              "0x181/2.3:BOOLEAN",
		"0x181/2:BOOLEAN":                                "0x181/2.0:BOOLEAN",
		"0x181/0:BOOLEAN[16]":                            "0x181/0.0:BOOLEAN[16]",
		"0x181:UNSIGNED8[1]":                             "0x181:UNSIGNED8",
		"0x18FEF100/3:UNSIGNED16":                        "0x18FEF100/3:UNSIGNED16",
		"0x00000181/3:UNSIGNED16":                        "0x00000181/3:UNSIGNED16",
		"2048/0:BYTE":                                    "0x00000800/0:BYTE",
		"0x200/0:INTEGER16{byte-order: BIG_ENDIAN}":      "0x200/0:INTEGER16{byte-order: BIG_ENDIAN}",
		"0x200/0:INTEGER16{byte-order: 'LITTLE_ENDIAN'}": "0x200/0:INTEGER16",
		"0x200/1.4:UNSIGNED16{bits: 10,length:8}":        "0x200/1.4:UNSIGNED16{bits: 10, length: 8}",
		"0x200:RAW":                                      "0x200:RAW",
		"0x200/2:RAW[1]":                                 "0x200/2:RAW[1]",
		" 0x200/0:REAL64 ":                               "0x200/0:REAL64",
	} {
		t.Run(address, func(t *testing.T) {
			tag, err := genericcan.NewTagHandler().ParseTag(address)
			require.NoError(t, err)
			assert.Equal(t, canonical, tag.GetAddressString())
			again, err := genericcan.NewTagHandler().ParseTag(canonical)
			require.NoError(t, err)
			assert.Equal(t, tag, again)
		})
	}
	for _, address := range []string{
		"", "0x181", "0x181/0", "abc:BYTE", "0x20000000:BYTE", "0x181/8:BYTE", "0x181/7:UNSIGNED16",
		"0x181/0.8:BOOLEAN", "0x181/0:WORD", "0x181/0:UNSIGNED16[5]", "0x181/0:UNSIGNED16[0]", "0x181/0.1:RAW",
		"0x181/0:UNSIGNED16{bits: 17}", "0x181/0:REAL32{bits: 8}", "0x181/0:BYTE{length: 9}", "0x181/4:BYTE{length: 4}",
		"0x181/0:BYTE{endian: BIG}", "0x181/0:BYTE{byte-order: BIG}", "0x181/0.3:UNSIGNED64",
	} {
		_, err := genericcan.NewTagHandler().ParseTag(address)
		assert.Error(t, err, address)
	}
}

// bench is a driver connection and a bare node on the same virtual bus.
func bench(t *testing.T, options string) (plc4go.PlcConnection, *virtualcan.TransportInstance) {
	t.Helper()
	node := virtualcan.NewTransportInstance(t.Name())
	require.NoError(t, node.Connect(t.Context()))
	t.Cleanup(func() { _ = node.Close() })

	manager := plc4go.NewPlcDriverManager()
	t.Cleanup(func() { _ = manager.Close() })
	drivers.RegisterGenericCanDriver(manager)
	connection, err := manager.GetConnection(t.Context(), "genericcan:virtualcan://"+t.Name()+"?request-timeout-ms=300"+options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = connection.Close() })
	return connection, node
}

func send(t *testing.T, node *virtualcan.TransportInstance, frame can.Frame) {
	t.Helper()
	record, err := frame.Encode()
	require.NoError(t, err)
	require.NoError(t, node.Write(t.Context(), record))
}

func receive(t *testing.T, node *virtualcan.TransportInstance) can.Frame {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	record, err := node.Read(ctx, can.FrameSize)
	require.NoError(t, err)
	frame, err := can.Decode(record)
	require.NoError(t, err)
	return frame
}

func quiet(t *testing.T, node *virtualcan.TransportInstance) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	record, err := node.Read(ctx, can.FrameSize)
	assert.Error(t, err, "% X", record)
}

func read(t *testing.T, connection plc4go.PlcConnection, addresses ...string) apiModel.PlcReadResponse {
	t.Helper()
	builder := connection.ReadRequestBuilder()
	for _, address := range addresses {
		builder.AddTagAddress(address, address)
	}
	request, err := builder.Build()
	require.NoError(t, err)
	result := <-request.Execute(t.Context())
	require.NoError(t, result.GetErr())
	return result.GetResponse()
}

type value struct {
	address string
	value   any
}

func write(t *testing.T, connection plc4go.PlcConnection, values ...value) apiModel.PlcWriteResponse {
	t.Helper()
	builder := connection.WriteRequestBuilder()
	for _, v := range values {
		builder.AddTagAddress(v.address, v.address, v.value)
	}
	request, err := builder.Build()
	require.NoError(t, err)
	result := <-request.Execute(t.Context())
	require.NoError(t, result.GetErr())
	return result.GetResponse()
}

// layouts are fields and the frames they make. The big-endian ones follow the numbering of DBC
// files: 0x200/1.3 with 12 bits is the DBC signal 11|12@0.
var layouts = []struct {
	address string
	value   any
	text    string
	data    []byte
}{
	{"0x200/0:UNSIGNED16", uint16(0x1234), "4660", []byte{0x34, 0x12}},
	{"0x200/0:UNSIGNED16{byte-order: BIG_ENDIAN}", uint16(0x1234), "4660", []byte{0x12, 0x34}},
	{"0x200/1:INTEGER24", int32(-2), "-2", []byte{0, 0xFE, 0xFF, 0xFF}},
	{"0x200/1:INTEGER24{byte-order: BIG_ENDIAN}", int32(-2), "-2", []byte{0, 0xFF, 0xFF, 0xFE}},
	{"0x200/1.4:UNSIGNED16{bits: 10}", uint16(0x2A5), "677", []byte{0, 0x50, 0x2A}},
	{"0x200/1.4:INTEGER16{bits: 10}", int16(-1), "-1", []byte{0, 0xF0, 0x3F}},
	{"0x200/1.3:UNSIGNED16{byte-order: BIG_ENDIAN, bits: 12}", uint16(0xABC), "2748", []byte{0, 0x0A, 0xBC}},
	{"0x200/0.1:UNSIGNED8{byte-order: BIG_ENDIAN, bits: 4}", uint8(0b1001), "9", []byte{0b10, 0b01000000}},
	{"0x200/2.3:BOOLEAN", true, "true", []byte{0, 0, 8}},
	{"0x200/2:UNSIGNED8{length: 8}", uint8(7), "7", []byte{0, 0, 7, 0, 0, 0, 0, 0}},
	{"0x200/0:REAL32", float32(1.5), "1.5", []byte{0, 0, 0xC0, 0x3F}},
	{"0x200/0:REAL32{byte-order: BIG_ENDIAN}", float32(1.5), "1.5", []byte{0x3F, 0xC0, 0, 0}},
	{"0x200/0:REAL64", 1.5, "1.5", []byte{0, 0, 0, 0, 0, 0, 0xF8, 0x3F}},
	{"0x200/0:INTEGER64", int64(-3), "-3", []byte{0xFD, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}},
	{"0x200/0:UNSIGNED64{byte-order: BIG_ENDIAN}", uint64(1), "1", []byte{0, 0, 0, 0, 0, 0, 0, 1}},
	{"0x200/0:INTEGER8", int8(-128), "-128", []byte{0x80}},
	{"0x200/0:UNSIGNED40", uint64(0x0102030405), "4328719365", []byte{5, 4, 3, 2, 1}},
}

func TestLayouts(t *testing.T) {
	connection, node := bench(t, "")
	for _, layout := range layouts {
		t.Run(layout.address, func(t *testing.T) {
			response := write(t, connection, value{layout.address, layout.value})
			require.Equal(t, apiModel.PlcResponseCode_OK, response.GetResponseCode(layout.address))
			frame := receive(t, node)
			assert.Equal(t, uint32(0x200), frame.ID)
			assert.False(t, frame.Extended)
			assert.Equal(t, layout.data, frame.Data)
		})
	}
}

func TestLayoutsRead(t *testing.T) {
	connection, node := bench(t, "")
	for _, layout := range layouts {
		send(t, node, can.Frame{ID: 0x200, Data: layout.data})
		assert.Eventually(t, func() bool {
			response := read(t, connection, layout.address)
			return response.GetResponseCode(layout.address) == apiModel.PlcResponseCode_OK && response.GetValue(layout.address).GetString() == layout.text
		}, time.Second, 5*time.Millisecond, layout.address)
	}
}

func TestReadIsTheLastFrame(t *testing.T) {
	connection, node := bench(t, "&stale-after-ms=150")
	// The first read waits for the first frame.
	go func() {
		time.Sleep(50 * time.Millisecond)
		record, _ := can.Frame{ID: 0x18FEF100, Extended: true, Data: []byte{1, 2, 3, 4}}.Encode()
		_ = node.Write(context.Background(), record)
	}()
	response := read(t, connection, "0x18FEF100:BOOLEAN[2]", "0x18FEF100:UNSIGNED16", "0x18FEF100:RAW", "0x18FEF100/3:UNSIGNED16", "0x100:BYTE")
	assert.Equal(t, apiModel.PlcResponseCode_OK, response.GetResponseCode("0x18FEF100:BOOLEAN[2]"))
	list := response.GetValue("0x18FEF100:BOOLEAN[2]").GetList()
	require.Len(t, list, 2)
	assert.True(t, list[0].GetBool())
	assert.False(t, list[1].GetBool())
	assert.Equal(t, uint16(0x0302), response.GetValue("0x18FEF100:UNSIGNED16").GetUint16())
	assert.Equal(t, []byte{4}, response.GetValue("0x18FEF100:RAW").GetRaw())
	assert.Equal(t, apiModel.PlcResponseCode_INVALID_DATA, response.GetResponseCode("0x18FEF100/3:UNSIGNED16"))
	assert.Equal(t, apiModel.PlcResponseCode_REQUEST_TIMEOUT, response.GetResponseCode("0x100:BYTE"))

	// A standard frame with the same number is another frame, a remote or error frame has no data.
	send(t, node, can.Frame{ID: 0x100, Extended: true, Data: []byte{1}})
	send(t, node, can.Frame{ID: 0x100, Remote: true, RequestedLength: 1})
	time.Sleep(200 * time.Millisecond)
	started := time.Now()
	response = read(t, connection, "0x100/0:BYTE", "0x18FEF100/0:BYTE")
	assert.Less(t, time.Since(started), 100*time.Millisecond, "an identifier nobody sends must not hold the reader up")
	assert.Equal(t, apiModel.PlcResponseCode_REQUEST_TIMEOUT, response.GetResponseCode("0x100/0:BYTE"))
	assert.Equal(t, apiModel.PlcResponseCode_REQUEST_TIMEOUT, response.GetResponseCode("0x18FEF100/0:BYTE"), "older than stale-after-ms")
}

func TestWriteOneFramePerIdentifier(t *testing.T) {
	connection, node := bench(t, "")
	response := write(t, connection,
		value{"0x201/0:UNSIGNED16", uint16(0x0102)},
		value{"0x202/0:BYTE", uint8(9)},
		value{"0x201/2.0:BOOLEAN", true},
		value{"0x201/2.7:BOOLEAN", true},
		value{"0x201:RAW", spiValues.NewPlcRawByteArray([]byte{0xAA, 0xBB})},
	)
	for _, name := range response.GetTagNames() {
		assert.Equal(t, apiModel.PlcResponseCode_OK, response.GetResponseCode(name), name)
	}
	assert.Equal(t, can.Frame{ID: 0x201, Data: []byte{2, 1, 0x81, 0xAA, 0xBB}}, receive(t, node))
	assert.Equal(t, can.Frame{ID: 0x202, Data: []byte{9}}, receive(t, node))

	write(t, connection, value{"0x18FEF100/0:BYTE", uint8(1)})
	assert.Equal(t, can.Frame{ID: 0x18FEF100, Extended: true, Data: []byte{1}}, receive(t, node))
}

func TestWriteSendsNoHalfFrame(t *testing.T) {
	connection, node := bench(t, "")
	invalid, address, ok := apiModel.PlcResponseCode_INVALID_DATA, apiModel.PlcResponseCode_INVALID_ADDRESS, apiModel.PlcResponseCode_OK
	for name, test := range map[string]struct {
		values []value
		codes  []apiModel.PlcResponseCode
	}{
		"value too large":  {[]value{{"0x201/0:UNSIGNED16{bits: 4}", uint16(16)}, {"0x201/2:BYTE", uint8(1)}}, []apiModel.PlcResponseCode{invalid, invalid}},
		"value too small":  {[]value{{"0x201/0:INTEGER16{bits: 4}", int16(-9)}}, []apiModel.PlcResponseCode{invalid}},
		"overlap":          {[]value{{"0x201/0:UNSIGNED16", uint16(1)}, {"0x201/1:BYTE", uint8(1)}}, []apiModel.PlcResponseCode{invalid, address}},
		"lengths disagree": {[]value{{"0x201/0:BYTE{length: 2}", uint8(1)}, {"0x201/1:BYTE{length: 3}", uint8(1)}}, []apiModel.PlcResponseCode{invalid, invalid}},
		"past the length":  {[]value{{"0x201/0:BYTE{length: 2}", uint8(1)}, {"0x201/2:BYTE", uint8(1)}}, []apiModel.PlcResponseCode{invalid, invalid}},
		"no room left":     {[]value{{"0x201/7:BYTE", uint8(1)}, {"0x201:BYTE", uint8(1)}}, []apiModel.PlcResponseCode{invalid, address}},
	} {
		t.Run(name, func(t *testing.T) {
			response := write(t, connection, append(test.values, value{"0x300/0:BYTE", uint8(1)})...)
			for i, v := range test.values {
				assert.Equal(t, test.codes[i], response.GetResponseCode(v.address), v.address)
			}
			// The other identifier is not held back.
			assert.Equal(t, ok, response.GetResponseCode("0x300/0:BYTE"))
			assert.Equal(t, can.Frame{ID: 0x300, Data: []byte{1}}, receive(t, node))
			quiet(t, node)
		})
	}
}

func TestSubscribe(t *testing.T) {
	connection, node := bench(t, "")
	events := make(chan apiModel.PlcSubscriptionEvent, 20)
	request, err := connection.SubscriptionRequestBuilder().
		AddEventTagAddress("every", "0x301/0:BYTE").
		AddChangeOfStateTagAddress("changed", "0x302/0:RAW").
		AddCyclicTagAddress("cyclic", "0x301/0:BYTE", time.Second).
		AddPreRegisteredConsumer("every", func(event apiModel.PlcSubscriptionEvent) { events <- event }).
		AddPreRegisteredConsumer("changed", func(event apiModel.PlcSubscriptionEvent) { events <- event }).
		Build()
	require.NoError(t, err)
	result := <-request.Execute(t.Context())
	require.NoError(t, result.GetErr())
	assert.Equal(t, apiModel.PlcResponseCode_UNSUPPORTED, result.GetResponse().GetResponseCode("cyclic"))

	send(t, node, can.Frame{ID: 0x301, Data: []byte{5}})
	send(t, node, can.Frame{ID: 0x301, Data: []byte{5}})
	send(t, node, can.Frame{ID: 0x302, Data: []byte{1, 2}})
	send(t, node, can.Frame{ID: 0x302, Data: []byte{1, 2}})
	send(t, node, can.Frame{ID: 0x302, Data: []byte{1, 3}})
	send(t, node, can.Frame{ID: 0x301, Data: nil})

	next := func(name string) apiModel.PlcSubscriptionEvent {
		select {
		case event := <-events:
			require.Equal(t, []string{name}, event.GetTagNames())
			return event
		case <-time.After(time.Second):
			require.Fail(t, "no event")
			return nil
		}
	}
	assert.Equal(t, uint8(5), next("every").GetValue("every").GetUint8())
	assert.Equal(t, uint8(5), next("every").GetValue("every").GetUint8())
	assert.Equal(t, []byte{1, 2}, next("changed").GetValue("changed").GetRaw())
	assert.Equal(t, []byte{1, 3}, next("changed").GetValue("changed").GetRaw())
	assert.Equal(t, apiModel.PlcResponseCode_INVALID_DATA, next("every").GetResponseCode("every"))
}

func TestOptions(t *testing.T) {
	manager := plc4go.NewPlcDriverManager()
	defer func() { _ = manager.Close() }()
	drivers.RegisterGenericCanDriver(manager)
	for _, query := range []string{"request-timeout-ms=0", "request-timeout-ms=x", "stale-after-ms=-1", "node-id=x"} {
		_, err := manager.GetConnection(t.Context(), "genericcan:virtualcan://options?"+query)
		assert.Error(t, err, query)
	}
	assert.Equal(t, "genericcan", drivers.RegisterGenericCanDriver(manager).GetProtocolCode())
}
