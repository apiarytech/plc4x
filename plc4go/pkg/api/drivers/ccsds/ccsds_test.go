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

package ccsds_test

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apiarytech/waggle/pus"
	"github.com/apiarytech/waggle/pussim"

	plc4go "github.com/apache/plc4x/plc4go/pkg/api"
	"github.com/apache/plc4x/plc4go/pkg/api/drivers/ccsds"
	apiModel "github.com/apache/plc4x/plc4go/pkg/api/model"
	apiValues "github.com/apache/plc4x/plc4go/pkg/api/values"
)

// spacecraft is waggle's simulator with one parameter of each kind the tests need.
func spacecraft() *pussim.Spacecraft {
	return &pussim.Spacecraft{
		Mission: pus.DefaultMission,
		APID:    100,
		Params: []*pussim.Param{
			{ID: 1, Name: "Temperature", Value: pus.FloatValue(pus.Float32, 21.5)},
			{ID: 2, Name: "Setpoint", Value: pus.FloatValue(pus.Float32, 20), Writable: true},
			{ID: 3, Name: "Mode", Value: pus.UintValue(pus.Uint8, 1), Writable: true},
			{ID: 4, Name: "Heater", Value: pus.BoolValue(false), Writable: true},
			{ID: 5, Name: "Count", Value: pus.IntValue(pus.Int32, -7), Writable: true},
			{ID: 6, Name: "Energy", Value: pus.FloatValue(pus.Float64, 1e9), Writable: true},
		},
	}
}

func serveTCP(t *testing.T, s *pussim.Spacecraft) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = s.ServeListener(ctx, l) }()
	t.Cleanup(func() { cancel(); _ = l.Close(); <-done })
	return l.Addr().String()
}

func serveUDP(t *testing.T, s *pussim.Spacecraft) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = s.ServePackets(ctx, pc) }()
	t.Cleanup(func() { cancel(); _ = pc.Close(); <-done })
	return pc.LocalAddr().String()
}

func connect(t *testing.T, url string) (plc4go.PlcConnection, error) {
	t.Helper()
	dm := plc4go.NewPlcDriverManager()
	t.Cleanup(func() { _ = dm.Close() })
	ccsds.Register(dm)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := dm.GetConnection(ctx, url)
	if err == nil {
		t.Cleanup(func() { _ = conn.Close() })
	}
	return conn, err
}

func read(t *testing.T, conn plc4go.PlcConnection, addresses ...string) apiModel.PlcReadResponse {
	t.Helper()
	b := conn.ReadRequestBuilder()
	for _, a := range addresses {
		b.AddTagAddress(a, a)
	}
	req, err := b.Build()
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res := <-req.Execute(ctx)
	require.NoError(t, res.GetErr())
	return res.GetResponse()
}

func write(t *testing.T, conn plc4go.PlcConnection, address string, value any) apiModel.PlcResponseCode {
	t.Helper()
	req, err := conn.WriteRequestBuilder().AddTagAddress("tag", address, value).Build()
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res := <-req.Execute(ctx)
	require.NoError(t, res.GetErr())
	return res.GetResponse().GetResponseCode("tag")
}

func TestReadWrite(t *testing.T) {
	for _, transport := range []string{"tcp", "udp"} {
		t.Run(transport, func(t *testing.T) {
			s := spacecraft()
			address := serveTCP
			if transport == "udp" {
				address = serveUDP
			}
			conn, err := connect(t, fmt.Sprintf("ccsds:%s://%s?apid=100&source-id=7", transport, address(t, s)))
			require.NoError(t, err)

			// Every parameter in one TC[20,1], each of its own type.
			r := read(t, conn, "PARAM:1:REAL", "param:2:real", "PARAM:3:USINT", "PARAM:4:BOOL", "PARAM:5:DINT", "PARAM:0x6:LREAL", "ALIVE")
			for _, name := range r.GetTagNames() {
				assert.Equal(t, apiModel.PlcResponseCode_OK, r.GetResponseCode(name), name)
			}
			assert.Equal(t, float32(21.5), r.GetValue("PARAM:1:REAL").GetFloat32())
			assert.Equal(t, float32(20), r.GetValue("param:2:real").GetFloat32())
			assert.Equal(t, uint8(1), r.GetValue("PARAM:3:USINT").GetUint8())
			assert.False(t, r.GetValue("PARAM:4:BOOL").GetBool())
			assert.Equal(t, int32(-7), r.GetValue("PARAM:5:DINT").GetInt32())
			assert.Equal(t, 1e9, r.GetValue("PARAM:0x6:LREAL").GetFloat64())
			assert.True(t, r.GetValue("ALIVE").GetBool())
			assert.Equal(t, apiValues.REAL, r.GetValue("PARAM:1:REAL").GetPlcValueType())

			// Writes, read back.
			assert.Equal(t, apiModel.PlcResponseCode_OK, write(t, conn, "PARAM:2:REAL", float32(18.25)))
			assert.Equal(t, apiModel.PlcResponseCode_OK, write(t, conn, "PARAM:4:BOOL", true))
			assert.Equal(t, apiModel.PlcResponseCode_OK, write(t, conn, "PARAM:5:DINT", int32(-123456)))
			r = read(t, conn, "PARAM:2:REAL", "PARAM:4:BOOL", "PARAM:5:DINT")
			assert.Equal(t, float32(18.25), r.GetValue("PARAM:2:REAL").GetFloat32())
			assert.True(t, r.GetValue("PARAM:4:BOOL").GetBool())
			assert.Equal(t, int32(-123456), r.GetValue("PARAM:5:DINT").GetInt32())
			sets := s.Sets()
			require.Len(t, sets, 3)
			assert.Equal(t, uint32(2), sets[0].ID)

			// Refusals.
			assert.Equal(t, apiModel.PlcResponseCode_ACCESS_DENIED, write(t, conn, "PARAM:1:REAL", float32(0)))
			assert.Equal(t, apiModel.PlcResponseCode_NOT_FOUND, write(t, conn, "PARAM:99:REAL", float32(0)))
			assert.Equal(t, apiModel.PlcResponseCode_UNSUPPORTED, write(t, conn, "ALIVE", true))

			// One unknown parameter fails the batch; the others are then read on their own.
			r = read(t, conn, "PARAM:1:REAL", "PARAM:99:UINT", "PARAM:3:USINT")
			assert.Equal(t, apiModel.PlcResponseCode_OK, r.GetResponseCode("PARAM:1:REAL"))
			assert.Equal(t, apiModel.PlcResponseCode_NOT_FOUND, r.GetResponseCode("PARAM:99:UINT"))
			assert.Equal(t, apiModel.PlcResponseCode_OK, r.GetResponseCode("PARAM:3:USINT"))
			assert.Equal(t, uint8(1), r.GetValue("PARAM:3:USINT").GetUint8())

			// One parameter asked for as two types cannot share a report, so each is read on its
			// own; a type of the wrong size does not decode.
			r = read(t, conn, "PARAM:3:USINT", "PARAM:3:SINT", "PARAM:3:UDINT")
			assert.Equal(t, apiModel.PlcResponseCode_OK, r.GetResponseCode("PARAM:3:USINT"))
			assert.Equal(t, apiModel.PlcResponseCode_OK, r.GetResponseCode("PARAM:3:SINT"))
			assert.Equal(t, int8(1), r.GetValue("PARAM:3:SINT").GetInt8())
			assert.NotEqual(t, apiModel.PlcResponseCode_OK, r.GetResponseCode("PARAM:3:UDINT"))

			require.NoError(t, conn.Ping(context.Background()))
		})
	}
}

func TestWrongAPID(t *testing.T) {
	addr := serveTCP(t, spacecraft())
	_, err := connect(t, "ccsds:tcp://"+addr+"?apid=101&request-timeout-ms=300")
	require.Error(t, err)

	conn, err := connect(t, "ccsds:tcp://"+addr+"?apid=101&request-timeout-ms=300&test-on-connect=false")
	require.NoError(t, err)
	r := read(t, conn, "ALIVE", "PARAM:1:REAL")
	// The simulator refuses telecommands for another application process with TM[1,2]; it is
	// not a silent spacecraft.
	assert.NotEqual(t, apiModel.PlcResponseCode_OK, r.GetResponseCode("PARAM:1:REAL"))
}

func TestSilentSpacecraft(t *testing.T) {
	// A listener that accepts and never answers.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	_, err = connect(t, "ccsds:tcp://"+l.Addr().String()+"?apid=100&request-timeout-ms=200")
	require.Error(t, err)

	conn, err := connect(t, "ccsds:tcp://"+l.Addr().String()+"?apid=100&request-timeout-ms=200&test-on-connect=false")
	require.NoError(t, err)
	r := read(t, conn, "ALIVE", "PARAM:1:REAL")
	assert.Equal(t, apiModel.PlcResponseCode_OK, r.GetResponseCode("ALIVE"))
	assert.False(t, r.GetValue("ALIVE").GetBool())
	assert.Equal(t, apiModel.PlcResponseCode_REQUEST_TIMEOUT, r.GetResponseCode("PARAM:1:REAL"))
}

func TestOptions(t *testing.T) {
	addr := serveTCP(t, spacecraft())
	for _, bad := range []string{"", "?apid=2047", "?apid=100&param-id-size=3", "?apid=100&time=cuc5.0", "?apid=100&crc=maybe"} {
		_, err := connect(t, "ccsds:tcp://"+addr+bad)
		assert.Error(t, err, bad)
	}
}
