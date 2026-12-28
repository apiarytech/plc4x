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

// Runs the driver against can-utils on a SocketCAN interface (CANOPEN_TEST_INTERFACE), which
// tools/canopen-peer sets up in Docker.

import (
	"bufio"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	plc4go "github.com/apache/plc4x/plc4go/pkg/api"
	"github.com/apache/plc4x/plc4go/pkg/api/drivers"
	apiModel "github.com/apache/plc4x/plc4go/pkg/api/model"
	spiValues "github.com/apache/plc4x/plc4go/spi/values"
)

func TestPeerCanUtils(t *testing.T) {
	iface := os.Getenv("CANOPEN_TEST_INTERFACE")
	if iface == "" {
		t.Skip("set CANOPEN_TEST_INTERFACE to a SocketCAN interface")
	}
	manager := plc4go.NewPlcDriverManager()
	defer func() { _ = manager.Close() }()
	drivers.RegisterGenericCanDriver(manager)
	connection, err := manager.GetConnection(t.Context(), "genericcan:socketcan://"+iface)
	require.NoError(t, err)
	defer func() { _ = connection.Close() }()

	for _, frame := range []string{"333#3412.05", "18FEF100#FFFFFFFFFFFF1234", "00000333#01"} {
		output, err := exec.CommandContext(t.Context(), "cansend", iface, frame).CombinedOutput()
		require.NoError(t, err, string(output))
	}
	response := read(t, connection, "0x333/0:UNSIGNED16", "0x333/2.2:BOOLEAN", "0x18FEF100/6:UNSIGNED16{byte-order: BIG_ENDIAN}", "0x00000333:RAW")
	for _, name := range response.GetTagNames() {
		require.Equal(t, apiModel.PlcResponseCode_OK, response.GetResponseCode(name), name)
	}
	assert.EqualValues(t, 0x1234, response.GetValue("0x333/0:UNSIGNED16").GetUint16())
	assert.True(t, response.GetValue("0x333/2.2:BOOLEAN").GetBool())
	assert.EqualValues(t, 0x1234, response.GetValue("0x18FEF100/6:UNSIGNED16{byte-order: BIG_ENDIAN}").GetUint16())
	assert.Equal(t, []byte{1}, response.GetValue("0x00000333:RAW").GetRaw())

	dump := exec.CommandContext(t.Context(), "candump", "-L", "-n", "2", iface+",334:7FF,18FEF200:1FFFFFFF")
	output, err := dump.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, dump.Start())
	time.Sleep(300 * time.Millisecond)
	write(t, connection,
		value{"0x334/0:UNSIGNED16", uint16(0xABCD)}, value{"0x334/3.7:BOOLEAN{length: 6}", true},
		value{"0x18FEF200:RAW", spiValues.NewPlcRawByteArray([]byte{1, 2, 3})})
	lines := bufio.NewScanner(output)
	for _, want := range []string{" 334#CDAB00800000", " 18FEF200#010203"} {
		require.True(t, lines.Scan())
		assert.Contains(t, lines.Text(), iface+want)
	}
	require.NoError(t, dump.Wait())
}
