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

package canopen

// Runs the server under CANopen masters written independently of plc4x, on a SocketCAN interface
// (CANOPEN_TEST_INTERFACE). tools/canopen-peer runs these tests on a virtual CAN bus in Docker.

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apache/plc4x/plc4go/spi/transports/socketcan"
)

const peerTestNode = "5"

// serveOnInterface runs the test device on the SocketCAN interface.
func serveOnInterface(t *testing.T) (iface string, source *values, server *Server) {
	t.Helper()
	iface = os.Getenv("CANOPEN_TEST_INTERFACE")
	if iface == "" {
		t.Skip("set CANOPEN_TEST_INTERFACE to a SocketCAN interface")
	}
	source = &values{from: map[string]string{}, values: map[string]any{
		"level": 1000, "pump": true, "alarm": false, "setpoint": 1.5, "start": false, "mode": 0,
		"text": "a longer text", "big": int64(-2),
	}}
	config := testConfig()
	config.Source = source
	config.OnError = func(err error) { t.Log(err) }
	server, err := New(config)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, socketcan.NewTransportInstance(iface, socketcan.NewTransport())) }()
	t.Cleanup(func() {
		cancel()
		assert.NoError(t, <-done)
	})
	time.Sleep(200 * time.Millisecond)
	return iface, source, server
}

// TestPeerPythonMaster is the python canopen library as the master, which reads the EDS.
func TestPeerPythonMaster(t *testing.T) {
	python := os.Getenv("CANOPEN_TEST_PYTHON_MASTER")
	if python == "" {
		t.Skip("set CANOPEN_TEST_PYTHON_MASTER to a python with the canopen library")
	}
	iface, source, server := serveOnInterface(t)
	eds := filepath.Join(t.TempDir(), "device.eds")
	require.NoError(t, os.WriteFile(eds, []byte(server.EDS(time.Now())), 0o600))
	output, err := exec.CommandContext(t.Context(), python, "../../../tools/canopen-peer/python_master.py", iface, peerTestNode, eds).CombinedOutput()
	t.Log(string(output))
	require.NoError(t, err)
	assert.Equal(t, float32(12.5), source.get("setpoint"))
	assert.Equal(t, true, source.get("start"))
	assert.Equal(t, int8(-3), source.get("mode"))
}

// TestPeerCANopenNodeMaster is CANopenNode as the master, by the CiA 309-3 commands its Linux
// device takes on standard input and answers there.
func TestPeerCANopenNodeMaster(t *testing.T) {
	canopend := os.Getenv("CANOPEN_TEST_CANOPEND")
	if canopend == "" {
		t.Skip("set CANOPEN_TEST_CANOPEND to CANopenLinux's canopend")
	}
	iface, source, _ := serveOnInterface(t)

	directory := t.TempDir()
	for _, name := range []string{"od_comm.persist", "mainline.persist"} {
		require.NoError(t, os.WriteFile(filepath.Join(directory, name), []byte("-\n"), 0o600))
	}
	command := exec.CommandContext(t.Context(), canopend, iface, "-i", "1", "-c", "stdio")
	command.Dir = directory
	// canopend writes its answers to its standard input, as if it were a terminal: give it a
	// socket, which goes both ways, not a pipe.
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	require.NoError(t, syscall.SetNonblock(pair[0], true))
	ours, theirs := os.NewFile(uintptr(pair[0]), "gateway"), os.NewFile(uintptr(pair[1]), "canopend")
	defer func() { _ = ours.Close() }()
	output := &lockedBuffer{}
	command.Stdin, command.Stdout, command.Stderr = theirs, output, output
	err = command.Start()
	_ = theirs.Close()
	require.NoError(t, err)
	go func() { _, _ = io.Copy(output, ours) }()
	defer func() {
		_ = command.Process.Kill()
		_ = command.Wait()
		t.Log(output.String())
	}()
	time.Sleep(time.Second)

	for _, exchange := range []struct{ command, answer string }{
		{"[1] 5 read 0x1008 0 vs", `[1] "drone field unit"`},
		{"[2] 5 read 0x2000 1 u16", "[2] 1000"},
		{"[3] 5 write 0x2001 0 r32 7.5", "[3] OK"},
		{"[4] 5 read 0x2001 0 r32", "[4] 7.5"},
		{"[5] 5 read 0x2004 0 i64", "[5] -2"},
		{"[6] 5 write 0x2000 1 u16 1", "[6] ERROR:0x06010002"},
		{"[7] 5 write 0x1017 0 u16 100", "[7] OK"},
		{"[8] 5 start", "[8] OK"},
	} {
		_, err := io.WriteString(ours, exchange.command+"\n")
		require.NoError(t, err)
		// Not require: one run shows every wrong answer.
		assert.Eventually(t, func() bool { return strings.Contains(output.String(), exchange.answer) }, 3*time.Second, 10*time.Millisecond, "%s: want %s", exchange.command, exchange.answer)
	}
	assert.Equal(t, float32(7.5), source.get("setpoint"))
}

type lockedBuffer struct {
	mutex sync.Mutex
	text  strings.Builder
}

func (b *lockedBuffer) Write(data []byte) (int, error) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return b.text.Write(data)
}

func (b *lockedBuffer) String() string {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return b.text.String()
}
