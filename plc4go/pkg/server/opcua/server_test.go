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


package opcua_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	plc4go "github.com/apache/plc4x/plc4go/pkg/api"
	"github.com/apache/plc4x/plc4go/pkg/api/drivers"
	apiModel "github.com/apache/plc4x/plc4go/pkg/api/model"
	apiValues "github.com/apache/plc4x/plc4go/pkg/api/values"
	"github.com/apache/plc4x/plc4go/pkg/server/opcua"
	spiValues "github.com/apache/plc4x/plc4go/spi/values"
)

// memSource is a Source in memory.
type memSource struct {
	mu     sync.Mutex
	values map[string]any
	writes []string
}

func (m *memSource) Read(tag string) (opcua.Value, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.values[tag]
	return opcua.Value{Value: v, Quality: opcua.QualityGood, Time: time.Now()}, ok
}

func (m *memSource) Write(tag, from string, value any) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.values[tag] = value
	m.writes = append(m.writes, fmt.Sprintf("%s=%v by %s", tag, value, from))
	return nil
}

func (m *memSource) set(tag string, v any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.values[tag] = v
}

func (m *memSource) get(tag string) any {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.values[tag]
}

// start runs a server on a loopback port: its address and PKI directory.
func start(t *testing.T, src *memSource, users string) (string, string) {
	t.Helper()
	pki := t.TempDir()
	srv, err := opcua.New(opcua.Config{
		Name: "test",
		Variables: []opcua.Variable{
			{Tag: "Level"},
			{Tag: "Count", Writable: true},
			{Tag: "Run", NodeID: "Pump.Run", Writable: true},
			{Tag: "Name", NodeID: "ns=1;i=7"},
		},
		Source:    src,
		PKIDir:    pki,
		UsersFile: users,
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	for srv.Certificate() == nil { // Serve makes the certificate first
		time.Sleep(10 * time.Millisecond)
	}
	return ln.Addr().String(), pki
}

func newSource() *memSource {
	return &memSource{values: map[string]any{"Level": float32(12.5), "Count": int16(3), "Run": false, "Name": "pump 1"}}
}

func connect(t *testing.T, url string) (plc4go.PlcConnection, error) {
	t.Helper()
	dm := plc4go.NewPlcDriverManager()
	t.Cleanup(func() { _ = dm.Close() })
	drivers.RegisterOpcuaDriver(dm)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := dm.GetConnection(ctx, url)
	if err == nil {
		t.Cleanup(func() { _ = conn.Close() })
	}
	return conn, err
}

func read(t *testing.T, conn plc4go.PlcConnection, addresses ...string) map[string]apiModel.PlcResponseCode {
	t.Helper()
	b := conn.ReadRequestBuilder()
	for _, a := range addresses {
		b.AddTagAddress(a, a)
	}
	req, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res := <-req.Execute(ctx)
	if res.GetErr() != nil {
		t.Fatal(res.GetErr())
	}
	codes := map[string]apiModel.PlcResponseCode{}
	for _, a := range addresses {
		codes[a] = res.GetResponse().GetResponseCode(a)
		t.Logf("read %s: %s %v", a, codes[a], res.GetResponse().GetValue(a))
	}
	return codes
}

func readValue(t *testing.T, conn plc4go.PlcConnection, address string) string {
	t.Helper()
	req, err := conn.ReadRequestBuilder().AddTagAddress("x", address).Build()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res := <-req.Execute(ctx)
	if res.GetErr() != nil {
		t.Fatal(res.GetErr())
	}
	if code := res.GetResponse().GetResponseCode("x"); code != apiModel.PlcResponseCode_OK {
		t.Fatalf("read %s: %s", address, code)
	}
	return plain(res.GetResponse().GetValue("x"))
}

// plain is a value as text: the driver hands each value as a list, of one
// element for a scalar.
func plain(v apiValues.PlcValue) string {
	if v != nil && v.IsList() && len(v.GetList()) == 1 {
		v = v.GetList()[0]
	}
	if v == nil {
		return "<nil>"
	}
	return v.GetString()
}

func write(t *testing.T, conn plc4go.PlcConnection, address string, v any) apiModel.PlcResponseCode {
	t.Helper()
	req, err := conn.WriteRequestBuilder().AddTagAddress("x", address, v).Build()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res := <-req.Execute(ctx)
	if res.GetErr() != nil {
		t.Fatal(res.GetErr())
	}
	return res.GetResponse().GetResponseCode("x")
}

func TestNoneAnonymousReadsAndSubscribes(t *testing.T) {
	src := newSource()
	addr, _ := start(t, src, "")
	conn, err := connect(t, "opcua:tcp://"+addr+"?discovery=false")
	if err != nil {
		t.Fatal(err)
	}
	if got := readValue(t, conn, "ns=1;s=Level"); !strings.HasPrefix(got, "12.5") {
		t.Errorf("Level = %s, want 12.5", got)
	}
	if got := readValue(t, conn, "ns=1;s=Pump.Run"); got != "false" {
		t.Errorf("Pump.Run = %s", got)
	}
	if got := readValue(t, conn, "ns=1;i=7"); !strings.Contains(got, "pump 1") {
		t.Errorf("Name = %s", got)
	}
	if code := read(t, conn, "ns=1;s=Missing")["ns=1;s=Missing"]; code == apiModel.PlcResponseCode_OK {
		t.Errorf("a missing node reads %s", code)
	}
	// Anonymous clients read only, by default.
	if code := write(t, conn, "ns=1;s=Count;INT", spiValues.NewPlcINT(9)); code == apiModel.PlcResponseCode_OK {
		t.Errorf("an anonymous write was accepted")
	}
	if src.get("Count") != int16(3) {
		t.Errorf("Count = %v", src.get("Count"))
	}

	events := make(chan string, 16)
	b := conn.SubscriptionRequestBuilder()
	b.AddChangeOfStateTagAddress("lvl", "ns=1;s=Level")
	b.AddPreRegisteredConsumer("lvl", func(e apiModel.PlcSubscriptionEvent) {
		events <- plain(e.GetValue("lvl"))
	})
	req, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if res := <-req.Execute(ctx); res.GetErr() != nil {
		t.Fatal(res.GetErr())
	} else if code := res.GetResponse().GetResponseCode("lvl"); code != apiModel.PlcResponseCode_OK {
		t.Fatalf("subscribe: %s", code)
	}
	wait := func(want string) {
		t.Helper()
		deadline := time.After(10 * time.Second)
		for {
			select {
			case got := <-events:
				t.Logf("event %s", got)
				if strings.HasPrefix(got, want) {
					return
				}
			case <-deadline:
				t.Fatalf("no event %s", want)
			}
		}
	}
	wait("12.5")
	src.set("Level", float32(40.25))
	wait("40.25")
}

func TestSignAndEncryptUserWrites(t *testing.T) {
	src := newSource()
	users := filepath.Join(t.TempDir(), "users")
	hash, err := opcua.HashPassword("secret pw")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(users, []byte("# users\nop:"+hash+"\nviewer:"+hash+":read\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	addr, pki := start(t, src, users)
	certs := t.TempDir()
	url := func(user string) string {
		return "opcua:tcp://" + addr + "?discovery=false&security-policy=Basic256Sha256&message-security=SIGN_ENCRYPT" +
			"&cert-directory=" + filepath.ToSlash(certs) + "&server-certificate-file=" + filepath.ToSlash(filepath.Join(pki, "own", "cert.der")) +
			"&username=" + user + "&password=secret%20pw"
	}

	// An untrusted client is refused and its certificate kept.
	if _, err := connect(t, url("op")); err == nil {
		t.Fatal("an untrusted client connected")
	}
	rejected, _ := os.ReadDir(filepath.Join(pki, "rejected"))
	if len(rejected) != 1 {
		t.Fatalf("%d rejected certificates, want 1", len(rejected))
	}
	clientPEM, err := os.ReadFile(filepath.Join(certs, "plc4go-opcua-client.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pki, "trusted", "client.pem"), clientPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	conn, err := connect(t, url("op"))
	if err != nil {
		t.Fatal(err)
	}
	if got := readValue(t, conn, "ns=1;s=Level"); !strings.HasPrefix(got, "12.5") {
		t.Errorf("Level = %s", got)
	}
	if code := write(t, conn, "ns=1;s=Count;INT", spiValues.NewPlcINT(9)); code != apiModel.PlcResponseCode_OK {
		t.Errorf("write Count: %s", code)
	}
	if code := write(t, conn, "ns=1;s=Pump.Run;BOOL", spiValues.NewPlcBOOL(true)); code != apiModel.PlcResponseCode_OK {
		t.Errorf("write Run: %s", code)
	}
	if code := write(t, conn, "ns=1;s=Level;REAL", spiValues.NewPlcREAL(1)); code == apiModel.PlcResponseCode_OK {
		t.Errorf("a read-only variable was written")
	}
	if src.get("Count") != int16(9) || src.get("Run") != true {
		t.Errorf("Count %v, Run %v", src.get("Count"), src.get("Run"))
	}
	t.Log(src.writes)

	viewer, err := connect(t, url("viewer"))
	if err != nil {
		t.Fatal(err)
	}
	if code := write(t, viewer, "ns=1;s=Count;INT", spiValues.NewPlcINT(1)); code == apiModel.PlcResponseCode_OK {
		t.Errorf("a read-only user wrote")
	}

	if _, err := connect(t, strings.Replace(url("op"), "secret%20pw", "wrong", 1)); err == nil {
		t.Errorf("a wrong password connected")
	}
}
