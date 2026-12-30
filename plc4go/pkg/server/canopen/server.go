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

// Package canopen is a CANopen device (CiA 301): it puts a set of variables, read from and written
// to a Source, in an object dictionary and serves it on a CAN bus.
//
// A master reads and writes the objects with SDO transfers (expedited and segmented) and exchanges
// them in four transmit and four receive PDOs, whose contents, identifiers and timing it may
// configure. The server follows the master's NMT commands, produces a heartbeat or answers node
// guarding, watches the heartbeats of other nodes, and reports errors with emergency messages. EDS
// writes the electronic data sheet a master's configuration tool asks for.
//
// Not there: SDO block transfers (refused, a master then uses segments), the LSS services, SYNC and
// TIME production, storing parameters (0x1010), 29 bit identifiers, and PDOs on remote request.
package canopen

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/apache/plc4x/plc4go/spi/errors"
	"github.com/apache/plc4x/plc4go/spi/transports"
	"github.com/apache/plc4x/plc4go/spi/transports/can"
)

// State is the NMT state of the node.
type State uint8

const (
	Initialising   State = 0
	Stopped        State = 4
	Operational    State = 5
	PreOperational State = 127
)

func (s State) String() string {
	switch s {
	case Initialising:
		return "initialising"
	case Stopped:
		return "stopped"
	case Operational:
		return "operational"
	case PreOperational:
		return "pre-operational"
	}
	return fmt.Sprintf("State(%d)", uint8(s))
}

// Source holds the values of the objects. The server calls it from one goroutine and waits for it,
// so it must answer at once.
type Source interface {
	// Read is the value of a tag: a bool, an integer or float type, a string or a []byte; ok is
	// false when there is none.
	Read(tag string) (value any, ok bool)
	// Write takes a value the master wrote: a bool, the smallest intN or uintN that holds the
	// object's type, a float32, float64, string or []byte. from says which way it came: "SDO",
	// or "RPDO 1".
	Write(tag, from string, value any) error
}

// Object is one variable in the object dictionary.
type Object struct {
	// Tag is the variable's name in the Source.
	Tag string
	// Name is what the EDS calls it, Tag when empty.
	Name string
	// Index is in 0x2000..0xBFFF. An object is alone at sub-index 0, or shares its index with
	// others at sub-indexes from 1.
	Index uint16
	Sub   uint8
	Type  Type
	// Writable lets the master write the object.
	Writable bool
	// TPDO is the transmit PDO (1..4) that sends the object until the master maps it otherwise, 0
	// for none. Objects share a PDO in the order they are configured, the BOOLEANs after the others.
	TPDO int
	// RPDO is the receive PDO (1..4) that writes the object, 0 for none.
	RPDO int
}

// Config configures a server.
type Config struct {
	// NodeID is the node's address on the bus, 1..127.
	NodeID uint8
	// Name is the device name (0x1008).
	Name string
	// Vendor, Product, Revision and Serial are the identity (0x1018). Vendor is a number CiA gives a
	// manufacturer; 0 is for a device without one.
	Vendor, Product, Revision, Serial uint32
	Objects                           []Object
	Source                            Source
	// AutoStart makes the node operational by itself. Without it, it waits for the master's start
	// command, as CiA 301 has it.
	AutoStart bool
	// Heartbeat is the heartbeat producer time (0x1017) until the master sets another, 0 for none.
	Heartbeat time.Duration
	// EventTimer is how often a transmit PDO is sent when nothing changes, until the master sets
	// another time, 0 for only on a change.
	EventTimer time.Duration
	// InhibitTime is the least time between two of the same transmit PDO until the master sets
	// another, 0 for none.
	InhibitTime time.Duration
	// Scan is how often the values of the transmit PDOs are compared, 10 ms by default.
	Scan time.Duration

	// OnError gets the errors that don't stop the server.
	OnError func(error)
	// OnState gets the NMT state when it changes.
	OnState func(State)
	// OnRead and OnWrite are told of each value the master read by SDO or wrote.
	OnRead  func(tag string)
	OnWrite func(tag, from string, value any)
}

const (
	defaultScan = 10 * time.Millisecond
	// writeTimeout bounds one frame. A bus without another node acknowledges nothing, and the
	// server must stay responsive meanwhile.
	writeTimeout = 20 * time.Millisecond
	// sdoTimeout is how long a transfer waits for the client's next segment.
	sdoTimeout = 3 * time.Second
	// errorRepeat is how often the same error is reported again.
	errorRepeat = 10 * time.Second
	readTimeout = 200 * time.Millisecond
)

// Server is a CANopen device.
type Server struct {
	cfg  Config
	dict dictionary

	tpdos [pdoCount]*transmitPDO
	rpdos [pdoCount]*receivePDO

	instance transports.TransportInstance
	state    State
	transfer *sdoTransfer

	heartbeatDue time.Time
	guardToggle  uint8
	guardedAt    time.Time // zero until the master guards
	consumers    [heartbeatConsumers]heartbeatConsumer
	// active are the errors reported and not gone, by emergency code.
	active map[uint16]bool

	lastError   string
	lastErrorAt time.Time
}

// New checks a configuration and builds the object dictionary.
func New(cfg Config) (*Server, error) {
	if cfg.NodeID < 1 || cfg.NodeID > 127 {
		return nil, errors.Errorf("CANopen node id %d is not in 1..127", cfg.NodeID)
	}
	if cfg.Source == nil {
		return nil, errors.New("a CANopen server needs a source")
	}
	for name, limit := range map[string]struct{ value, unit time.Duration }{
		"heartbeat":    {cfg.Heartbeat, time.Millisecond},
		"event timer":  {cfg.EventTimer, time.Millisecond},
		"inhibit time": {cfg.InhibitTime, 100 * time.Microsecond},
	} {
		if limit.value < 0 || limit.value > 0xFFFF*limit.unit || (limit.value != 0 && limit.value < limit.unit) {
			return nil, errors.Errorf("%s %s is not in %s..%s", name, limit.value, limit.unit, 0xFFFF*limit.unit)
		}
	}
	if cfg.Scan <= 0 {
		cfg.Scan = defaultScan
	}
	s := &Server{cfg: cfg, active: map[uint16]bool{}}
	s.dict = dictionary{entries: map[address]*entry{}, indexes: map[uint16]indexInfo{}}
	transmit, receive, err := s.dict.addObjects(cfg.Objects)
	if err != nil {
		return nil, err
	}
	s.addCommunicationObjects()
	s.addPDOs(transmit, receive)
	return s, nil
}

// addCommunicationObjects adds the entries of the communication profile, but the PDOs.
func (s *Server) addCommunicationObjects() {
	d, node := &s.dict, uint64(s.cfg.NodeID)
	d.single(0x1000, "Device type", UNSIGNED32, false, 0)
	d.single(0x1001, "Error register", UNSIGNED8, false, 0)

	d.indexes[0x1003] = indexInfo{"Pre-defined error field", objectArray}
	count := d.number(0x1003, 0, "Number of errors", UNSIGNED8, true, 0)
	count.check = func(value uint64) AbortCode {
		if value != 0 {
			return abortValue
		}
		return noAbort
	}
	for i := range uint8(errorHistory) {
		d.number(0x1003, i+1, "Standard error field", UNSIGNED32, false, 0)
	}

	d.single(0x1005, "COB-ID SYNC message", UNSIGNED32, true, 0x80).check = func(value uint64) AbortCode {
		// Bit 30 asks for a SYNC producer.
		return s.checkCOBID(uint32(value))
	}
	if s.cfg.Name != "" {
		d.text(0x1008, "Manufacturer device name", s.cfg.Name)
	}
	d.single(0x100C, "Guard time", UNSIGNED16, true, 0)
	d.single(0x100D, "Life time factor", UNSIGNED8, true, 0)
	emergency := d.single(0x1014, "COB-ID EMCY", UNSIGNED32, true, 0x80+node)
	emergency.eds = "$NODEID+0x80"
	emergency.check = func(value uint64) AbortCode { return s.checkCOBID(uint32(value) &^ cobInvalid) }

	d.record(0x1016, "Consumer heartbeat time", objectArray, heartbeatConsumers)
	for i := range uint8(heartbeatConsumers) {
		consumer := d.number(0x1016, i+1, "Consumer heartbeat time", UNSIGNED32, true, 0)
		consumer.check = func(value uint64) AbortCode { return s.checkConsumer(i, uint32(value)) }
		consumer.changed = func() { s.consumers[i] = heartbeatConsumer{} }
	}
	d.single(0x1017, "Producer heartbeat time", UNSIGNED16, true, uint64(s.cfg.Heartbeat/time.Millisecond)).changed =
		func() { s.heartbeatDue = time.Now() }

	d.record(0x1018, "Identity object", objectRecord, 4)
	d.number(0x1018, 1, "Vendor-ID", UNSIGNED32, false, uint64(s.cfg.Vendor))
	d.number(0x1018, 2, "Product code", UNSIGNED32, false, uint64(s.cfg.Product))
	d.number(0x1018, 3, "Revision number", UNSIGNED32, false, uint64(s.cfg.Revision))
	d.number(0x1018, 4, "Serial number", UNSIGNED32, false, uint64(s.cfg.Serial))

	d.record(0x1029, "Error behaviour", objectArray, 1)
	d.number(0x1029, 1, "Communication error", UNSIGNED8, true, 0).check = func(value uint64) AbortCode {
		if value > 2 {
			return abortValue
		}
		return noAbort
	}

	d.record(0x1200, "SDO server parameter", objectRecord, 2)
	d.number(0x1200, 1, "COB-ID client to server", UNSIGNED32, false, 0x600+node).eds = "$NODEID+0x600"
	d.number(0x1200, 2, "COB-ID server to client", UNSIGNED32, false, 0x580+node).eds = "$NODEID+0x580"
}

// checkCOBID refuses identifiers a node may not use for a PDO, SYNC or EMCY (CiA 301, 7.3.5).
func (s *Server) checkCOBID(id uint32) AbortCode {
	if id > cobIDMask {
		return abortValue
	}
	switch {
	case id <= 0x07F, id >= 0x101 && id <= 0x180, id >= 0x581 && id <= 0x5FF,
		id >= 0x601 && id <= 0x67F, id >= 0x6E0:
		return abortValue
	}
	return noAbort
}

// Serve runs the device on a CAN bus until ctx ends (nil) or the bus fails. It connects the
// transport when that isn't done yet, and closes it.
func (s *Server) Serve(ctx context.Context, instance transports.TransportInstance) error {
	if !instance.IsConnected() {
		if err := instance.Connect(ctx); err != nil {
			return errors.Wrap(err, "error opening the CAN bus")
		}
	}
	s.instance = instance
	ctx, cancel := context.WithCancel(ctx)
	frames := make(chan can.Frame, 256)
	failed := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		receive(ctx, instance, frames, failed)
	}()
	defer func() {
		cancel()
		_ = instance.Close()
		<-done
		s.setState(Initialising)
	}()

	s.boot()
	ticker := time.NewTicker(s.cfg.Scan)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-failed:
			return errors.Wrap(err, "the CAN bus failed")
		case frame := <-frames:
			s.handle(frame, time.Now())
		case now := <-ticker.C:
			s.tick(now)
		}
	}
}

// receive reads frames until ctx ends or the transport fails.
func receive(ctx context.Context, instance transports.TransportInstance, frames chan<- can.Frame, failed chan<- error) {
	for ctx.Err() == nil {
		readCtx, cancel := context.WithTimeout(ctx, readTimeout)
		_, err := instance.PeekReadableBytes(readCtx, can.FrameSize)
		var record []byte
		if err == nil {
			record, err = instance.Read(readCtx, can.FrameSize)
		}
		cancel()
		if err != nil {
			if ctx.Err() == nil && (!instance.IsConnected() || instance.ClassifyError(err) == transports.TransportErrorFatal) {
				failed <- err
				return
			}
			continue
		}
		frame, err := can.Decode(record)
		if err != nil || frame.Error || frame.Extended {
			continue
		}
		select {
		case frames <- frame:
		case <-ctx.Done():
		}
	}
}

// send puts one frame on the bus.
func (s *Server) send(id uint32, data []byte) {
	record, err := can.Frame{ID: id, Data: data}.Encode()
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
		err = s.instance.Write(ctx, record)
		cancel()
	}
	if err != nil {
		s.report(errors.Wrap(err, "error sending on the CAN bus"))
	}
}

// report hands an error to OnError, the same one again only after a while.
func (s *Server) report(err error) {
	if s.cfg.OnError == nil {
		return
	}
	if text := err.Error(); text != s.lastError || time.Since(s.lastErrorAt) > errorRepeat {
		s.lastError, s.lastErrorAt = text, time.Now()
		s.cfg.OnError(err)
	}
}

func (s *Server) setState(state State) {
	if s.state == state {
		return
	}
	s.state = state
	if state == Operational {
		s.startPDOs()
	}
	if s.cfg.OnState != nil {
		s.cfg.OnState(state)
	}
}

// boot restores the communication parameters, sends the boot-up message and enters
// pre-operational.
func (s *Server) boot() {
	s.setState(Initialising)
	for _, e := range s.dict.entries {
		if e.tag == "" {
			e.data = e.initial
		}
	}
	for _, pdo := range s.tpdos {
		pdo.configure()
	}
	for _, pdo := range s.rpdos {
		pdo.configure()
	}
	s.transfer = nil
	s.consumers = [heartbeatConsumers]heartbeatConsumer{}
	s.active = map[uint16]bool{}
	s.guardToggle, s.guardedAt = 0, time.Time{}
	s.send(0x700+uint32(s.cfg.NodeID), []byte{byte(Initialising)})
	s.heartbeatDue = time.Now().Add(s.heartbeatTime())
	s.setState(PreOperational)
	if s.cfg.AutoStart {
		s.setState(Operational)
	}
}

func (s *Server) heartbeatTime() time.Duration {
	return time.Duration(s.dict.at(0x1017, 0).uint()) * time.Millisecond
}

// handle takes one frame from the bus.
func (s *Server) handle(frame can.Frame, now time.Time) {
	node := uint32(s.cfg.NodeID)
	switch {
	case frame.ID == 0:
		if !frame.Remote && len(frame.Data) >= 2 && (frame.Data[1] == 0 || uint32(frame.Data[1]) == node) {
			s.command(frame.Data[0])
		}
	case frame.ID == 0x600+node:
		if !frame.Remote && len(frame.Data) == 8 && s.state != Stopped {
			s.handleSDO(frame.Data, now)
		}
	case frame.ID == 0x700+node:
		if frame.Remote {
			s.guard(now)
		} else {
			s.report(errors.Errorf("another device on the bus uses node id %d", node))
		}
	case frame.ID > 0x700 && frame.ID <= 0x77F:
		if !frame.Remote && len(frame.Data) == 1 {
			s.heardFrom(uint8(frame.ID-0x700), now)
		}
	case s.state != Operational || frame.Remote:
	case frame.ID == uint32(s.dict.at(0x1005, 0).uint())&cobIDMask:
		s.sync(now)
	default:
		s.receivePDO(frame)
	}
}

// command follows an NMT command.
func (s *Server) command(specifier byte) {
	switch specifier {
	case 1:
		s.setState(Operational)
	case 2:
		s.transfer = nil
		s.setState(Stopped)
	case 128:
		s.setState(PreOperational)
	case 129, 130:
		s.boot()
	}
}

// guard answers node guarding, which a master uses with nodes that produce no heartbeat.
func (s *Server) guard(now time.Time) {
	if s.heartbeatTime() != 0 {
		return
	}
	s.guardedAt = now
	s.clearError(0x8130)
	s.send(0x700+uint32(s.cfg.NodeID), []byte{s.guardToggle | byte(s.state)})
	s.guardToggle ^= 0x80
}

// tick does what is due.
func (s *Server) tick(now time.Time) {
	if period := s.heartbeatTime(); period != 0 && !now.Before(s.heartbeatDue) {
		s.send(0x700+uint32(s.cfg.NodeID), []byte{byte(s.state)})
		if s.heartbeatDue = s.heartbeatDue.Add(period); s.heartbeatDue.Before(now) {
			s.heartbeatDue = now.Add(period)
		}
	}
	if s.transfer != nil && now.Sub(s.transfer.last) > sdoTimeout {
		s.abort(s.transfer.entry.address, abortTimeout)
	}
	life := time.Duration(s.dict.at(0x100C, 0).uint()*s.dict.at(0x100D, 0).uint()) * time.Millisecond
	if life != 0 && !s.guardedAt.IsZero() && now.Sub(s.guardedAt) > life {
		s.guardedAt = time.Time{}
		s.lost("the master stopped guarding the node")
	}
	for i := range s.consumers {
		if node, timeout := s.consumed(uint8(i)); timeout != 0 && s.consumers[i].alive && now.Sub(s.consumers[i].heard) > timeout {
			s.consumers[i].alive, s.consumers[i].lost = false, true
			s.lost(fmt.Sprintf("the heartbeat of node %d stopped", node))
		}
	}
	if s.state == Operational {
		s.transmitPDOs(now)
	}
}

// heartbeatConsumer watches the heartbeat of another node (0x1016).
type heartbeatConsumer struct {
	// alive is set by the first heartbeat: watching starts with it.
	alive bool
	// lost is that the heartbeat stopped and did not come back.
	lost  bool
	heard time.Time
}

// consumed is the node and the time of a consumer entry, 0 for one not in use.
func (s *Server) consumed(i uint8) (uint8, time.Duration) {
	value := s.dict.at(0x1016, i+1).uint()
	node := uint8(value >> 16)
	if node == 0 || node > 127 {
		return 0, 0
	}
	return node, time.Duration(value&0xFFFF) * time.Millisecond
}

func (s *Server) checkConsumer(i uint8, value uint32) AbortCode {
	node, millis := uint8(value>>16), value&0xFFFF
	if value>>24 != 0 {
		return abortValue
	}
	if node == 0 || millis == 0 {
		return noAbort
	}
	for other := range uint8(heartbeatConsumers) {
		if watched, timeout := s.consumed(other); other != i && watched == node && timeout != 0 {
			return abortIncompatible
		}
	}
	return noAbort
}

func (s *Server) heardFrom(node uint8, now time.Time) {
	for i := range s.consumers {
		if watched, timeout := s.consumed(uint8(i)); timeout != 0 && watched == node {
			s.consumers[i] = heartbeatConsumer{alive: true, heard: now}
			if !slices.ContainsFunc(s.consumers[:], func(c heartbeatConsumer) bool { return c.lost }) {
				s.clearError(0x8130)
			}
		}
	}
}

// lost follows the error behaviour (0x1029) for a peer that went silent.
func (s *Server) lost(why string) {
	s.report(errors.New(why))
	s.raiseError(0x8130, 0x10)
	switch s.dict.at(0x1029, 1).uint() {
	case 0:
		if s.state == Operational {
			s.setState(PreOperational)
		}
	case 2:
		s.setState(Stopped)
	}
}

// raiseError sends an emergency message and records it (0x1001, 0x1003), once until it is cleared.
func (s *Server) raiseError(code uint16, register uint8) {
	if s.active[code] {
		return
	}
	s.active[code] = true
	s.dict.at(0x1001, 0).set(uint64(register) | 1)
	count := s.dict.at(0x1003, 0)
	for i := uint8(errorHistory); i > 1; i-- {
		s.dict.at(0x1003, i).data = s.dict.at(0x1003, i-1).data
	}
	s.dict.at(0x1003, 1).set(uint64(code))
	count.set(min(count.uint()+1, errorHistory))
	s.emergency(code)
}

// clearError reports that an error is gone.
func (s *Server) clearError(code uint16) {
	if !s.active[code] {
		return
	}
	delete(s.active, code)
	if len(s.active) == 0 {
		s.dict.at(0x1001, 0).set(0)
	}
	s.emergency(0)
}

func (s *Server) emergency(code uint16) {
	id := uint32(s.dict.at(0x1014, 0).uint())
	if id&cobInvalid != 0 || s.state == Stopped {
		return
	}
	s.send(id&cobIDMask, []byte{byte(code), byte(code >> 8), byte(s.dict.at(0x1001, 0).uint()), 0, 0, 0, 0, 0})
}
