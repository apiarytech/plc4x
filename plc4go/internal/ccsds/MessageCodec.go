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
	"context"
	"encoding/hex"
	"runtime/debug"
	"sync"
	"time"

	"github.com/rs/zerolog"

	"github.com/apiarytech/waggle/spp"

	"github.com/apache/plc4x/plc4go/spi"
	"github.com/apache/plc4x/plc4go/spi/errors"
	"github.com/apache/plc4x/plc4go/spi/options"
	"github.com/apache/plc4x/plc4go/spi/transports"
	"github.com/apache/plc4x/plc4go/spi/utils"
)

const (
	// receivePollInterval is how long one wait for a packet header lasts before the receive loop
	// checks whether it was asked to stop. It is not a latency.
	receivePollInterval = 200 * time.Millisecond
	// bodyTimeout bounds the wait for the rest of a packet once its header is in. On a byte stream a
	// packet cut short leaves the stream out of step, so it ends the connection.
	bodyTimeout = 5 * time.Second
)

// Packet is one whole space packet, header included.
type Packet []byte

var _ spi.Message = Packet(nil)

func (p Packet) String() string {
	return "ccsds.Packet{" + hex.EncodeToString(p) + "}"
}

func (p Packet) Serialize() ([]byte, error) {
	return append([]byte(nil), p...), nil
}

func (p Packet) SerializeWithWriteBuffer(_ context.Context, writeBuffer utils.WriteBuffer) error {
	return writeBuffer.WriteByteArray("spacePacket", p)
}

func (p Packet) GetLengthInBytes(context.Context) uint64 {
	return uint64(len(p))
}

func (p Packet) GetLengthInBits(ctx context.Context) uint64 {
	return 8 * p.GetLengthInBytes(ctx)
}

// MessageCodec moves space packets between the transport and the connection: over TCP a stream of
// packets back to back, delimited by their own length field; over UDP one packet per datagram.
//
// One receive loop reads packets and hands each to the first listener that accepts it. A listener
// stays registered until cancelled, because one telecommand is answered by several packets: its
// verification reports and its data. Packets nobody accepts (unsolicited housekeeping, late
// answers) go to the default incoming message channel, dropped when nobody drains it.
type MessageCodec struct {
	transportInstance transports.TransportInstance

	// onFatal is told when the receive loop stops because the transport broke.
	onFatal func(err error)

	listenersMutex sync.Mutex
	listeners      []*listener

	writeMutex sync.Mutex

	lifecycleMutex sync.Mutex
	cancelReceive  context.CancelFunc
	receiveDone    chan struct{}
	// stopped is closed when the current receive loop ends, which is what fails pending listeners.
	stopped chan struct{}

	defaultIncomingMessageChannel chan spi.Message

	wg sync.WaitGroup

	log zerolog.Logger
}

var (
	_ spi.MessageCodec             = (*MessageCodec)(nil)
	_ spi.TransportInstanceExposer = (*MessageCodec)(nil)
)

func NewMessageCodec(transportInstance transports.TransportInstance, _options ...options.WithOption) *MessageCodec {
	stopped := make(chan struct{})
	close(stopped)
	return &MessageCodec{
		transportInstance:             transportInstance,
		stopped:                       stopped,
		defaultIncomingMessageChannel: make(chan spi.Message, 100),
		log:                           options.ExtractCustomLoggerOrDefaultToGlobal(_options...),
	}
}

func (m *MessageCodec) GetTransportInstance() transports.TransportInstance {
	return m.transportInstance
}

func (m *MessageCodec) Connect(ctx context.Context) error {
	m.lifecycleMutex.Lock()
	defer m.lifecycleMutex.Unlock()
	if m.cancelReceive != nil {
		return errors.New("already connected")
	}
	if !m.transportInstance.IsConnected() {
		if err := m.transportInstance.Connect(ctx); err != nil {
			return errors.Wrap(err, "error connecting the transport")
		}
	}
	receiveCtx, cancel := context.WithCancel(context.Background())
	m.cancelReceive = cancel
	m.receiveDone = make(chan struct{})
	m.stopped = make(chan struct{})
	done, stopped := m.receiveDone, m.stopped
	m.wg.Go(func() {
		defer close(done)
		defer close(stopped)
		m.receive(receiveCtx)
	})
	return nil
}

func (m *MessageCodec) Disconnect() error {
	m.lifecycleMutex.Lock()
	cancel, done := m.cancelReceive, m.receiveDone
	m.cancelReceive, m.receiveDone = nil, nil
	m.lifecycleMutex.Unlock()
	if cancel == nil {
		// DefaultConnection.Close recognises exactly this text.
		return errors.New("already disconnected")
	}
	cancel()
	<-done
	return nil
}

func (m *MessageCodec) IsRunning() bool {
	m.lifecycleMutex.Lock()
	defer m.lifecycleMutex.Unlock()
	return m.cancelReceive != nil
}

func (m *MessageCodec) receive(ctx context.Context) {
	defer func() {
		if err := recover(); err != nil {
			m.log.Error().Str("stack", string(debug.Stack())).Interface("err", err).Msg("CCSDS receive loop panic-ed")
		}
	}()
	for ctx.Err() == nil {
		packet, err := m.readPacket(ctx)
		if err == nil {
			m.dispatch(packet)
			continue
		}
		if ctx.Err() != nil {
			return
		}
		var lost *streamLostError
		if errors.As(err, &lost) || !m.transportInstance.IsConnected() || m.transportInstance.ClassifyError(err) == transports.TransportErrorFatal {
			m.log.Warn().Err(err).Msg("CCSDS receive loop stopped: the transport failed")
			if m.onFatal != nil {
				go m.onFatal(err)
			}
			return
		}
	}
}

// streamLostError is a packet cut short: the bytes after it can no longer be trusted to start a
// packet.
type streamLostError struct{ err error }

func (e *streamLostError) Error() string { return "space packet cut short: " + e.err.Error() }
func (e *streamLostError) Unwrap() error { return e.err }

// readPacket waits up to receivePollInterval for a primary header, then reads the whole packet.
func (m *MessageCodec) readPacket(ctx context.Context) (Packet, error) {
	headerCtx, cancel := context.WithTimeout(ctx, receivePollInterval)
	header, err := m.transportInstance.PeekReadableBytes(headerCtx, spp.HeaderSize)
	cancel()
	if err != nil {
		return nil, err
	}
	h, err := spp.ParseHeader(header)
	if err != nil {
		return nil, &streamLostError{err}
	}
	size := uint32(h.Size())
	bodyCtx, cancel := context.WithTimeout(ctx, bodyTimeout)
	defer cancel()
	packet, err := m.transportInstance.Read(bodyCtx, size)
	if err != nil {
		return nil, &streamLostError{err}
	}
	return packet, nil
}

func (m *MessageCodec) dispatch(packet Packet) {
	m.listenersMutex.Lock()
	for _, l := range m.listeners {
		if l.accepts(packet) {
			m.listenersMutex.Unlock()
			select {
			case l.packets <- packet:
			default:
				m.log.Warn().Stringer("packet", packet).Msg("dropping a packet: its listener is not keeping up")
			}
			return
		}
	}
	m.listenersMutex.Unlock()
	select {
	case m.defaultIncomingMessageChannel <- packet:
	default:
	}
}

// listener is a registration for every packet a predicate accepts, until cancelled.
type listener struct {
	codec   *MessageCodec
	accepts func(Packet) bool
	packets chan Packet
	stopped chan struct{}
}

// listen registers a listener. Register before sending the request, or a fast answer can arrive
// before anybody listens for it.
func (m *MessageCodec) listen(accepts func(Packet) bool) *listener {
	m.lifecycleMutex.Lock()
	stopped := m.stopped
	m.lifecycleMutex.Unlock()
	l := &listener{codec: m, accepts: accepts, packets: make(chan Packet, 16), stopped: stopped}
	m.listenersMutex.Lock()
	m.listeners = append(m.listeners, l)
	m.listenersMutex.Unlock()
	return l
}

// next returns the next accepted packet, or an error once the context ends or the codec stops.
func (l *listener) next(ctx context.Context) (Packet, error) {
	select {
	case packet := <-l.packets:
		return packet, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.stopped:
		return nil, errors.New("the CCSDS connection is closed")
	}
}

// cancel drops the registration. Calling it twice is harmless.
func (l *listener) cancel() {
	m := l.codec
	m.listenersMutex.Lock()
	defer m.listenersMutex.Unlock()
	for i, registered := range m.listeners {
		if registered == l {
			m.listeners = append(m.listeners[:i:i], m.listeners[i+1:]...)
			return
		}
	}
}

// sendPacket writes one packet.
func (m *MessageCodec) sendPacket(ctx context.Context, packet Packet) error {
	m.writeMutex.Lock()
	defer m.writeMutex.Unlock()
	if err := m.transportInstance.Write(ctx, packet); err != nil {
		return errors.Wrap(err, "error sending the space packet")
	}
	return nil
}

////////////////////////////////////////////////////////////////////////////////////////////////////
// spi.MessageCodec, for callers that use the generic interface
////////////////////////////////////////////////////////////////////////////////////////////////////

func (m *MessageCodec) Send(ctx context.Context, _ string, message spi.Message) error {
	packet, ok := message.(Packet)
	if !ok {
		return errors.Errorf("message is not a ccsds.Packet, got %T", message)
	}
	return m.sendPacket(ctx, packet)
}

func (m *MessageCodec) Expect(ctx context.Context, _ string, acceptsMessage spi.AcceptsMessage, handleMessage spi.HandleMessage, handleError spi.HandleError) {
	l := m.listen(func(packet Packet) bool { return acceptsMessage(packet) })
	m.wg.Go(func() {
		defer l.cancel()
		packet, err := l.next(ctx)
		if err != nil {
			_ = handleError(err)
			return
		}
		if err := handleMessage(packet); err != nil {
			_ = handleError(err)
		}
	})
}

func (m *MessageCodec) SendRequest(ctx context.Context, interactionInfo string, message spi.Message, acceptsMessage spi.AcceptsMessage, handleMessage spi.HandleMessage, handleError spi.HandleError) error {
	m.Expect(ctx, interactionInfo, acceptsMessage, handleMessage, handleError)
	return m.Send(ctx, interactionInfo, message)
}

func (m *MessageCodec) GetDefaultIncomingMessageChannel() chan spi.Message {
	return m.defaultIncomingMessageChannel
}

func (m *MessageCodec) String() string {
	return "ccsds.MessageCodec{" + m.transportInstance.String() + "}"
}
