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

package genericcan

import (
	"context"
	"runtime/debug"
	"sync"
	"time"

	"github.com/rs/zerolog"

	"github.com/apache/plc4x/plc4go/spi"
	"github.com/apache/plc4x/plc4go/spi/errors"
	"github.com/apache/plc4x/plc4go/spi/options"
	"github.com/apache/plc4x/plc4go/spi/transports"
	"github.com/apache/plc4x/plc4go/spi/transports/can"
	"github.com/apache/plc4x/plc4go/spi/utils"
)

// receivePollInterval is how long one read of the transport waits before the receive loop checks
// whether it was asked to stop. A frame which arrives is handled at once.
const receivePollInterval = 200 * time.Millisecond

// frameMessage is a CAN frame as an spi.Message.
type frameMessage struct {
	can.Frame
}

func (f frameMessage) Serialize() ([]byte, error) {
	return f.Encode()
}

func (f frameMessage) SerializeWithWriteBuffer(_ context.Context, writeBuffer utils.WriteBuffer) error {
	record, err := f.Encode()
	if err != nil {
		return err
	}
	return writeBuffer.WriteByteArray("frame", record)
}

func (f frameMessage) GetLengthInBytes(context.Context) uint64 {
	return can.FrameSize
}

func (f frameMessage) GetLengthInBits(context.Context) uint64 {
	return can.FrameSize * 8
}

// MessageCodec moves CAN frames between the bus and the connection. It reads frames back to back
// for the reason the canopen driver's codec gives: the SPI's DefaultCodec waits 10 ms between
// messages, and a bus carries thousands of frames a second.
type MessageCodec struct {
	transportInstance transports.TransportInstance

	// handler gets every frame no Expect took. Set before Connect.
	handler func(frame can.Frame)
	// onFatal is told when the receive loop stops because the transport broke.
	onFatal func(err error)

	expectationsMutex sync.Mutex
	expectations      []*expectation

	writeMutex sync.Mutex

	lifecycleMutex sync.Mutex
	cancelReceive  context.CancelFunc
	receiveDone    chan struct{}

	defaultIncomingMessageChannel chan spi.Message

	wg sync.WaitGroup

	log zerolog.Logger
}

var (
	_ spi.MessageCodec             = (*MessageCodec)(nil)
	_ spi.TransportInstanceExposer = (*MessageCodec)(nil)
	_ spi.Message                  = frameMessage{}
)

func NewMessageCodec(transportInstance transports.TransportInstance, _options ...options.WithOption) *MessageCodec {
	return &MessageCodec{
		transportInstance:             transportInstance,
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
	done := make(chan struct{})
	m.receiveDone = done
	m.wg.Go(func() {
		defer close(done)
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
			m.log.Error().Str("stack", string(debug.Stack())).Interface("err", err).Msg("CAN receive loop panic-ed")
		}
	}()
	for ctx.Err() == nil {
		record, err := m.readRecord(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if !m.transportInstance.IsConnected() || m.transportInstance.ClassifyError(err) == transports.TransportErrorFatal {
				m.log.Warn().Err(err).Msg("CAN receive loop stopped: the transport failed")
				if m.onFatal != nil {
					go m.onFatal(err)
				}
				return
			}
			continue
		}
		frame, err := can.Decode(record)
		if err != nil {
			m.log.Debug().Err(err).Hex("record", record).Msg("Dropping a record which is not a CAN frame")
			continue
		}
		m.dispatch(frame)
	}
}

func (m *MessageCodec) readRecord(ctx context.Context) ([]byte, error) {
	readCtx, cancel := context.WithTimeout(ctx, receivePollInterval)
	defer cancel()
	if _, err := m.transportInstance.PeekReadableBytes(readCtx, can.FrameSize); err != nil {
		return nil, err
	}
	return m.transportInstance.Read(readCtx, can.FrameSize)
}

// expectation is a one-shot registration for the next message a predicate accepts.
type expectation struct {
	accepts spi.AcceptsMessage
	frames  chan spi.Message
}

func (m *MessageCodec) dispatch(frame can.Frame) {
	message := frameMessage{frame}
	m.expectationsMutex.Lock()
	for i, e := range m.expectations {
		if e.accepts(message) {
			m.expectations = append(m.expectations[:i:i], m.expectations[i+1:]...)
			m.expectationsMutex.Unlock()
			e.frames <- message
			return
		}
	}
	m.expectationsMutex.Unlock()
	if m.handler != nil {
		m.handler(frame)
		return
	}
	select {
	case m.defaultIncomingMessageChannel <- message:
	default:
	}
}

// sendFrame puts one frame on the bus.
func (m *MessageCodec) sendFrame(ctx context.Context, frame can.Frame) error {
	record, err := frame.Encode()
	if err != nil {
		return errors.Wrap(err, "error encoding the CAN frame")
	}
	m.writeMutex.Lock()
	defer m.writeMutex.Unlock()
	if err := m.transportInstance.Write(ctx, record); err != nil {
		return errors.Wrap(err, "error sending the CAN frame")
	}
	return nil
}

func (m *MessageCodec) Send(ctx context.Context, _ string, message spi.Message) error {
	frame, ok := message.(frameMessage)
	if !ok {
		return errors.Errorf("message is not a CAN frame, got %T", message)
	}
	return m.sendFrame(ctx, frame.Frame)
}

func (m *MessageCodec) Expect(ctx context.Context, _ string, acceptsMessage spi.AcceptsMessage, handleMessage spi.HandleMessage, handleError spi.HandleError) {
	e := &expectation{accepts: acceptsMessage, frames: make(chan spi.Message, 1)}
	m.expectationsMutex.Lock()
	m.expectations = append(m.expectations, e)
	m.expectationsMutex.Unlock()
	m.wg.Go(func() {
		select {
		case message := <-e.frames:
			if err := handleMessage(message); err != nil {
				_ = handleError(err)
			}
		case <-ctx.Done():
			m.expectationsMutex.Lock()
			for i, registered := range m.expectations {
				if registered == e {
					m.expectations = append(m.expectations[:i:i], m.expectations[i+1:]...)
					break
				}
			}
			m.expectationsMutex.Unlock()
			_ = handleError(ctx.Err())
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
	return "genericcan.MessageCodec{" + m.transportInstance.String() + "}"
}
