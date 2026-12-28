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
	"fmt"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/rs/zerolog"

	plc4go "github.com/apache/plc4x/plc4go/pkg/api"
	apiModel "github.com/apache/plc4x/plc4go/pkg/api/model"
	apiValues "github.com/apache/plc4x/plc4go/pkg/api/values"
	"github.com/apache/plc4x/plc4go/spi"
	_default "github.com/apache/plc4x/plc4go/spi/default"
	"github.com/apache/plc4x/plc4go/spi/errors"
	spiModel "github.com/apache/plc4x/plc4go/spi/model"
	"github.com/apache/plc4x/plc4go/spi/options"
	"github.com/apache/plc4x/plc4go/spi/tracer"
	"github.com/apache/plc4x/plc4go/spi/transports/can"
	"github.com/apache/plc4x/plc4go/spi/utils"
	spiValues "github.com/apache/plc4x/plc4go/spi/values"
)

// Connection is one node listening to and sending on a CAN bus.
//
// Plain CAN has no requests: devices send frames when they choose. A subscription reports the
// frames as they arrive, a read returns the last frame received, and a write sends a frame, which
// no device confirms. Tags of the same identifier in one write request share one frame.
type Connection struct {
	_default.DefaultConnection

	configuration Configuration
	messageCodec  *MessageCodec
	subscriber    *Subscriber
	last          *lastFrames

	// firstFrameDeadline is until when a read waits for the first frame of an identifier. Past it
	// an identifier nobody sends doesn't hold a reader up.
	firstFrameDeadline time.Time

	connectionId string
	tracer       tracer.Tracer

	wg sync.WaitGroup

	log      zerolog.Logger
	_options []options.WithOption
}

var _ spi.TransportInstanceExposer = (*Connection)(nil)

func NewConnection(messageCodec *MessageCodec, configuration Configuration, connectionOptions map[string][]string, _options ...options.WithOption) *Connection {
	_options = slices.Clip(_options)
	connection := &Connection{
		configuration: configuration,
		messageCodec:  messageCodec,
		last:          newLastFrames(),
		log:           options.ExtractCustomLoggerOrDefaultToGlobal(_options...),
		_options:      _options,
	}
	if traceEnabledOption, ok := connectionOptions["traceEnabled"]; ok && len(traceEnabledOption) == 1 {
		connection.tracer = tracer.NewTracer(connection.connectionId, _options...)
	}
	connection.DefaultConnection = _default.NewDefaultConnection(connection,
		append(_options,
			_default.WithPlcTagHandler(NewTagHandler()),
			_default.WithPlcValueHandler(spiValues.NewDefaultValueHandler(_options...)),
		)...,
	)
	connection.subscriber = NewSubscriber(_options...)
	messageCodec.handler = connection.handleFrame
	messageCodec.onFatal = func(err error) {
		connection.log.Warn().Err(err).Msg("CAN transport failed, invalidating the connection")
		connection.Invalidate()
	}
	return connection
}

func (c *Connection) GetConnectionId() string {
	return c.connectionId
}

func (c *Connection) IsTraceEnabled() bool {
	return c.tracer != nil
}

func (c *Connection) GetTracer() tracer.Tracer {
	return c.tracer
}

func (c *Connection) GetConnection() plc4go.PlcConnection {
	return c
}

func (c *Connection) GetMessageCodec() spi.MessageCodec {
	return c.messageCodec
}

func (c *Connection) Connect(ctx context.Context) error {
	c.firstFrameDeadline = time.Now().Add(c.configuration.requestTimeout)
	if err := c.DefaultConnection.Connect(ctx); err != nil {
		return errors.Wrap(err, "error opening the CAN bus")
	}
	return nil
}

func (c *Connection) Close() error {
	c.subscriber.Close()
	err := c.DefaultConnection.Close()
	c.wg.Wait()
	return err
}

// handleFrame gets every frame on the bus. Error frames report the state of the CAN controller and
// remote frames ask for data; neither carries any.
func (c *Connection) handleFrame(frame can.Frame) {
	if frame.Error || frame.Remote {
		return
	}
	key := frameKey{id: frame.ID, extended: frame.Extended}
	c.last.put(key, frame.Data, time.Now())
	c.subscriber.publish(key, frame.Data)
}

func (c *Connection) read(ctx context.Context, readRequest apiModel.PlcReadRequest) <-chan apiModel.PlcReadRequestResult {
	result := make(chan apiModel.PlcReadRequestResult, 1)
	c.wg.Go(func() {
		defer func() {
			if err := recover(); err != nil {
				utils.DeliverResult(c.log, result, spiModel.NewDefaultPlcReadRequestResult(readRequest, nil,
					errors.Errorf("panic-ed %v. Stack: %s", err, debug.Stack())))
			}
		}()
		responseCodes := map[string]apiModel.PlcResponseCode{}
		plcValues := map[string]apiValues.PlcValue{}
		placed := placer{}
		// One look per frame, so that the tags of one frame come from the same one.
		frames := map[frameKey]*lastFrame{}
		for _, tagName := range readRequest.GetTagNames() {
			tag, ok := castToTag(readRequest.GetTag(tagName))
			if ok {
				tag, ok = placed.place(tag)
			}
			if !ok {
				responseCodes[tagName] = apiModel.PlcResponseCode_INVALID_ADDRESS
				continue
			}
			frame, looked := frames[tag.key()]
			if !looked {
				if last, ok := c.last.get(ctx, tag.key(), c.firstFrameDeadline); ok &&
					(c.configuration.staleAfter == 0 || time.Since(last.received) <= c.configuration.staleAfter) {
					frame = &last
				}
				frames[tag.key()] = frame
			}
			if frame == nil {
				responseCodes[tagName] = apiModel.PlcResponseCode_REQUEST_TIMEOUT
				continue
			}
			value, err := tag.decode(frame.data)
			if err != nil {
				c.log.Debug().Err(err).Str("tagName", tagName).Msg("the last frame doesn't hold the tag")
				responseCodes[tagName] = apiModel.PlcResponseCode_INVALID_DATA
				continue
			}
			responseCodes[tagName] = apiModel.PlcResponseCode_OK
			plcValues[tagName] = value
		}
		utils.DeliverResult(c.log, result, spiModel.NewDefaultPlcReadRequestResult(readRequest,
			spiModel.NewDefaultPlcReadResponse(readRequest, responseCodes, plcValues), nil))
	})
	return result
}

func (c *Connection) write(ctx context.Context, writeRequest apiModel.PlcWriteRequest) <-chan apiModel.PlcWriteRequestResult {
	result := make(chan apiModel.PlcWriteRequestResult, 1)
	c.wg.Go(func() {
		defer func() {
			if err := recover(); err != nil {
				utils.DeliverResult(c.log, result, spiModel.NewDefaultPlcWriteRequestResult(writeRequest, nil,
					errors.Errorf("panic-ed %v. Stack: %s", err, debug.Stack())))
			}
		}()
		utils.DeliverResult(c.log, result, spiModel.NewDefaultPlcWriteRequestResult(writeRequest,
			spiModel.NewDefaultPlcWriteResponse(writeRequest, c.writeFrames(ctx, writeRequest)), nil))
	})
	return result
}

// writeFrames sends one frame per identifier in the request, in the order the identifiers first
// appear. A frame with a tag that can't be encoded is not sent: a device can't tell a field that
// failed from one that is zero.
func (c *Connection) writeFrames(ctx context.Context, writeRequest apiModel.PlcWriteRequest) map[string]apiModel.PlcResponseCode {
	type pendingFrame struct {
		key      frameKey
		builder  frameBuilder
		tagNames []string
		failed   bool
	}
	responseCodes := map[string]apiModel.PlcResponseCode{}
	pending := map[frameKey]*pendingFrame{}
	var order []*pendingFrame
	placed := placer{}
	for _, tagName := range writeRequest.GetTagNames() {
		tag, ok := castToTag(writeRequest.GetTag(tagName))
		if !ok {
			responseCodes[tagName] = apiModel.PlcResponseCode_INVALID_ADDRESS
			continue
		}
		frame, ok := pending[tag.key()]
		if !ok {
			frame = &pendingFrame{key: tag.key()}
			pending[tag.key()] = frame
			order = append(order, frame)
		}
		frame.tagNames = append(frame.tagNames, tagName)
		tag, ok = placed.place(tag)
		if !ok {
			frame.failed = true
			responseCodes[tagName] = apiModel.PlcResponseCode_INVALID_ADDRESS
			continue
		}
		if err := frame.builder.put(tag, writeRequest.GetValue(tagName)); err != nil {
			c.log.Warn().Err(err).Str("tagName", tagName).Msg("can't put the value in the CAN frame")
			frame.failed = true
			responseCodes[tagName] = apiModel.PlcResponseCode_INVALID_DATA
			if errors.Is(err, errOverlap) {
				responseCodes[tagName] = apiModel.PlcResponseCode_INVALID_ADDRESS
			}
		}
	}
	for _, frame := range order {
		code := apiModel.PlcResponseCode_INVALID_DATA
		if !frame.failed {
			code = c.send(ctx, frame.key, &frame.builder)
		}
		for _, tagName := range frame.tagNames {
			if _, set := responseCodes[tagName]; !set {
				responseCodes[tagName] = code
			}
		}
	}
	return responseCodes
}

func (c *Connection) send(ctx context.Context, key frameKey, builder *frameBuilder) apiModel.PlcResponseCode {
	data, err := builder.bytes()
	if err != nil {
		c.log.Warn().Err(err).Stringer("id", key).Msg("the values don't fit the CAN frame")
		return apiModel.PlcResponseCode_INVALID_DATA
	}
	sendCtx, cancel := context.WithTimeout(ctx, c.configuration.requestTimeout)
	defer cancel()
	if err := c.messageCodec.sendFrame(sendCtx, can.Frame{ID: key.id, Extended: key.extended, Data: data}); err != nil {
		c.log.Warn().Err(err).Stringer("id", key).Msg("error sending the CAN frame")
		return apiModel.PlcResponseCode_INTERNAL_ERROR
	}
	return apiModel.PlcResponseCode_OK
}

func (c *Connection) GetMetadata() apiModel.PlcConnectionMetadata {
	return &_default.DefaultConnectionMetadata{
		ProvidesReading:     true,
		ProvidesWriting:     true,
		ProvidesSubscribing: true,
		ProvidesBrowsing:    false,
	}
}

func (c *Connection) ReadRequestBuilder() apiModel.PlcReadRequestBuilder {
	return spiModel.NewDefaultPlcReadRequestBuilder(c.GetPlcTagHandler(), readerFunc(c.read))
}

func (c *Connection) WriteRequestBuilder() apiModel.PlcWriteRequestBuilder {
	return spiModel.NewDefaultPlcWriteRequestBuilder(c.GetPlcTagHandler(), c.GetPlcValueHandler(), writerFunc(c.write))
}

func (c *Connection) SubscriptionRequestBuilder() apiModel.PlcSubscriptionRequestBuilder {
	return spiModel.NewDefaultPlcSubscriptionRequestBuilder(c.GetPlcTagHandler(), c.GetPlcValueHandler(), c.subscriber)
}

func (c *Connection) UnsubscriptionRequestBuilder() apiModel.PlcUnsubscriptionRequestBuilder {
	return spiModel.NewDefaultPlcUnsubscriptionRequestBuilder()
}

func (c *Connection) String() string {
	return fmt.Sprintf("genericcan.Connection{%s}", c.configuration)
}

type readerFunc func(ctx context.Context, readRequest apiModel.PlcReadRequest) <-chan apiModel.PlcReadRequestResult

func (f readerFunc) Read(ctx context.Context, readRequest apiModel.PlcReadRequest) <-chan apiModel.PlcReadRequestResult {
	return f(ctx, readRequest)
}

type writerFunc func(ctx context.Context, writeRequest apiModel.PlcWriteRequest) <-chan apiModel.PlcWriteRequestResult

func (f writerFunc) Write(ctx context.Context, writeRequest apiModel.PlcWriteRequest) <-chan apiModel.PlcWriteRequestResult {
	return f(ctx, writeRequest)
}
