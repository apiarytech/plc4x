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
	"fmt"
	"runtime/debug"
	"slices"
	"sync"

	"github.com/rs/zerolog"

	"github.com/apiarytech/waggle/pus"
	"github.com/apiarytech/waggle/pussim"
	"github.com/apiarytech/waggle/spp"

	plc4go "github.com/apache/plc4x/plc4go/pkg/api"
	apiModel "github.com/apache/plc4x/plc4go/pkg/api/model"
	apiValues "github.com/apache/plc4x/plc4go/pkg/api/values"
	"github.com/apache/plc4x/plc4go/spi"
	_default "github.com/apache/plc4x/plc4go/spi/default"
	"github.com/apache/plc4x/plc4go/spi/errors"
	spiModel "github.com/apache/plc4x/plc4go/spi/model"
	"github.com/apache/plc4x/plc4go/spi/options"
	"github.com/apache/plc4x/plc4go/spi/tracer"
	"github.com/apache/plc4x/plc4go/spi/utils"
	spiValues "github.com/apache/plc4x/plc4go/spi/values"
)

// Connection is a connection to one on-board application process, as a PUS-C ground application.
//
// Every request is one telecommand and waits for its answer before the next goes out:
//
//	read      TC[20,1] report parameter values  -> TM[20,2] parameter value report
//	write     TC[20,3] set parameter values     -> TM[1,7] successful completion
//	ALIVE     TC[17,1] are-you-alive            -> TM[17,2] are-you-alive report
//
// A failure report (TM[1,2], TM[1,4], TM[1,6] or TM[1,8]) for the telecommand ends it at once.
type Connection struct {
	_default.DefaultConnection

	configuration Configuration
	messageCodec  *MessageCodec

	// requestMutex keeps one telecommand in flight. TM[20,2] and TM[17,2] carry no request ID,
	// only this ground application as their destination, so two reads in flight could not tell
	// their reports apart.
	requestMutex sync.Mutex
	sequence     spp.Counter

	connectionId string
	tracer       tracer.Tracer

	wg sync.WaitGroup

	log      zerolog.Logger
	_options []options.WithOption
}

var _ spi.TransportInstanceExposer = (*Connection)(nil)

func NewConnection(messageCodec *MessageCodec, configuration Configuration, connectionOptions map[string][]string, _options ...options.WithOption) *Connection {
	customLogger := options.ExtractCustomLoggerOrDefaultToGlobal(_options...)
	_options = slices.Clip(_options)
	connection := &Connection{
		configuration: configuration,
		messageCodec:  messageCodec,
		log:           customLogger,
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
	messageCodec.onFatal = func(err error) {
		connection.log.Warn().Err(err).Msg("CCSDS transport failed, invalidating the connection")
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
	if err := c.DefaultConnection.Connect(ctx); err != nil {
		_ = c.Close()
		return errors.Wrap(err, "error opening the transport")
	}
	if c.configuration.testOnConnect {
		if err := c.areYouAlive(ctx); err != nil {
			_ = c.Close()
			return errors.Wrapf(err, "application process %d did not answer the are-you-alive test TC[17,1]", c.configuration.apid)
		}
	}
	c.log.Info().Stringer("configuration", c.configuration).Msg("CCSDS connection established")
	return nil
}

func (c *Connection) Close() error {
	err := c.DefaultConnection.Close()
	c.wg.Wait()
	return err
}

// Ping sends the are-you-alive test.
func (c *Connection) Ping(ctx context.Context) error {
	if err := c.DefaultConnection.Ping(ctx); err != nil {
		return err
	}
	return c.areYouAlive(ctx)
}

func (c *Connection) areYouAlive(ctx context.Context) error {
	_, err := c.request(ctx, pus.ServiceTest, pus.AreYouAlive, 0, nil, pus.AreYouAliveReport)
	return err
}

////////////////////////////////////////////////////////////////////////////////////////////////////
// Telecommands
////////////////////////////////////////////////////////////////////////////////////////////////////

// FailureError is a failure verification report for a telecommand: the spacecraft refused or
// failed it. Its codes are mission-specific; the response codes they map to follow waggle's
// simulator (pussim).
type FailureError struct {
	Subtype uint8
	Code    uint32
}

func (e *FailureError) Error() string {
	stage := map[uint8]string{
		pus.AcceptanceFailure: "acceptance",
		pus.StartFailure:      "start of execution",
		pus.ProgressFailure:   "progress of execution",
		pus.CompletionFailure: "completion of execution",
	}[e.Subtype]
	return fmt.Sprintf("TM[1,%d] %s failure, code %d", e.Subtype, stage, e.Code)
}

// request sends one telecommand and waits for its answer: the telemetry of service type
// `service` and subtype `answer`, addressed to this ground application, or, when answer is 0, the
// successful completion report TM[1,7]. ack asks for success reports; failures come regardless.
func (c *Connection) request(ctx context.Context, service, subtype uint8, ack pus.AckFlags, appData []byte, answer uint8) (pus.TM, error) {
	c.requestMutex.Lock()
	defer c.requestMutex.Unlock()
	ctx, cancel := context.WithTimeout(ctx, c.configuration.requestTimeout)
	defer cancel()

	mission, apid, sourceID := c.configuration.mission, c.configuration.apid, c.configuration.sourceID
	sequenceCount := c.sequence.Next()
	tc := pus.TC{
		APID:          apid,
		SequenceCount: sequenceCount,
		Ack:           ack,
		Service:       service,
		Subtype:       subtype,
		SourceID:      sourceID,
		AppData:       appData,
	}
	packet := make(Packet, mission.TCSize(len(appData)))
	if _, err := mission.EncodeTC(packet, tc); err != nil {
		return pus.TM{}, errors.Wrap(err, "error encoding the telecommand")
	}
	requestID := pus.RequestIDFor(apid, sequenceCount)

	l := c.messageCodec.listen(func(packet Packet) bool {
		tm, err := mission.DecodeTM(packet)
		if err != nil || tm.APID != apid {
			return false
		}
		if tm.Service == pus.ServiceVerification {
			report, err := mission.DecodeVerification(tm.Subtype, tm.SourceData)
			return err == nil && report.Request == requestID
		}
		return answer != 0 && tm.Service == service && tm.Subtype == answer && tm.DestinationID == sourceID
	})
	defer l.cancel()

	if err := c.messageCodec.sendPacket(ctx, packet); err != nil {
		return pus.TM{}, err
	}
	for {
		packet, err := l.next(ctx)
		if err != nil {
			return pus.TM{}, err
		}
		tm, err := mission.DecodeTM(packet)
		if err != nil {
			continue
		}
		if tm.Service != pus.ServiceVerification {
			return tm, nil
		}
		if pus.IsFailure(tm.Subtype) {
			report, _ := mission.DecodeVerification(tm.Subtype, tm.SourceData)
			return pus.TM{}, &FailureError{Subtype: tm.Subtype, Code: report.Code}
		}
		if answer == 0 && tm.Subtype == pus.CompletionSuccess {
			return tm, nil
		}
	}
}

// responseCodeFor maps a failed request onto a response code.
func responseCodeFor(ctx context.Context, err error) apiModel.PlcResponseCode {
	var failure *FailureError
	switch {
	case errors.As(err, &failure):
		switch failure.Code {
		case pussim.FailUnknown:
			return apiModel.PlcResponseCode_NOT_FOUND
		case pussim.FailReadOnly:
			return apiModel.PlcResponseCode_ACCESS_DENIED
		case pussim.FailOutOfRange, pussim.FailAppData:
			return apiModel.PlcResponseCode_INVALID_DATA
		case pussim.FailService:
			return apiModel.PlcResponseCode_UNSUPPORTED
		}
		return apiModel.PlcResponseCode_REMOTE_ERROR
	case errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil:
		return apiModel.PlcResponseCode_REQUEST_TIMEOUT
	}
	return apiModel.PlcResponseCode_INTERNAL_ERROR
}

////////////////////////////////////////////////////////////////////////////////////////////////////
// Read: TC[20,1]
////////////////////////////////////////////////////////////////////////////////////////////////////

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
		params := map[string]Tag{}
		for _, tagName := range readRequest.GetTagNames() {
			tag, ok := castToTag(readRequest.GetTag(tagName))
			switch {
			case !ok:
				responseCodes[tagName] = apiModel.PlcResponseCode_INVALID_ADDRESS
			case tag.Kind == TagKindAlive:
				responseCodes[tagName], plcValues[tagName] = c.readAlive(ctx, tagName)
			default:
				params[tagName] = tag
			}
		}
		c.readParams(ctx, params, responseCodes, plcValues)
		for tagName, value := range plcValues {
			if value == nil {
				delete(plcValues, tagName)
			}
		}
		utils.DeliverResult(c.log, result, spiModel.NewDefaultPlcReadRequestResult(readRequest,
			spiModel.NewDefaultPlcReadResponse(readRequest, responseCodes, plcValues), nil))
	})
	return result
}

// readAlive is TRUE when the spacecraft answers the are-you-alive test in time, FALSE when it
// does not answer at all.
func (c *Connection) readAlive(ctx context.Context, tagName string) (apiModel.PlcResponseCode, apiValues.PlcValue) {
	err := c.areYouAlive(ctx)
	if err == nil {
		return apiModel.PlcResponseCode_OK, spiValues.NewPlcBOOL(true)
	}
	code := responseCodeFor(ctx, err)
	if code == apiModel.PlcResponseCode_REQUEST_TIMEOUT {
		return apiModel.PlcResponseCode_OK, spiValues.NewPlcBOOL(false)
	}
	c.log.Warn().Err(err).Str("tagName", tagName).Msg("are-you-alive test failed")
	return code, nil
}

// readParams reads every parameter tag with one TC[20,1]. When the spacecraft refuses the whole
// request, each parameter is asked for on its own, so that one unknown parameter does not fail
// the others.
func (c *Connection) readParams(ctx context.Context, params map[string]Tag, responseCodes map[string]apiModel.PlcResponseCode, plcValues map[string]apiValues.PlcValue) {
	if len(params) == 0 {
		return
	}
	// Two tags of one parameter with different types cannot be read in one report, which names
	// each parameter once and says nothing of its type.
	kinds := map[uint32]pus.Kind{}
	var ids []uint32
	conflict := false
	for _, tagName := range sortedNames(params) {
		tag := params[tagName]
		if kind, seen := kinds[tag.ID]; seen {
			conflict = conflict || kind != tag.Type.kind
			continue
		}
		kinds[tag.ID] = tag.Type.kind
		ids = append(ids, tag.ID)
	}
	if !conflict {
		values, err := c.reportParameters(ctx, ids, kinds)
		var failure *FailureError
		if err == nil || !errors.As(err, &failure) || len(ids) == 1 {
			for tagName, tag := range params {
				responseCodes[tagName], plcValues[tagName] = c.paramResult(ctx, tagName, tag, values, err)
			}
			return
		}
		c.log.Debug().Err(err).Msg("TC[20,1] for every parameter failed, asking for each on its own")
	}
	for _, tagName := range sortedNames(params) {
		tag := params[tagName]
		values, err := c.reportParameters(ctx, []uint32{tag.ID}, map[uint32]pus.Kind{tag.ID: tag.Type.kind})
		responseCodes[tagName], plcValues[tagName] = c.paramResult(ctx, tagName, tag, values, err)
	}
}

func (c *Connection) paramResult(ctx context.Context, tagName string, tag Tag, values map[uint32]pus.Value, err error) (apiModel.PlcResponseCode, apiValues.PlcValue) {
	if err != nil {
		c.log.Warn().Err(err).Str("tagName", tagName).Msg("TC[20,1] report parameter values failed")
		return responseCodeFor(ctx, err), nil
	}
	v, ok := values[tag.ID]
	if !ok {
		return apiModel.PlcResponseCode_NOT_FOUND, nil
	}
	value, err := toPlcValue(v)
	if err != nil {
		return apiModel.PlcResponseCode_INVALID_DATA, nil
	}
	return apiModel.PlcResponseCode_OK, value
}

// reportParameters sends TC[20,1] for ids and reads their values out of TM[20,2].
func (c *Connection) reportParameters(ctx context.Context, ids []uint32, kinds map[uint32]pus.Kind) (map[uint32]pus.Value, error) {
	mission := c.configuration.mission
	list := mission.BeginParams(make([]byte, 4+4*len(ids)))
	for _, id := range ids {
		list.ID(id)
	}
	appData, err := list.End()
	if err != nil {
		return nil, errors.Wrap(err, "error writing the parameter list")
	}
	tm, err := c.request(ctx, pus.ServiceParameters, pus.ReportParameterValues, 0, appData, pus.ParameterValueReport)
	if err != nil {
		return nil, err
	}
	reader := mission.ReadParams(tm.SourceData)
	values := map[uint32]pus.Value{}
	for {
		id, v, ok := reader.NextValue(func(id uint32) pus.Kind { return kinds[id] })
		if !ok {
			break
		}
		values[id] = v
	}
	if err := reader.Err(); err != nil {
		return nil, errors.Wrap(err, "TM[20,2] does not decode as the tags' types")
	}
	return values, nil
}

////////////////////////////////////////////////////////////////////////////////////////////////////
// Write: TC[20,3]
////////////////////////////////////////////////////////////////////////////////////////////////////

func (c *Connection) write(ctx context.Context, writeRequest apiModel.PlcWriteRequest) <-chan apiModel.PlcWriteRequestResult {
	result := make(chan apiModel.PlcWriteRequestResult, 1)
	c.wg.Go(func() {
		defer func() {
			if err := recover(); err != nil {
				utils.DeliverResult(c.log, result, spiModel.NewDefaultPlcWriteRequestResult(writeRequest, nil,
					errors.Errorf("panic-ed %v. Stack: %s", err, debug.Stack())))
			}
		}()
		responseCodes := map[string]apiModel.PlcResponseCode{}
		// One telecommand per tag: a set either happens or is refused, and each tag gets its own
		// answer.
		for _, tagName := range writeRequest.GetTagNames() {
			tag, ok := castToTag(writeRequest.GetTag(tagName))
			if !ok {
				responseCodes[tagName] = apiModel.PlcResponseCode_INVALID_ADDRESS
				continue
			}
			responseCodes[tagName] = c.writeParam(ctx, tagName, tag, writeRequest.GetValue(tagName))
		}
		utils.DeliverResult(c.log, result, spiModel.NewDefaultPlcWriteRequestResult(writeRequest,
			spiModel.NewDefaultPlcWriteResponse(writeRequest, responseCodes), nil))
	})
	return result
}

func (c *Connection) writeParam(ctx context.Context, tagName string, tag Tag, value apiValues.PlcValue) apiModel.PlcResponseCode {
	if tag.Kind != TagKindParam {
		return apiModel.PlcResponseCode_UNSUPPORTED
	}
	v, err := toPusValue(tag.Type.kind, value)
	if err != nil {
		c.log.Warn().Err(err).Str("tagName", tagName).Msg("value doesn't fit the tag's type")
		return apiModel.PlcResponseCode_INVALID_DATA
	}
	list := c.configuration.mission.BeginParams(make([]byte, 4+4+8))
	list.Value(tag.ID, v)
	appData, err := list.End()
	if err != nil {
		c.log.Warn().Err(err).Str("tagName", tagName).Msg("error writing the parameter list")
		return apiModel.PlcResponseCode_INVALID_DATA
	}
	if _, err := c.request(ctx, pus.ServiceParameters, pus.SetParameterValues, pus.AckCompletion, appData, 0); err != nil {
		c.log.Warn().Err(err).Str("tagName", tagName).Msg("TC[20,3] set parameter values failed")
		return responseCodeFor(ctx, err)
	}
	return apiModel.PlcResponseCode_OK
}

////////////////////////////////////////////////////////////////////////////////////////////////////
// Metadata and builders
////////////////////////////////////////////////////////////////////////////////////////////////////

func (c *Connection) GetMetadata() apiModel.PlcConnectionMetadata {
	return &_default.DefaultConnectionMetadata{
		ProvidesReading:     true,
		ProvidesWriting:     true,
		ProvidesSubscribing: false,
		ProvidesBrowsing:    false,
	}
}

func (c *Connection) ReadRequestBuilder() apiModel.PlcReadRequestBuilder {
	return spiModel.NewDefaultPlcReadRequestBuilder(c.GetPlcTagHandler(), readerFunc(c.read))
}

func (c *Connection) WriteRequestBuilder() apiModel.PlcWriteRequestBuilder {
	return spiModel.NewDefaultPlcWriteRequestBuilder(c.GetPlcTagHandler(), c.GetPlcValueHandler(), writerFunc(c.write))
}

func (c *Connection) String() string {
	return fmt.Sprintf("ccsds.Connection{%s}", c.configuration)
}

func sortedNames(tags map[string]Tag) []string {
	names := make([]string, 0, len(tags))
	for name := range tags {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

type readerFunc func(ctx context.Context, readRequest apiModel.PlcReadRequest) <-chan apiModel.PlcReadRequestResult

func (f readerFunc) Read(ctx context.Context, readRequest apiModel.PlcReadRequest) <-chan apiModel.PlcReadRequestResult {
	return f(ctx, readRequest)
}

type writerFunc func(ctx context.Context, writeRequest apiModel.PlcWriteRequest) <-chan apiModel.PlcWriteRequestResult

func (f writerFunc) Write(ctx context.Context, writeRequest apiModel.PlcWriteRequest) <-chan apiModel.PlcWriteRequestResult {
	return f(ctx, writeRequest)
}
