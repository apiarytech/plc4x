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

package abeth

import (
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"runtime/debug"
	"sync"

	"github.com/rs/zerolog"

	apiModel "github.com/apache/plc4x/plc4go/pkg/api/model"
	apiValues "github.com/apache/plc4x/plc4go/pkg/api/values"
	readWriteModel "github.com/apache/plc4x/plc4go/protocols/abeth/readwrite/model"
	"github.com/apache/plc4x/plc4go/spi"
	"github.com/apache/plc4x/plc4go/spi/errors"
	spiModel "github.com/apache/plc4x/plc4go/spi/model"
	"github.com/apache/plc4x/plc4go/spi/options"
	"github.com/apache/plc4x/plc4go/spi/transactions"
	"github.com/apache/plc4x/plc4go/spi/utils"
)

const (
	// df1FunctionTypedLogicalWrite is the DF1 function code of "protected typed logical write",
	// the write counterpart of the read's 0xA2.
	df1FunctionTypedLogicalWrite = uint8(0xAA)
	// df1FunctionTypedLogicalWriteWithMask is "protected typed logical write with mask": the PLC
	// changes only the bits the mask selects, so writing one bit leaves its neighbours alone.
	df1FunctionTypedLogicalWriteWithMask = uint8(0xAB)
	// cipHeaderLength is the length of the CIP encapsulation header; its length field counts what
	// follows it.
	cipHeaderLength = 28
	// df1FunctionOffset is where the function code sits in a serialized request: after the CIP
	// header and the eight octets of the DF1 message header.
	df1FunctionOffset = cipHeaderLength + 8
)

// Writer turns plc4x write requests into DF1 "protected typed logical write" commands, one tag after
// the other as the PLC answers one request at a time (see Reader).
//
// The generated model knows only the read command. A write is the same frame with another function
// code and the data behind it, so it is built from a serialized read request: the function code is
// changed and the data appended (writeFrame). The PLC answers a write with the same response
// command (0x4F) as a read, without data, which the model parses as it is.
//
// What a write can hold, by file type, as the reader decodes it:
//
//	INTEGER[2]  INT, little endian
//	WORD        WORD
//	DWORD       DWORD, the four bytes of two integer elements
//	FLOAT[4]    REAL, IEEE 754 little endian
//	SINGLEBIT   BOOL, as a write with mask of that one bit
type Writer struct {
	messageCodec  spi.MessageCodec
	tm            transactions.RequestTransactionManager
	configuration Configuration
	session       *session

	wg sync.WaitGroup // use to track spawned go routines

	log zerolog.Logger
}

func NewWriter(messageCodec spi.MessageCodec, tm transactions.RequestTransactionManager, configuration Configuration, session *session, _options ...options.WithOption) *Writer {
	return &Writer{
		messageCodec:  messageCodec,
		tm:            tm,
		configuration: configuration,
		session:       session,
		log:           options.ExtractCustomLoggerOrDefaultToGlobal(_options...),
	}
}

func (m *Writer) Write(ctx context.Context, writeRequest apiModel.PlcWriteRequest) <-chan apiModel.PlcWriteRequestResult {
	result := make(chan apiModel.PlcWriteRequestResult, 1)
	m.wg.Go(func() {
		defer func() {
			if err := recover(); err != nil {
				utils.DeliverResult(m.log, result, spiModel.NewDefaultPlcWriteRequestResult(writeRequest, nil,
					errors.Errorf("panic-ed %v. Stack: %s", err, debug.Stack())))
			}
		}()
		responseCodes := map[string]apiModel.PlcResponseCode{}
		for _, tagName := range writeRequest.GetTagNames() {
			tag, ok := writeRequest.GetTag(tagName).(PlcTag)
			if !ok {
				responseCodes[tagName] = apiModel.PlcResponseCode_INVALID_ADDRESS
				continue
			}
			responseCodes[tagName] = m.writeSingleTag(ctx, tagName, tag, writeRequest.GetValue(tagName))
		}
		utils.DeliverResult(m.log, result, spiModel.NewDefaultPlcWriteRequestResult(writeRequest,
			spiModel.NewDefaultPlcWriteResponse(writeRequest, responseCodes), nil))
	})
	return result
}

// writeData is what a write sends for a tag: the function code, and the octets after the
// sub-element number (the mask first for a write with mask).
func writeData(tag PlcTag, value apiValues.PlcValue) (function uint8, data []byte, code apiModel.PlcResponseCode) {
	if value == nil {
		return 0, nil, apiModel.PlcResponseCode_INVALID_DATA
	}
	switch tag.GetFileType() {
	case FileTypeInteger:
		if tag.GetByteSize() != 2 {
			return 0, nil, apiModel.PlcResponseCode_UNSUPPORTED // an integer element is two octets
		}
		return df1FunctionTypedLogicalWrite, binary.LittleEndian.AppendUint16(nil, uint16(int16(value.GetInt64()))), apiModel.PlcResponseCode_OK
	case FileTypeWord:
		return df1FunctionTypedLogicalWrite, binary.LittleEndian.AppendUint16(nil, value.GetUint16()), apiModel.PlcResponseCode_OK
	case FileTypeDword:
		return df1FunctionTypedLogicalWrite, binary.LittleEndian.AppendUint32(nil, value.GetUint32()), apiModel.PlcResponseCode_OK
	case FileTypeFloat:
		if tag.GetByteSize() != 4 {
			return 0, nil, apiModel.PlcResponseCode_UNSUPPORTED // a float element is four octets
		}
		f := value.GetFloat64()
		if math.IsNaN(f) || math.IsInf(f, 0) || math.Abs(f) > math.MaxFloat32 {
			return 0, nil, apiModel.PlcResponseCode_INVALID_DATA
		}
		return df1FunctionTypedLogicalWrite, binary.LittleEndian.AppendUint32(nil, math.Float32bits(float32(f))), apiModel.PlcResponseCode_OK
	case FileTypeSinglebit:
		if tag.GetBitNumber() > 15 {
			return 0, nil, apiModel.PlcResponseCode_INVALID_ADDRESS
		}
		mask := uint16(1) << tag.GetBitNumber()
		bits := uint16(0)
		if value.GetBool() {
			bits = mask
		}
		data := binary.LittleEndian.AppendUint16(nil, mask)
		return df1FunctionTypedLogicalWriteWithMask, binary.LittleEndian.AppendUint16(data, bits), apiModel.PlcResponseCode_OK
	}
	return 0, nil, apiModel.PlcResponseCode_UNSUPPORTED
}

// writeByteSize is the byte size a write announces: the data it writes, the mask not counted.
func writeByteSize(function uint8, data []byte) uint8 {
	if function == df1FunctionTypedLogicalWriteWithMask {
		return uint8(len(data) / 2)
	}
	return uint8(len(data))
}

// writeFrame is the serialized write request: a read request of the same element with the write's
// function code and byte size, and the data behind it.
func writeFrame(ctx context.Context, sessionHandle uint32, station uint8, transactionCounter uint16, tag PlcTag, function uint8, data []byte) ([]byte, error) {
	request := readWriteModel.NewCIPEncapsulationReadRequest(
		sessionHandle, 0, emptySenderContext, 0,
		readWriteModel.NewDF1CommandRequestMessage(
			station, df1SourceAddress, df1RequestStatus, transactionCounter,
			readWriteModel.NewDF1RequestProtectedTypedLogicalRead(
				writeByteSize(function, data), tag.GetFileNumber(), tag.GetFileType().GetTypeCode(),
				tag.GetElementNumber(), df1SubElementNumber,
			),
		),
	)
	wb := utils.NewWriteBufferByteBased(utils.WithByteOrderForByteBasedBuffer(binary.BigEndian))
	if err := request.SerializeWithWriteBuffer(ctx, wb); err != nil {
		return nil, err
	}
	frame := append(wb.GetBytes(), data...)
	if len(frame) <= df1FunctionOffset || frame[df1FunctionOffset] != 0xA2 {
		return nil, errors.New("the read request is not laid out as expected")
	}
	frame[df1FunctionOffset] = function
	binary.BigEndian.PutUint16(frame[2:4], uint16(len(frame)-cipHeaderLength))
	return frame, nil
}

// writeSingleTag sends one write for one tag and reads the PLC's status from the answer.
func (m *Writer) writeSingleTag(ctx context.Context, tagName string, tag PlcTag, value apiValues.PlcValue) apiModel.PlcResponseCode {
	function, data, code := writeData(tag, value)
	if code != apiModel.PlcResponseCode_OK {
		m.log.Warn().Str("tagName", tagName).Stringer("fileType", tag.GetFileType()).Stringer("code", code).Msg("cannot write this tag")
		return code
	}
	requestCtx, cancelRequest := context.WithTimeout(ctx, m.configuration.requestTimeout)
	defer cancelRequest()

	transactionCounter := m.session.nextTransactionCounter()
	frame, err := writeFrame(requestCtx, m.session.getSessionHandle(), m.configuration.station, transactionCounter, tag, function, data)
	if err != nil {
		m.log.Warn().Err(err).Str("tagName", tagName).Msg("error building the write")
		return apiModel.PlcResponseCode_INTERNAL_ERROR
	}
	message, err := sendTransactedRequestAndWait(requestCtx, m.log, m.messageCodec, m.tm, "write", rawPacket(frame),
		func(message spi.Message) bool {
			response, ok := message.(readWriteModel.CIPEncapsulationReadResponse)
			return ok && response.GetResponse().GetTransactionCounter() == transactionCounter
		})
	if err != nil {
		m.log.Warn().Err(err).Str("tagName", tagName).Msg("error writing tag")
		if utils.IsTimeoutError(err) && !errors.Is(ctx.Err(), context.Canceled) {
			return apiModel.PlcResponseCode_REQUEST_TIMEOUT
		}
		return apiModel.PlcResponseCode_INTERNAL_ERROR
	}
	response, ok := message.(readWriteModel.CIPEncapsulationReadResponse)
	if !ok {
		return apiModel.PlcResponseCode_INTERNAL_ERROR
	}
	if status := response.GetResponse().GetStatus(); status != 0 {
		// As for a read, the PLC refused it: the file or element is not there, or is protected.
		m.log.Debug().Str("tagName", tagName).Uint8("status", status).Msg("PLC answered the write with a non-zero DF1 status")
		return apiModel.PlcResponseCode_ACCESS_DENIED
	}
	return apiModel.PlcResponseCode_OK
}

// rawPacket is a request already serialized: a write, which the generated model has no type for.
type rawPacket []byte

var _ spi.Message = rawPacket(nil)

func (p rawPacket) Serialize() ([]byte, error) {
	return p, nil
}

func (p rawPacket) SerializeWithWriteBuffer(ctx context.Context, wb utils.WriteBuffer) error {
	return wb.WriteByteArray("rawPacket", p)
}

func (p rawPacket) GetLengthInBytes(context.Context) uint64 {
	return uint64(len(p))
}

func (p rawPacket) GetLengthInBits(context.Context) uint64 {
	return uint64(len(p) * 8)
}

func (p rawPacket) String() string {
	return fmt.Sprintf("abeth.rawPacket(% x)", []byte(p))
}
