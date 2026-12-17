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

package iec608705104

import (
	"context"
	"math"
	"runtime/debug"

	apiModel "github.com/apache/plc4x/plc4go/pkg/api/model"
	apiValues "github.com/apache/plc4x/plc4go/pkg/api/values"
	readWriteModel "github.com/apache/plc4x/plc4go/protocols/iec608705104/readwrite/model"
	"github.com/apache/plc4x/plc4go/spi/errors"
	spiModel "github.com/apache/plc4x/plc4go/spi/model"
	"github.com/apache/plc4x/plc4go/spi/utils"
)

// A write is a control command (IEC 60870-5-101, 7.3.2) to one point. The tag names the point and
// the kind of command, as a server of this repository spells its points:
//
//	SP      C_SC_NA_1 single command          a BOOL: on or off
//	DP      C_DC_NA_1 double command          a BOOL: on (DCS 2) or off (DCS 1)
//	FLOAT   C_SE_NC_1 set point, short float  a REAL
//	SCALED  C_SE_NB_1 set point, scaled value an INT in -32768..32767
//	NORM    C_SE_NA_1 set point, normalised   a REAL in [-1, 1], as subscriptions report it
//
// The command goes out with cause "activation". The station answers with an activation
// confirmation (ACTCON): positive when it took the command, negative when it refused it. A
// positive confirmation is the write's success; the activation termination which may follow when
// the command has run its course is not waited for, as stations differ on sending one for set
// points. With select-before-operate on, a select goes first and the execute only follows a
// positive confirmation of it.
var commandKinds = map[string]readWriteModel.TypeIdentification{
	"SP":     readWriteModel.TypeIdentification_SINGLE_COMMAND,
	"DP":     readWriteModel.TypeIdentification_DOUBLE_COMMAND,
	"FLOAT":  readWriteModel.TypeIdentification_SET_POINT_COMMAND_SHORT_FLOATING_POINT_NUMBER,
	"SCALED": readWriteModel.TypeIdentification_SET_POINT_COMMAND_SCALED_VALUE,
	"NORM":   readWriteModel.TypeIdentification_SET_POINT_COMMAND_NORMALISED_VALUE,
}

const (
	// doubleCommandOff and doubleCommandOn are the two determined states of a DCS.
	doubleCommandOff = uint8(1)
	doubleCommandOn  = uint8(2)
)

// commandKey identifies the confirmation of a command: the station echoes the type, the common
// address and the information object address of the command it confirms.
type commandKey struct {
	typeIdentification readWriteModel.TypeIdentification
	asduAddress        uint16
	ioa                uint32
}

// commandObject builds the information object of a command: the point's value in the command's
// encoding, with select set for the select half of select-before-operate. An error means the value
// does not fit the command.
func commandObject(kind string, ioa uint32, value apiValues.PlcValue, selectOnly bool) (readWriteModel.InformationObject, error) {
	if value == nil {
		return nil, errors.New("no value")
	}
	switch kind {
	case "SP":
		if value.GetPlcValueType() != apiValues.BOOL {
			return nil, errors.Errorf("a single command is a BOOL, not %s", value.GetPlcValueType())
		}
		return readWriteModel.NewInformationObjectWithoutTime_SINGLE_COMMAND(ioa,
			readWriteModel.NewSingleCommand(readWriteModel.NewQualifierOfCommand(selectOnly, 0), value.GetBool())), nil
	case "DP":
		if value.GetPlcValueType() != apiValues.BOOL {
			return nil, errors.Errorf("a double command is a BOOL, not %s", value.GetPlcValueType())
		}
		dcs := doubleCommandOff
		if value.GetBool() {
			dcs = doubleCommandOn
		}
		return readWriteModel.NewInformationObjectWithoutTime_DOUBLE_COMMAND(ioa,
			readWriteModel.NewDoubleCommand(readWriteModel.NewQualifierOfCommand(selectOnly, 0), dcs)), nil
	case "FLOAT":
		f, err := numberOf(value)
		if err != nil {
			return nil, err
		}
		if math.IsNaN(f) || math.IsInf(f, 0) || math.Abs(f) > math.MaxFloat32 {
			return nil, errors.Errorf("%v is not a short float", f)
		}
		return readWriteModel.NewInformationObjectWithoutTime_SET_POINT_COMMAND_SHORT_FLOATING_POINT_NUMBER(ioa,
			float32(f), readWriteModel.NewQualifierOfSetPointCommand(selectOnly, 0)), nil
	case "SCALED":
		f, err := numberOf(value)
		if err != nil {
			return nil, err
		}
		if f != math.Trunc(f) || f < math.MinInt16 || f > math.MaxInt16 {
			return nil, errors.Errorf("%v is not a scaled value (a whole number in -32768..32767)", f)
		}
		return readWriteModel.NewInformationObjectWithoutTime_SET_POINT_COMMAND_SCALED_VALUE(ioa,
			readWriteModel.NewScaledValue(int16(f)), readWriteModel.NewQualifierOfSetPointCommand(selectOnly, 0)), nil
	case "NORM":
		f, err := numberOf(value)
		if err != nil {
			return nil, err
		}
		raw, ok := normalisedRaw(f)
		if !ok {
			return nil, errors.Errorf("%v is not a normalised value (-1 to 1)", f)
		}
		return readWriteModel.NewInformationObjectWithoutTime_SET_POINT_COMMAND_NORMALISED_VALUE(ioa,
			readWriteModel.NewNormalizedValue(uint16(raw)), readWriteModel.NewQualifierOfSetPointCommand(selectOnly, 0)), nil
	}
	return nil, errors.Errorf("no command for the kind %q", kind)
}

// numberOf reads a numeric value; a BOOL or a string is not one.
func numberOf(value apiValues.PlcValue) (float64, error) {
	switch value.GetPlcValueType() {
	case apiValues.REAL, apiValues.LREAL:
		return value.GetFloat64(), nil
	case apiValues.SINT, apiValues.INT, apiValues.DINT, apiValues.LINT:
		return float64(value.GetInt64()), nil
	case apiValues.USINT, apiValues.UINT, apiValues.UDINT, apiValues.ULINT, apiValues.BYTE, apiValues.WORD, apiValues.DWORD, apiValues.LWORD:
		return float64(value.GetUint64()), nil
	}
	return 0, errors.Errorf("a set point is a number, not %s", value.GetPlcValueType())
}

// normalisedRaw is the two's complement fraction of full scale of a value in [-1, 1]: 1 itself,
// which the encoding cannot hold, is its largest value, 32767/32768.
func normalisedRaw(f float64) (int16, bool) {
	if math.IsNaN(f) || f < -1 || f > 1 {
		return 0, false
	}
	raw := math.Round(f * 32768)
	if raw > math.MaxInt16 {
		raw = math.MaxInt16
	}
	return int16(raw), true
}

// write sends one command per tag, one after the other, each with its own answer.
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
		for _, tagName := range writeRequest.GetTagNames() {
			responseCodes[tagName] = c.writeTag(ctx, tagName, writeRequest.GetTag(tagName), writeRequest.GetValue(tagName))
		}
		utils.DeliverResult(c.log, result, spiModel.NewDefaultPlcWriteRequestResult(writeRequest,
			spiModel.NewDefaultPlcWriteResponse(writeRequest, responseCodes), nil))
	})
	return result
}

// writeTag commands one point.
func (c *Connection) writeTag(ctx context.Context, tagName string, plcTag apiModel.PlcTag, value apiValues.PlcValue) apiModel.PlcResponseCode {
	tag, ok := plcTag.(Tag)
	if !ok {
		return apiModel.PlcResponseCode_INVALID_ADDRESS
	}
	asduAddress, concreteAsdu := tag.GetAsduAddress()
	ioa, concreteIoa := tag.GetInformationObjectAddress()
	typeIdentification, known := commandKinds[tag.kind]
	if !concreteAsdu || !concreteIoa || !known {
		// A command goes to one point, of one kind: no wildcard, and the :KIND to send it as.
		c.log.Warn().Str("tagName", tagName).Str("address", tag.GetAddressString()).
			Msg("a write needs one point and its kind, as <asdu>/<ioa>:SP|DP|FLOAT|SCALED|NORM")
		return apiModel.PlcResponseCode_INVALID_ADDRESS
	}
	if !c.IsConnected() {
		return apiModel.PlcResponseCode_NOT_READY
	}
	if _, err := commandObject(tag.kind, ioa, value, false); err != nil {
		c.log.Warn().Err(err).Str("tagName", tagName).Msg("the value doesn't fit the command")
		return apiModel.PlcResponseCode_INVALID_DATA
	}

	// One command at a time: its confirmation is found by its type and address, so two commands to
	// the same point in flight could not be told apart.
	c.commandMutex.Lock()
	defer c.commandMutex.Unlock()

	key := commandKey{typeIdentification, asduAddress, ioa}
	if c.configuration.selectBeforeOperate {
		selectObject, _ := commandObject(tag.kind, ioa, value, true)
		if code := c.command(ctx, tagName, key, selectObject); code != apiModel.PlcResponseCode_OK {
			return code
		}
	}
	executeObject, _ := commandObject(tag.kind, ioa, value, false)
	return c.command(ctx, tagName, key, executeObject)
}

// command sends one command ASDU and waits for the station's activation confirmation.
func (c *Connection) command(ctx context.Context, tagName string, key commandKey, object readWriteModel.InformationObject) apiModel.PlcResponseCode {
	confirmation := c.expectConfirmation(key)
	defer c.forgetConfirmation(key)

	asdu := readWriteModel.NewASDU(key.typeIdentification, false, false, false,
		readWriteModel.CauseOfTransmission_ACTIVATION_ACT, 0, key.asduAddress, []readWriteModel.InformationObject{object})
	requestCtx, cancelRequest := context.WithTimeout(ctx, c.configuration.requestTimeout)
	defer cancelRequest()
	if err := c.sendDataFrame(requestCtx, asdu); err != nil {
		c.log.Warn().Err(err).Str("tagName", tagName).Msg("error sending the command")
		return apiModel.PlcResponseCode_INTERNAL_ERROR
	}

	select {
	case answer := <-confirmation:
		return confirmationCode(answer)
	case <-requestCtx.Done():
		c.log.Warn().Str("tagName", tagName).Stringer("type", key.typeIdentification).
			Uint16("asdu", key.asduAddress).Uint32("ioa", key.ioa).Msg("no activation confirmation from the station")
		return apiModel.PlcResponseCode_REQUEST_TIMEOUT
	}
}

// confirmationCode is a write's answer from the station's confirmation of the command.
func confirmationCode(answer readWriteModel.ASDU) apiModel.PlcResponseCode {
	switch answer.GetCauseOfTransmission() {
	case readWriteModel.CauseOfTransmission_CONFIRMATION_ACTIVATION_ACTCON:
		if answer.GetNegative() {
			return apiModel.PlcResponseCode_ACCESS_DENIED // the station refused it
		}
		return apiModel.PlcResponseCode_OK
	case readWriteModel.CauseOfTransmission_INFORMATION_OBJECT_ADDRESS_UNKNOWN_UNKNOWN_OBJECT_ADDRESS,
		readWriteModel.CauseOfTransmission_ASDU_ADDRESS_UNKNOWN_UNKNOWN_ASDU_ADDRESS:
		return apiModel.PlcResponseCode_NOT_FOUND
	case readWriteModel.CauseOfTransmission_TYPE_IDENTIFICATION_UNKNOWN_UKNOWN_TYPE:
		return apiModel.PlcResponseCode_UNSUPPORTED
	}
	return apiModel.PlcResponseCode_REMOTE_ERROR
}

// isCommandAnswer reports whether a cause of transmission is one a station answers a command with.
func isCommandAnswer(cause readWriteModel.CauseOfTransmission) bool {
	switch cause {
	case readWriteModel.CauseOfTransmission_CONFIRMATION_ACTIVATION_ACTCON,
		readWriteModel.CauseOfTransmission_TYPE_IDENTIFICATION_UNKNOWN_UKNOWN_TYPE,
		readWriteModel.CauseOfTransmission_CAUSE_UNKNOWN_UKNOWN_CAUSE,
		readWriteModel.CauseOfTransmission_ASDU_ADDRESS_UNKNOWN_UNKNOWN_ASDU_ADDRESS,
		readWriteModel.CauseOfTransmission_INFORMATION_OBJECT_ADDRESS_UNKNOWN_UNKNOWN_OBJECT_ADDRESS:
		return true
	}
	return false
}
