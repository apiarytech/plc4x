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
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog"

	"github.com/apiarytech/waggle/pus"
	"github.com/apiarytech/waggle/timecode"

	"github.com/apache/plc4x/plc4go/spi/errors"
	spiOptions "github.com/apache/plc4x/plc4go/spi/options"
)

// Configuration is what a ccsds connection string can say.
//
// The application process (apid) is the on-board application the telecommands go to and the
// telemetry comes from. source-id is this ground application's ID: it is the source of every
// telecommand and the destination the spacecraft writes into the telemetry that answers it.
//
// PUS-C leaves some field sizes to the mission. They default to waggle's DefaultMission (CUC 4+2
// time, 2 byte parameter IDs, 1 byte counts, 2 byte failure codes, packet error control on) and
// each can be set:
//
//	time=cuc4.2|cuc<coarse 1-4>.<fine 0-3>|cds|cds-us|cds-ps   telemetry time code, no P-field
//	crc=false                                                 no packet error control field
//	param-id-size=1|2|4  count-size=1|2|4  failure-code-size=1|2|4
type Configuration struct {
	apid           uint16
	sourceID       uint16
	requestTimeout time.Duration
	// testOnConnect sends TC[17,1] when connecting and fails the connection without TM[17,2].
	testOnConnect bool
	mission       pus.Mission
	timeName      string
}

const (
	defaultRequestTimeout = 2 * time.Second
	defaultSourceID       = 1
	// maxAPID is the highest application process ID; 0x7FF is the idle packet's.
	maxAPID = 0x7FE
)

// ParseFromOptions reads the connection options.
func ParseFromOptions(localLog zerolog.Logger, connectionOptions map[string][]string) (Configuration, error) {
	reader := spiOptions.NewOptionReader(localLog, connectionOptions)
	reader.Ignore("defaultTcpPort", "defaultUdpPort")
	defer reader.ReportUnknown("ccsds")

	configuration := Configuration{
		sourceID:       defaultSourceID,
		requestTimeout: defaultRequestTimeout,
		testOnConnect:  true,
		mission:        pus.DefaultMission,
		timeName:       "cuc4.2",
	}

	apidString := reader.Get("apid")
	if apidString == "" {
		return Configuration{}, errors.New("the apid option is required: the on-board application process the telecommands go to")
	}
	apid, err := parseUint(apidString, 16)
	if err != nil || apid > maxAPID {
		return Configuration{}, errors.Errorf("apid %q is not an application process ID (0..%d)", apidString, maxAPID)
	}
	configuration.apid = uint16(apid)

	if text := reader.Get("source-id"); text != "" {
		sourceID, err := parseUint(text, 16)
		if err != nil {
			return Configuration{}, errors.Errorf("source-id %q is not a 16 bit number", text)
		}
		configuration.sourceID = uint16(sourceID)
	}
	if text := reader.Get("request-timeout-ms"); text != "" {
		millis, err := strconv.ParseUint(text, 10, 32)
		if err != nil || millis == 0 {
			return Configuration{}, errors.Errorf("request-timeout-ms %q must be a number of milliseconds above zero", text)
		}
		configuration.requestTimeout = time.Duration(millis) * time.Millisecond
	}
	if text := reader.Get("test-on-connect"); text != "" {
		if configuration.testOnConnect, err = strconv.ParseBool(text); err != nil {
			return Configuration{}, errors.Wrapf(err, "error parsing test-on-connect %q", text)
		}
	}
	if text := reader.Get("crc"); text != "" {
		crc, err := strconv.ParseBool(text)
		if err != nil {
			return Configuration{}, errors.Wrapf(err, "error parsing crc %q", text)
		}
		configuration.mission.NoCRC = !crc
	}
	if text := reader.Get("time"); text != "" {
		timeCode, err := parseTimeCode(text)
		if err != nil {
			return Configuration{}, err
		}
		configuration.mission.Time = timeCode
		configuration.timeName = strings.ToLower(text)
	}
	for _, size := range []struct {
		name   string
		target *int
	}{
		{"param-id-size", &configuration.mission.ParamIDSize},
		{"count-size", &configuration.mission.CountSize},
		{"failure-code-size", &configuration.mission.FailureCodeSize},
	} {
		text := reader.Get(size.name)
		if text == "" {
			continue
		}
		switch text {
		case "1", "2", "4":
			*size.target, _ = strconv.Atoi(text)
		default:
			return Configuration{}, errors.Errorf("%s %q must be 1, 2 or 4", size.name, text)
		}
	}
	return configuration, nil
}

// parseUint reads a decimal number, or a hexadecimal one with a 0x prefix.
func parseUint(text string, bits int) (uint64, error) {
	if hex, ok := strings.CutPrefix(strings.ToLower(text), "0x"); ok {
		return strconv.ParseUint(hex, 16, bits)
	}
	return strconv.ParseUint(text, 10, bits)
}

func parseTimeCode(text string) (pus.TimeCode, error) {
	name := strings.ToLower(text)
	switch name {
	case "cds":
		return timecode.CDS{}, nil
	case "cds-us":
		return timecode.CDS{Sub: timecode.Microseconds}, nil
	case "cds-ps":
		return timecode.CDS{Sub: timecode.Picoseconds}, nil
	}
	if sizes, ok := strings.CutPrefix(name, "cuc"); ok {
		coarse, fine, found := strings.Cut(sizes, ".")
		if !found {
			fine = "0"
		}
		c, errC := strconv.Atoi(coarse)
		f, errF := strconv.Atoi(fine)
		if errC == nil && errF == nil && c >= 1 && c <= 4 && f >= 0 && f <= 3 {
			return timecode.CUC{Coarse: c, Fine: f}, nil
		}
	}
	return nil, errors.Errorf("time %q is not a time code: cuc<coarse 1-4>.<fine 0-3>, cds, cds-us or cds-ps", text)
}

func (c Configuration) String() string {
	return fmt.Sprintf("ccsds.Configuration{apid: %d, sourceID: %d, requestTimeout: %s, time: %s, crc: %t, paramIDSize: %d, countSize: %d, failureCodeSize: %d}",
		c.apid, c.sourceID, c.requestTimeout, c.timeName, !c.mission.NoCRC, c.mission.ParamIDSize, c.mission.CountSize, c.mission.FailureCodeSize)
}
