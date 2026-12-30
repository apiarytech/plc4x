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
	"fmt"
	"strconv"
	"time"

	"github.com/rs/zerolog"

	"github.com/apache/plc4x/plc4go/spi/errors"
	spiOptions "github.com/apache/plc4x/plc4go/spi/options"
)

const defaultRequestTimeout = time.Second

// Configuration is what a genericcan connection string can say: plc4j's node-id and
// request-timeout-ms, plus stale-after-ms.
type Configuration struct {
	// nodeID is accepted because plc4j's driver has the option. Nothing uses it, there or here:
	// plain CAN has no nodes, only frame identifiers.
	nodeID uint32
	// requestTimeout bounds one write, and how long after connecting a read waits for the first
	// frame of an identifier.
	requestTimeout time.Duration
	// staleAfter is the age past which a read no longer returns the last frame. 0 means any age.
	staleAfter time.Duration
}

func DefaultConfiguration() Configuration {
	return Configuration{requestTimeout: defaultRequestTimeout}
}

func ParseFromOptions(localLog zerolog.Logger, connectionOptions map[string][]string) (Configuration, error) {
	reader := spiOptions.NewOptionReader(localLog, connectionOptions)
	defer reader.ReportUnknown("genericcan")

	configuration := DefaultConfiguration()
	if text := reader.Get("node-id"); text != "" {
		nodeID, err := strconv.ParseUint(text, 10, 32)
		if err != nil {
			return Configuration{}, errors.Wrapf(err, "error parsing node-id %q", text)
		}
		configuration.nodeID = uint32(nodeID)
	}
	if text := reader.Get("request-timeout-ms"); text != "" {
		millis, err := strconv.ParseUint(text, 10, 32)
		if err != nil || millis == 0 {
			return Configuration{}, errors.Errorf("request-timeout-ms %q is not a number of milliseconds above zero", text)
		}
		configuration.requestTimeout = time.Duration(millis) * time.Millisecond
	}
	if text := reader.Get("stale-after-ms"); text != "" {
		millis, err := strconv.ParseUint(text, 10, 32)
		if err != nil {
			return Configuration{}, errors.Errorf("stale-after-ms %q is not a number of milliseconds", text)
		}
		configuration.staleAfter = time.Duration(millis) * time.Millisecond
	}
	return configuration, nil
}

func (c Configuration) String() string {
	return fmt.Sprintf("genericcan.Configuration{nodeID: %d, requestTimeout: %s, staleAfter: %s}", c.nodeID, c.requestTimeout, c.staleAfter)
}
