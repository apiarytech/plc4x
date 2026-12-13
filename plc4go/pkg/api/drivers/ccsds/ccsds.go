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

// Package ccsds registers the ccsds driver: CCSDS space packets and the ECSS packet utilisation
// standard (PUS-C), for ground software talking to a spacecraft or its simulator.
//
// It is its own package, not a function in package drivers, because the driver is built on
// github.com/apiarytech/waggle, which is licensed under the GNU GPL v3 (or a commercial licence
// from ApiaryTech). Programs that import only package drivers do not link it.
package ccsds

import (
	"github.com/apache/plc4x/plc4go/internal/ccsds"
	plc4go "github.com/apache/plc4x/plc4go/pkg/api"
	"github.com/apache/plc4x/plc4go/pkg/api/config"
	"github.com/apache/plc4x/plc4go/pkg/api/transports"
	"github.com/apache/plc4x/plc4go/spi/options/converter"
)

// Register registers the ccsds driver and the TCP and UDP transports it runs over.
func Register(driverManager plc4go.PlcDriverManager, _options ...config.WithOption) plc4go.PlcDriver {
	driver := ccsds.NewDriver(converter.WithOptionToInternal(_options...)...)
	driverManager.RegisterDriver(driver)
	transports.RegisterTcpTransport(driverManager)
	transports.RegisterUdpTransport(driverManager)
	return driver
}
