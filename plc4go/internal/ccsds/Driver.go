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

// Package ccsds is a ground driver for spacecraft that speak the ECSS packet utilisation standard
// (PUS-C, ECSS-E-ST-70-41C) in CCSDS space packets (CCSDS 133.0-B-2), built on
// github.com/apiarytech/waggle. Each on-board parameter is a tag, read with TC[20,1] and written
// with TC[20,3]:
//
//	ccsds:tcp://192.168.1.50:10025?apid=100&source-id=1
//	ccsds:udp://192.168.1.50:10015?apid=100
//
// Over TCP the packets follow each other in the stream; over UDP each datagram is one packet, of at
// most 4096 bytes. A gateway or a ground station front end normally takes the space link (TC and
// TM transfer frames) and hands on the packets this way. 10025 and 10015 are the ports of
// waggle-sim, waggle's spacecraft simulator; a mission's own ports are given in the URL.
package ccsds

import (
	"context"
	"net/url"
	"slices"

	"github.com/rs/zerolog"

	plc4go "github.com/apache/plc4x/plc4go/pkg/api"
	_default "github.com/apache/plc4x/plc4go/spi/default"
	"github.com/apache/plc4x/plc4go/spi/errors"
	"github.com/apache/plc4x/plc4go/spi/options"
	"github.com/apache/plc4x/plc4go/spi/transports"
)

const (
	defaultTcpPort = "10025"
	defaultUdpPort = "10015"
)

var supportedTransportCodes = []string{"tcp", "udp"}

type Driver struct {
	_default.DefaultDriver

	log      zerolog.Logger
	_options []options.WithOption
}

func NewDriver(_options ...options.WithOption) plc4go.PlcDriver {
	driver := &Driver{
		log:      options.ExtractCustomLoggerOrDefaultToGlobal(_options...),
		_options: _options,
	}
	driver.DefaultDriver = _default.NewDefaultDriver(driver, "ccsds", "CCSDS space packets (PUS-C)", "tcp", NewTagHandler())
	return driver
}

func (d *Driver) GetSupportedTransportCodes() []string {
	return append([]string(nil), supportedTransportCodes...)
}

func (d *Driver) GetConnection(ctx context.Context, transportUrl url.URL, transports map[string]transports.Transport, driverOptions map[string][]string) (plc4go.PlcConnection, error) {
	connectionLog := d.log.With().Ctx(ctx).Str("transportUrl", transportUrl.String()).Logger()
	if !slices.Contains(supportedTransportCodes, transportUrl.Scheme) {
		return nil, errors.Errorf("the ccsds driver doesn't support the transport %s, it supports %v", transportUrl.Scheme, supportedTransportCodes)
	}
	transport, ok := transports[transportUrl.Scheme]
	if !ok {
		return nil, errors.Errorf("couldn't find transport for given transport url %#v", transportUrl)
	}
	configuration, err := ParseFromOptions(connectionLog, driverOptions)
	if err != nil {
		return nil, errors.Wrap(err, "invalid driver options")
	}
	driverOptions["defaultTcpPort"] = []string{defaultTcpPort}
	driverOptions["defaultUdpPort"] = []string{defaultUdpPort}
	connectionOptions := append(slices.Clip(d._options), options.WithCustomLogger(connectionLog))
	transportInstance, err := transport.CreateTransportInstance(transportUrl, driverOptions, connectionOptions...)
	if err != nil {
		return nil, errors.Wrapf(err, "couldn't initialize the transport for %s", transportUrl.String())
	}
	codec := NewMessageCodec(transportInstance, connectionOptions...)
	connection := NewConnection(codec, configuration, driverOptions, connectionOptions...)
	if err := connection.Connect(ctx); err != nil {
		return nil, errors.Wrap(err, "error connecting")
	}
	return connection, nil
}

func (d *Driver) Close() error {
	return nil
}
