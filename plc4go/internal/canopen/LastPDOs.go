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

package canopen

import (
	"context"
	"sync"
	"time"

	readWriteModel "github.com/apache/plc4x/plc4go/protocols/canopen/readwrite/model"
)

type pdoKey struct {
	service readWriteModel.CANOpenService
	node    uint8
}

type lastPDO struct {
	data     []byte
	received time.Time
}

// lastPDOs keeps the last PDO of each kind and node, at most 8 kinds of 127 nodes.
type lastPDOs struct {
	mutex sync.Mutex
	pdos  map[pdoKey]lastPDO
	// arrived is closed and replaced when a PDO is seen for the first time.
	arrived chan struct{}
}

func newLastPDOs() *lastPDOs {
	return &lastPDOs{pdos: map[pdoKey]lastPDO{}, arrived: make(chan struct{})}
}

func (l *lastPDOs) put(key pdoKey, data []byte) {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	_, known := l.pdos[key]
	l.pdos[key] = lastPDO{data: data, received: time.Now()}
	if !known {
		close(l.arrived)
		l.arrived = make(chan struct{})
	}
}

// get returns the last PDO. When there is none yet it waits for the first one until the deadline.
func (l *lastPDOs) get(ctx context.Context, key pdoKey, deadline time.Time) (lastPDO, bool) {
	for {
		l.mutex.Lock()
		pdo, ok := l.pdos[key]
		arrived := l.arrived
		l.mutex.Unlock()
		if ok {
			return pdo, true
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return lastPDO{}, false
		}
		timer := time.NewTimer(remaining)
		select {
		case <-arrived:
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return lastPDO{}, false
		}
		timer.Stop()
	}
}
