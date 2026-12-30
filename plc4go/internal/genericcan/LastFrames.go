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
	"sync"
	"time"
)

// maxRememberedFrames bounds the identifiers whose last frame is kept. A bus uses at most 2048
// standard identifiers and, in practice, far fewer extended ones; the bound stops a faulty node
// that sends random extended identifiers from filling the memory.
const maxRememberedFrames = 8192

type lastFrame struct {
	data     []byte
	received time.Time
}

// lastFrames keeps the last data frame of every identifier, which is what a read returns.
type lastFrames struct {
	mutex  sync.Mutex
	frames map[frameKey]lastFrame
	// arrived is closed and replaced when an identifier is seen for the first time.
	arrived chan struct{}
}

func newLastFrames() *lastFrames {
	return &lastFrames{frames: map[frameKey]lastFrame{}, arrived: make(chan struct{})}
}

func (l *lastFrames) put(key frameKey, data []byte, now time.Time) {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	_, known := l.frames[key]
	if !known && len(l.frames) >= maxRememberedFrames {
		var oldest frameKey
		var oldestTime time.Time
		for candidate, frame := range l.frames {
			if oldestTime.IsZero() || frame.received.Before(oldestTime) {
				oldest, oldestTime = candidate, frame.received
			}
		}
		delete(l.frames, oldest)
	}
	l.frames[key] = lastFrame{data: data, received: now}
	if !known {
		close(l.arrived)
		l.arrived = make(chan struct{})
	}
}

// get returns the last frame of an identifier. When there is none yet it waits for the first one
// until the deadline.
func (l *lastFrames) get(ctx context.Context, key frameKey, deadline time.Time) (lastFrame, bool) {
	for {
		l.mutex.Lock()
		frame, ok := l.frames[key]
		arrived := l.arrived
		l.mutex.Unlock()
		if ok {
			return frame, true
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return lastFrame{}, false
		}
		timer := time.NewTimer(remaining)
		select {
		case <-arrived:
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return lastFrame{}, false
		}
		timer.Stop()
	}
}
