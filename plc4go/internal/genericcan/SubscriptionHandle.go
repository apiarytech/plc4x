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
	"sync"

	apiModel "github.com/apache/plc4x/plc4go/pkg/api/model"
	apiValues "github.com/apache/plc4x/plc4go/pkg/api/values"
	spiModel "github.com/apache/plc4x/plc4go/spi/model"
)

// SubscriptionHandle is one subscribed field of a CAN frame.
type SubscriptionHandle struct {
	*spiModel.DefaultPlcSubscriptionHandle
	tagName string
	tag     Tag
	tagType apiModel.PlcSubscriptionType

	// lastValue is the last value delivered, for change-of-state subscriptions.
	lastValueMutex sync.Mutex
	lastValue      *string
}

func NewSubscriptionHandle(subscriber *Subscriber, tagName string, tag Tag, tagType apiModel.PlcSubscriptionType) *SubscriptionHandle {
	handle := &SubscriptionHandle{
		tagName: tagName,
		tag:     tag,
		tagType: tagType,
	}
	handle.DefaultPlcSubscriptionHandle = spiModel.NewDefaultPlcSubscriptionHandleWithHandleToRegister(subscriber, handle)
	return handle
}

func (h *SubscriptionHandle) GetTagName() string {
	return h.tagName
}

func (h *SubscriptionHandle) GetTag() Tag {
	return h.tag
}

func (h *SubscriptionHandle) shouldPublish(value apiValues.PlcValue) bool {
	if h.tagType != apiModel.SubscriptionChangeOfState {
		return true
	}
	fingerprint := value.String()
	if value.IsRaw() && h.tag.Type == RAW {
		// A raw byte array doesn't spell its bytes out in String.
		fingerprint = string(value.GetRaw())
	}
	h.lastValueMutex.Lock()
	defer h.lastValueMutex.Unlock()
	if h.lastValue != nil && *h.lastValue == fingerprint {
		return false
	}
	h.lastValue = &fingerprint
	return true
}
