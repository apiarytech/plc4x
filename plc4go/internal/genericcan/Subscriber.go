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
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/rs/zerolog"

	apiModel "github.com/apache/plc4x/plc4go/pkg/api/model"
	apiValues "github.com/apache/plc4x/plc4go/pkg/api/values"
	"github.com/apache/plc4x/plc4go/spi/errors"
	spiModel "github.com/apache/plc4x/plc4go/spi/model"
	"github.com/apache/plc4x/plc4go/spi/options"
	"github.com/apache/plc4x/plc4go/spi/utils"
	spiValues "github.com/apache/plc4x/plc4go/spi/values"
)

// Subscriber turns CAN frames into subscription events.
//
// Nothing about subscribing goes on the bus, a subscription is a local filter. An event
// subscription gets every frame of its identifier, a change-of-state subscription only those whose
// value differs from the last one delivered. Cyclic subscriptions are refused, as in plc4j: how
// often a frame comes is up to the device that sends it.
type Subscriber struct {
	mutex     sync.RWMutex
	consumers map[*spiModel.DefaultPlcConsumerRegistration]apiModel.PlcSubscriptionEventConsumer
	handles   map[*SubscriptionHandle]struct{}

	wg sync.WaitGroup

	log      zerolog.Logger
	_options []options.WithOption
}

func NewSubscriber(_options ...options.WithOption) *Subscriber {
	return &Subscriber{
		consumers: map[*spiModel.DefaultPlcConsumerRegistration]apiModel.PlcSubscriptionEventConsumer{},
		handles:   map[*SubscriptionHandle]struct{}{},
		log:       options.ExtractCustomLoggerOrDefaultToGlobal(_options...),
		_options:  slices.Clip(_options),
	}
}

func (s *Subscriber) Subscribe(ctx context.Context, subscriptionRequest apiModel.PlcSubscriptionRequest) <-chan apiModel.PlcSubscriptionRequestResult {
	result := make(chan apiModel.PlcSubscriptionRequestResult, 1)
	s.wg.Go(func() {
		defer func() {
			if err := recover(); err != nil {
				utils.DeliverResult(s.log, result, spiModel.NewDefaultPlcSubscriptionRequestResult(subscriptionRequest, nil, errors.Errorf("panic-ed %v. Stack: %s", err, debug.Stack())))
			}
		}()
		request, ok := subscriptionRequest.(*spiModel.DefaultPlcSubscriptionRequest)
		if !ok {
			utils.DeliverResult(s.log, result, spiModel.NewDefaultPlcSubscriptionRequestResult(subscriptionRequest, nil, errors.Errorf("unsupported subscription request type %T", subscriptionRequest)))
			return
		}
		if err := ctx.Err(); err != nil {
			utils.DeliverResult(s.log, result, spiModel.NewDefaultPlcSubscriptionRequestResult(subscriptionRequest, nil, err))
			return
		}
		responseCodes := map[string]apiModel.PlcResponseCode{}
		subscriptionHandles := map[string]apiModel.PlcSubscriptionHandle{}
		placed := placer{}
		for _, tagName := range request.GetTagNames() {
			tagType := request.GetType(tagName)
			if tagType == apiModel.SubscriptionCyclic {
				responseCodes[tagName] = apiModel.PlcResponseCode_UNSUPPORTED
				continue
			}
			tag, ok := castToTag(request.GetTag(tagName))
			if ok {
				tag, ok = placed.place(tag)
			}
			if !ok {
				responseCodes[tagName] = apiModel.PlcResponseCode_INVALID_ADDRESS
				continue
			}
			handle := NewSubscriptionHandle(s, tagName, tag, tagType)
			s.mutex.Lock()
			s.handles[handle] = struct{}{}
			s.mutex.Unlock()
			responseCodes[tagName] = apiModel.PlcResponseCode_OK
			subscriptionHandles[tagName] = handle
		}
		utils.DeliverResult(s.log, result, spiModel.NewDefaultPlcSubscriptionRequestResult(
			subscriptionRequest,
			spiModel.NewDefaultPlcSubscriptionResponse(subscriptionRequest, responseCodes, subscriptionHandles, append(s._options, options.WithCustomLogger(s.log))...),
			nil,
		))
	})
	return result
}

func (s *Subscriber) Unsubscribe(ctx context.Context, unsubscriptionRequest apiModel.PlcUnsubscriptionRequest) <-chan apiModel.PlcUnsubscriptionRequestResult {
	result := make(chan apiModel.PlcUnsubscriptionRequestResult, 1)
	s.wg.Go(func() {
		defer func() {
			if err := recover(); err != nil {
				utils.DeliverResult(s.log, result, spiModel.NewDefaultPlcUnsubscriptionRequestResult(unsubscriptionRequest, nil, errors.Errorf("panic-ed %v. Stack: %s", err, debug.Stack())))
			}
		}()
		request, ok := unsubscriptionRequest.(*spiModel.DefaultPlcUnsubscriptionRequest)
		if !ok {
			utils.DeliverResult(s.log, result, spiModel.NewDefaultPlcUnsubscriptionRequestResult(unsubscriptionRequest, nil, errors.Errorf("unsupported unsubscription request type %T", unsubscriptionRequest)))
			return
		}
		s.mutex.Lock()
		for _, handle := range request.GetSubscriptionHandles() {
			if subscriptionHandle, ok := handle.(*SubscriptionHandle); ok {
				delete(s.handles, subscriptionHandle)
			}
		}
		s.mutex.Unlock()
		utils.DeliverResult(s.log, result, spiModel.NewDefaultPlcUnsubscriptionRequestResult(unsubscriptionRequest, spiModel.NewDefaultPlcUnsubscriptionResponse(unsubscriptionRequest), nil))
	})
	return result
}

func (s *Subscriber) Register(consumer apiModel.PlcSubscriptionEventConsumer, handles []apiModel.PlcSubscriptionHandle) apiModel.PlcConsumerRegistration {
	registration := spiModel.NewDefaultPlcConsumerRegistration(s, consumer, handles...)
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.consumers[registration.(*spiModel.DefaultPlcConsumerRegistration)] = consumer
	return registration
}

func (s *Subscriber) Unregister(registration apiModel.PlcConsumerRegistration) {
	defaultRegistration, ok := registration.(*spiModel.DefaultPlcConsumerRegistration)
	if !ok {
		return
	}
	s.mutex.Lock()
	defer s.mutex.Unlock()
	delete(s.consumers, defaultRegistration)
}

// Close drops every subscription and waits for in-flight requests.
func (s *Subscriber) Close() {
	s.mutex.Lock()
	s.consumers = map[*spiModel.DefaultPlcConsumerRegistration]apiModel.PlcSubscriptionEventConsumer{}
	s.handles = map[*SubscriptionHandle]struct{}{}
	s.mutex.Unlock()
	s.wg.Wait()
}

type delivery struct {
	handle    *SubscriptionHandle
	consumers []apiModel.PlcSubscriptionEventConsumer
}

func (s *Subscriber) deliveries() []delivery {
	s.mutex.RLock()
	defer s.mutex.RUnlock()
	byHandle := map[*SubscriptionHandle][]apiModel.PlcSubscriptionEventConsumer{}
	var order []*SubscriptionHandle
	for registration, consumer := range s.consumers {
		for _, handle := range registration.GetSubscriptionHandles() {
			subscriptionHandle, ok := handle.(*SubscriptionHandle)
			if !ok {
				continue
			}
			if _, active := s.handles[subscriptionHandle]; !active {
				continue
			}
			if _, seen := byHandle[subscriptionHandle]; !seen {
				order = append(order, subscriptionHandle)
			}
			byHandle[subscriptionHandle] = append(byHandle[subscriptionHandle], consumer)
		}
	}
	result := make([]delivery, 0, len(order))
	for _, handle := range order {
		result = append(result, delivery{handle: handle, consumers: byHandle[handle]})
	}
	return result
}

// publish hands one frame to the handles it matches. It runs on the codec's receive loop, so
// consumers should hand slow work off.
func (s *Subscriber) publish(key frameKey, data []byte) {
	for _, d := range s.deliveries() {
		if d.handle.tag.key() != key {
			continue
		}
		code := apiModel.PlcResponseCode_OK
		value, err := d.handle.tag.decode(data)
		if err != nil {
			code, value = apiModel.PlcResponseCode_INVALID_DATA, spiValues.NewPlcNULL()
		}
		if !d.handle.shouldPublish(value) {
			continue
		}
		event := s.buildEvent(d.handle, code, value)
		for _, consumer := range d.consumers {
			consumer(&event)
		}
	}
}

func (s *Subscriber) buildEvent(handle *SubscriptionHandle, code apiModel.PlcResponseCode, value apiValues.PlcValue) spiModel.DefaultPlcSubscriptionEvent {
	tagName := handle.tagName
	event := spiModel.NewDefaultPlcSubscriptionEvent(
		nil,
		map[string]apiModel.PlcTag{tagName: handle.tag},
		map[string]apiModel.PlcSubscriptionType{tagName: handle.tagType},
		map[string]time.Duration{tagName: 0},
		map[string]apiModel.PlcResponseCode{tagName: code},
		map[string]apiValues.PlcValue{tagName: value},
		append(s._options, options.WithCustomLogger(s.log))...,
	)
	return *event.(*spiModel.DefaultPlcSubscriptionEvent)
}
