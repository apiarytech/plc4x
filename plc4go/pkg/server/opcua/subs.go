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

package opcua

// Subscriptions (OPC 10000-4, 5.13 and 5.14): monitored items sample their
// node's attribute, queue data changes, and each subscription's publishing
// cycle sends them, or a keep-alive, in answer to the client's Publish
// requests.

import (
	"math"
	"reflect"
	"time"
)

// Subscription limits.
const (
	uaTick           = 50 * time.Millisecond // how often items are sampled and cycles run
	uaMinSampling    = 100 * time.Millisecond
	uaMaxSampling    = time.Hour
	uaMinPublishing  = 100 * time.Millisecond
	uaMaxPublishing  = time.Hour
	uaMaxSubs        = 10   // subscriptions a session holds
	uaMaxItems       = 2000 // monitored items a session holds
	uaMaxQueue       = 100  // a monitored item's queue
	uaMaxPublishReqs = 10   // Publish requests a session holds
	uaMaxRetransmit  = 10   // notification messages kept for Republish
	uaMaxKeepAlive   = 10000
)

// uaPublishReq is a Publish request waiting for a notification.
type uaPublishReq struct {
	requestID uint32
	handle    uint32
	received  time.Time
	timeout   time.Duration
	acks      []uint32 // the results of its acknowledgements
}

// uaMessage is a sent notification message, kept for Republish.
type uaMessage struct {
	seq  uint32
	time time.Time
	data []byte // the NotificationData array, encoded
}

// uaSub is a subscription.
type uaSub struct {
	id         uint32
	interval   time.Duration
	lifetime   uint32
	keepAlive  uint32
	maxNotif   uint32
	enabled    bool
	next       time.Time
	keepAlives uint32 // cycles without a message
	lifetimes  uint32 // cycles without a Publish request
	seq        uint32 // the last notification message's
	sentFirst  bool
	late       bool // a message is due and no Publish request waits
	items      map[uint32]*uaItem
	order      []uint32 // item ids, in creation order
	retransmit []uaMessage
}

// uaItem is a monitored item.
type uaItem struct {
	id            uint32
	handle        uint32
	rv            readValueID
	mode          uint32 // 0 disabled, 1 sampling, 2 reporting
	which         uint32 // timestamps to return
	sampling      time.Duration
	next          time.Time
	queueSize     uint32
	discardOldest bool
	trigger       uint32  // 0 status, 1 status and value, 2 and source timestamp
	deadband      float64 // absolute; 0 none
	last          uaDataValue
	hasLast       bool
	queue         []uaDataValue
}

// reviseSub revises a subscription's timing: the publishing interval, the
// lifetime and keep-alive counts.
func reviseSub(interval float64, lifetime, keepAlive uint32) (time.Duration, uint32, uint32) {
	d := uaMinPublishing
	if !math.IsNaN(interval) && interval > 0 {
		d = time.Duration(min(interval, float64(uaMaxPublishing/time.Millisecond)) * float64(time.Millisecond))
	}
	d = min(max(d, uaMinPublishing), uaMaxPublishing)
	if keepAlive == 0 {
		keepAlive = 10
	}
	keepAlive = min(keepAlive, uaMaxKeepAlive)
	lifetime = max(lifetime, 3*keepAlive)
	return d, lifetime, keepAlive
}

func (s *Server) createSubscription(ss *uaSession, hdr uaRequestHeader, d *uaDec) []byte {
	interval := d.f64()
	lifetime, keepAlive, maxNotif := d.u32(), d.u32(), d.u32()
	enabled := d.boolean()
	d.u8() // priority
	if d.err != nil {
		return uaFault(hdr.handle, uaBadDecodingError)
	}
	if len(ss.subs) >= uaMaxSubs {
		return uaFault(hdr.handle, uaBadTooManySubscriptions)
	}
	sub := &uaSub{id: s.newID(), maxNotif: maxNotif, enabled: enabled, items: map[uint32]*uaItem{}}
	sub.interval, sub.lifetime, sub.keepAlive = reviseSub(interval, lifetime, keepAlive)
	sub.next = time.Now().Add(sub.interval)
	ss.subs[sub.id] = sub
	e := uaResponse(790, hdr.handle)
	e.u32(sub.id)
	e.f64(float64(sub.interval) / float64(time.Millisecond))
	e.u32(sub.lifetime)
	e.u32(sub.keepAlive)
	return e.b
}

func (s *Server) modifySubscription(ss *uaSession, hdr uaRequestHeader, d *uaDec) []byte {
	id := d.u32()
	interval := d.f64()
	lifetime, keepAlive, maxNotif := d.u32(), d.u32(), d.u32()
	d.u8()
	if d.err != nil {
		return uaFault(hdr.handle, uaBadDecodingError)
	}
	sub := ss.subs[id]
	if sub == nil {
		return uaFault(hdr.handle, uaBadSubscriptionIDInvalid)
	}
	sub.interval, sub.lifetime, sub.keepAlive = reviseSub(interval, lifetime, keepAlive)
	sub.maxNotif = maxNotif
	sub.next = time.Now().Add(sub.interval)
	e := uaResponse(796, hdr.handle)
	e.f64(float64(sub.interval) / float64(time.Millisecond))
	e.u32(sub.lifetime)
	e.u32(sub.keepAlive)
	return e.b
}

func (s *Server) setPublishingMode(ss *uaSession, hdr uaRequestHeader, d *uaDec) []byte {
	enabled := d.boolean()
	ids := d.u32s()
	if d.err != nil {
		return uaFault(hdr.handle, uaBadDecodingError)
	}
	if len(ids) == 0 {
		return uaFault(hdr.handle, uaBadNothingToDo)
	}
	results := make([]uint32, len(ids))
	for i, id := range ids {
		if sub := ss.subs[id]; sub != nil {
			sub.enabled = enabled
		} else {
			results[i] = uaBadSubscriptionIDInvalid
		}
	}
	e := uaResponse(802, hdr.handle)
	e.statuses(results)
	e.noDiags()
	return e.b
}

func (s *Server) deleteSubscriptions(ss *uaSession, hdr uaRequestHeader, d *uaDec) []byte {
	ids := d.u32s()
	if d.err != nil {
		return uaFault(hdr.handle, uaBadDecodingError)
	}
	if len(ids) == 0 {
		return uaFault(hdr.handle, uaBadNothingToDo)
	}
	results := make([]uint32, len(ids))
	for i, id := range ids {
		if ss.subs[id] != nil {
			delete(ss.subs, id)
		} else {
			results[i] = uaBadSubscriptionIDInvalid
		}
	}
	if len(ss.subs) == 0 {
		s.endSession(ss, uaBadNoSubscription)
	}
	e := uaResponse(850, hdr.handle)
	e.statuses(results)
	e.noDiags()
	return e.b
}

// uaItemParams are a monitored item's requested parameters.
type uaItemParams struct {
	handle        uint32
	sampling      float64
	filter        uaExtObj
	queueSize     uint32
	discardOldest bool
}

func decodeItemParams(d *uaDec) uaItemParams {
	return uaItemParams{d.u32(), d.f64(), d.extObj(), d.u32(), d.boolean()}
}

// apply sets an item's parameters, revised; a filter it cannot apply is
// refused.
func (it *uaItem) apply(p uaItemParams, sub *uaSub) uint32 {
	trigger, deadband := uint32(1), 0.0
	switch {
	case p.filter.typeID.null():
	case p.filter.typeID == uaNum(0, 724): // DataChangeFilter
		if it.rv.attr != uaAttrValue {
			return uaBadFilterNotAllowed
		}
		f := &uaDec{b: p.filter.body}
		trigger = f.u32()
		kind := f.u32()
		value := f.f64()
		if f.err != nil || trigger > 2 {
			return uaBadMonitoredItemFilterUnsupp
		}
		switch kind {
		case 0:
		case 1:
			if math.IsNaN(value) || value < 0 {
				return uaBadMonitoredItemFilterUnsupp
			}
			deadband = value
		default: // percent needs an EURange the variables have not
			return uaBadMonitoredItemFilterUnsupp
		}
	default:
		return uaBadFilterNotAllowed
	}
	it.handle, it.trigger, it.deadband = p.handle, trigger, deadband
	switch {
	case p.sampling < 0 || math.IsNaN(p.sampling):
		it.sampling = sub.interval
	default:
		it.sampling = time.Duration(min(p.sampling, float64(uaMaxSampling/time.Millisecond)) * float64(time.Millisecond))
	}
	it.sampling = min(max(it.sampling, uaMinSampling), uaMaxSampling)
	it.queueSize = min(max(p.queueSize, 1), uaMaxQueue)
	it.discardOldest = p.discardOldest
	if uint32(len(it.queue)) > it.queueSize {
		it.queue = it.queue[uint32(len(it.queue))-it.queueSize:]
	}
	return uaGood
}

// itemCount is how many monitored items a session has.
func (ss *uaSession) itemCount() int {
	n := 0
	for _, sub := range ss.subs {
		n += len(sub.items)
	}
	return n
}

func (s *Server) createMonitoredItems(u *uaConn, ss *uaSession, hdr uaRequestHeader, d *uaDec) []byte {
	sub := ss.subs[d.u32()]
	which := d.u32()
	n := d.count(20)
	if d.err != nil {
		return uaFault(hdr.handle, uaBadDecodingError)
	}
	switch {
	case sub == nil:
		return uaFault(hdr.handle, uaBadSubscriptionIDInvalid)
	case which > 3:
		return uaFault(hdr.handle, uaBadTimestampsToReturnInvalid)
	case n == 0:
		return uaFault(hdr.handle, uaBadNothingToDo)
	case n > uaMaxOperations:
		return uaFault(hdr.handle, uaBadTooManyOperations)
	}
	e := uaResponse(754, hdr.handle)
	e.count(n)
	now := time.Now()
	for range n {
		rv := decodeReadValueID(d)
		mode := d.u32()
		p := decodeItemParams(d)
		if d.err != nil {
			return uaFault(hdr.handle, uaBadDecodingError)
		}
		it := &uaItem{rv: rv, mode: mode, which: which, next: now}
		status := uint32(uaGood)
		if node := s.space.node(rv.node); node == nil {
			status = uaBadNodeIDUnknown
		} else if _, ok := s.readAttribute(node, rv.attr, ss, u); !ok {
			status = uaBadAttributeIDInvalid
		} else if mode > 2 {
			status = uaBadMonitoringModeInvalid
		} else if rv.indexRange != "" {
			if _, _, err := uaIndexRange(rv.indexRange); err != nil {
				status = uaBadIndexRangeInvalid
			}
		} else if rv.encoding.name != "" {
			status = uaBadDataEncodingInvalid
		}
		if status == uaGood && ss.itemCount() >= uaMaxItems {
			status = uaBadTooManyMonitoredItems
		}
		if status == uaGood {
			status = it.apply(p, sub)
		}
		if status != uaGood {
			e.u32(status)
			e.u32(0)
			e.f64(0)
			e.u32(0)
			e.nullExtObj()
			continue
		}
		it.id = s.newID()
		sub.items[it.id] = it
		sub.order = append(sub.order, it.id)
		e.u32(uaGood)
		e.u32(it.id)
		e.f64(float64(it.sampling) / float64(time.Millisecond))
		e.u32(it.queueSize)
		e.nullExtObj()
	}
	e.noDiags()
	return e.b
}

func (s *Server) modifyMonitoredItems(ss *uaSession, hdr uaRequestHeader, d *uaDec) []byte {
	sub := ss.subs[d.u32()]
	which := d.u32()
	n := d.count(20)
	if d.err != nil {
		return uaFault(hdr.handle, uaBadDecodingError)
	}
	switch {
	case sub == nil:
		return uaFault(hdr.handle, uaBadSubscriptionIDInvalid)
	case which > 3:
		return uaFault(hdr.handle, uaBadTimestampsToReturnInvalid)
	case n == 0:
		return uaFault(hdr.handle, uaBadNothingToDo)
	}
	e := uaResponse(766, hdr.handle)
	e.count(n)
	for range n {
		id := d.u32()
		p := decodeItemParams(d)
		if d.err != nil {
			return uaFault(hdr.handle, uaBadDecodingError)
		}
		it := sub.items[id]
		status := uint32(uaBadMonitoredItemIDInvalid)
		if it != nil {
			status = it.apply(p, sub)
			it.which = which
		}
		e.u32(status)
		if status != uaGood {
			e.f64(0)
			e.u32(0)
		} else {
			e.f64(float64(it.sampling) / float64(time.Millisecond))
			e.u32(it.queueSize)
		}
		e.nullExtObj()
	}
	e.noDiags()
	return e.b
}

func (s *Server) setMonitoringMode(ss *uaSession, hdr uaRequestHeader, d *uaDec) []byte {
	sub := ss.subs[d.u32()]
	mode := d.u32()
	ids := d.u32s()
	if d.err != nil {
		return uaFault(hdr.handle, uaBadDecodingError)
	}
	switch {
	case sub == nil:
		return uaFault(hdr.handle, uaBadSubscriptionIDInvalid)
	case mode > 2:
		return uaFault(hdr.handle, uaBadMonitoringModeInvalid)
	case len(ids) == 0:
		return uaFault(hdr.handle, uaBadNothingToDo)
	}
	results := make([]uint32, len(ids))
	for i, id := range ids {
		it := sub.items[id]
		if it == nil {
			results[i] = uaBadMonitoredItemIDInvalid
			continue
		}
		if it.mode != mode {
			if mode == 0 {
				it.queue = nil
			}
			if it.mode == 0 {
				it.hasLast = false // report the value it has now
				it.next = time.Now()
			}
		}
		it.mode = mode
	}
	e := uaResponse(772, hdr.handle)
	e.statuses(results)
	e.noDiags()
	return e.b
}

func (s *Server) deleteMonitoredItems(ss *uaSession, hdr uaRequestHeader, d *uaDec) []byte {
	sub := ss.subs[d.u32()]
	ids := d.u32s()
	if d.err != nil {
		return uaFault(hdr.handle, uaBadDecodingError)
	}
	switch {
	case sub == nil:
		return uaFault(hdr.handle, uaBadSubscriptionIDInvalid)
	case len(ids) == 0:
		return uaFault(hdr.handle, uaBadNothingToDo)
	}
	results := make([]uint32, len(ids))
	for i, id := range ids {
		if sub.items[id] == nil {
			results[i] = uaBadMonitoredItemIDInvalid
			continue
		}
		delete(sub.items, id)
		for j, x := range sub.order {
			if x == id {
				sub.order = append(sub.order[:j], sub.order[j+1:]...)
				break
			}
		}
	}
	e := uaResponse(784, hdr.handle)
	e.statuses(results)
	e.noDiags()
	return e.b
}

// publishRequest takes a Publish request: answered now when a subscription
// is late, else kept for the next message. nil: kept.
func (s *Server) publishRequest(u *uaConn, ss *uaSession, requestID uint32, hdr uaRequestHeader, d *uaDec) []byte {
	n := d.count(8)
	req := uaPublishReq{requestID: requestID, handle: hdr.handle, received: time.Now(), timeout: hdr.timeout}
	for range n {
		sub := ss.subs[d.u32()]
		seq := d.u32()
		switch {
		case sub == nil:
			req.acks = append(req.acks, uaBadSubscriptionIDInvalid)
		case sub.ack(seq):
			req.acks = append(req.acks, uaGood)
		default:
			req.acks = append(req.acks, uaBadSequenceNumberUnknown)
		}
	}
	if d.err != nil {
		return uaFault(hdr.handle, uaBadDecodingError)
	}
	if len(ss.subs) == 0 {
		return uaFault(hdr.handle, uaBadNoSubscription)
	}
	for _, sub := range ss.subs {
		sub.lifetimes = 0
	}
	for _, id := range sortedSubs(ss) {
		if sub := ss.subs[id]; sub.late {
			sub.late = false
			return s.message(sub, req, time.Now())
		}
	}
	ss.publish = append(ss.publish, req)
	if len(ss.publish) > uaMaxPublishReqs {
		old := ss.publish[0]
		ss.publish = ss.publish[1:]
		s.queue(u, old.requestID, uaFault(old.handle, uaBadTooManyPublishRequests))
	}
	return nil
}

// sortedSubs are a session's subscription ids, oldest first.
func sortedSubs(ss *uaSession) []uint32 {
	ids := make([]uint32, 0, len(ss.subs))
	for id := range ss.subs {
		ids = append(ids, id)
	}
	for i := 1; i < len(ids); i++ {
		for j := i; j > 0 && ids[j] < ids[j-1]; j-- {
			ids[j], ids[j-1] = ids[j-1], ids[j]
		}
	}
	return ids
}

// ack drops an acknowledged message from the retransmission queue.
func (sub *uaSub) ack(seq uint32) bool {
	for i, m := range sub.retransmit {
		if m.seq == seq {
			sub.retransmit = append(sub.retransmit[:i], sub.retransmit[i+1:]...)
			return true
		}
	}
	return false
}

// pending says whether a subscription has notifications to send.
func (sub *uaSub) pending() bool {
	if !sub.enabled {
		return false
	}
	for _, it := range sub.items {
		if len(it.queue) > 0 {
			return true
		}
	}
	return false
}

// message answers a Publish request with a subscription's notifications,
// or a keep-alive when it has none; s.mu is held.
func (s *Server) message(sub *uaSub, req uaPublishReq, now time.Time) []byte {
	sub.keepAlives, sub.lifetimes, sub.sentFirst = 0, 0, true
	var data []byte
	more := false
	seq := sub.seq + 1
	if seq == 0 {
		seq = 1
	}
	if sub.pending() {
		n := &uaEnc{}
		var count int
		body := &uaEnc{}
		for _, id := range sub.order {
			it := sub.items[id]
			for len(it.queue) > 0 {
				if sub.maxNotif != 0 && uint32(count) >= sub.maxNotif {
					more = true
					break
				}
				body.u32(it.handle)
				body.dataValue(it.queue[0])
				it.queue = it.queue[1:]
				count++
			}
		}
		n.count(count)
		n.b = append(n.b, body.b...)
		n.noDiags()
		list := &uaEnc{}
		list.count(1)
		list.extObj(811, n.b)
		data = list.b
		sub.seq = seq
		sub.retransmit = append(sub.retransmit, uaMessage{seq, now, data})
		if len(sub.retransmit) > uaMaxRetransmit {
			sub.retransmit = sub.retransmit[1:]
		}
		sub.late = more
	}
	e := uaResponse(829, req.handle)
	e.u32(sub.id)
	e.count(len(sub.retransmit))
	for _, m := range sub.retransmit {
		e.u32(m.seq)
	}
	e.boolean(more)
	e.u32(seq)
	e.time(now)
	if data == nil {
		e.count(0) // a keep-alive
	} else {
		e.b = append(e.b, data...)
	}
	e.statuses(req.acks)
	e.noDiags()
	return e.b
}

func (s *Server) republish(ss *uaSession, hdr uaRequestHeader, d *uaDec) []byte {
	sub := ss.subs[d.u32()]
	seq := d.u32()
	if d.err != nil {
		return uaFault(hdr.handle, uaBadDecodingError)
	}
	if sub == nil {
		return uaFault(hdr.handle, uaBadSubscriptionIDInvalid)
	}
	for _, m := range sub.retransmit {
		if m.seq == seq {
			e := uaResponse(835, hdr.handle)
			e.u32(m.seq)
			e.time(m.time)
			e.b = append(e.b, m.data...)
			return e.b
		}
	}
	return uaFault(hdr.handle, uaBadMessageNotAvailable)
}

// runSubscriptions samples the monitored items that are due, runs the
// publishing cycles that are, answers Publish requests past their timeout
// and ends idle sessions.
func (s *Server) runSubscriptions(now time.Time) {
	s.mu.Lock()
	s.expireSessions(now)
	for _, ss := range s.sessions {
		kept := ss.publish[:0]
		for _, p := range ss.publish {
			if p.timeout > 0 && now.Sub(p.received) > p.timeout {
				s.queue(ss.conn, p.requestID, uaFault(p.handle, uaBadTimeout))
			} else {
				kept = append(kept, p)
			}
		}
		ss.publish = kept
		for _, id := range sortedSubs(ss) {
			sub := ss.subs[id]
			for _, iid := range sub.order {
				if it := sub.items[iid]; it.mode != 0 && !now.Before(it.next) {
					s.sample(ss, it, now)
				}
			}
			if now.Before(sub.next) {
				continue
			}
			sub.next = sub.next.Add(sub.interval)
			if sub.next.Before(now) {
				sub.next = now.Add(sub.interval)
			}
			s.cycle(ss, sub, now)
		}
	}
	s.mu.Unlock()
	s.flush()
}

// cycle is one publishing cycle of a subscription; s.mu is held.
func (s *Server) cycle(ss *uaSession, sub *uaSub, now time.Time) {
	due := sub.pending()
	if !due {
		sub.keepAlives++
		due = sub.keepAlives >= sub.keepAlive || !sub.sentFirst
	}
	if !due {
		return
	}
	if len(ss.publish) > 0 && ss.conn != nil {
		req := ss.publish[0]
		ss.publish = ss.publish[1:]
		s.queue(ss.conn, req.requestID, s.message(sub, req, now))
		return
	}
	sub.late = true
	sub.lifetimes++
	if sub.lifetimes >= sub.lifetime {
		delete(ss.subs, sub.id) // the client stopped asking: the subscription ends
	}
}

// sample samples a monitored item and queues a change; s.mu is held.
func (s *Server) sample(ss *uaSession, it *uaItem, now time.Time) {
	it.next = now.Add(it.sampling)
	dv := s.readOne(it.rv, 2, ss, ss.conn)
	if it.hasLast && !changed(it.last, dv, it.trigger, it.deadband) {
		return
	}
	it.last, it.hasLast = dv, true
	if it.mode != 2 {
		return
	}
	out := uaTimestamps(dv, it.which, it.rv.attr == uaAttrValue)
	if uint32(len(it.queue)) >= it.queueSize {
		if it.discardOldest {
			it.queue = it.queue[1:]
		} else {
			it.queue = it.queue[:len(it.queue)-1]
		}
	}
	it.queue = append(it.queue, out)
}

// changed says whether a sample differs from the last as the trigger and
// deadband count it.
func changed(last, now uaDataValue, trigger uint32, deadband float64) bool {
	if last.status != now.status {
		return true
	}
	if trigger == 0 {
		return false
	}
	if trigger == 2 && !last.source.Equal(now.source) {
		return true
	}
	if (last.value == nil) != (now.value == nil) {
		return true
	}
	if last.value == nil {
		return false
	}
	a, b := *last.value, *now.value
	if deadband > 0 && !a.array && !b.array {
		x, ok1 := uaFloat64(a.value)
		y, ok2 := uaFloat64(b.value)
		if ok1 && ok2 {
			return math.Abs(x-y) > deadband
		}
	}
	return !reflect.DeepEqual(a, b)
}
