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

// The OPC UA server's services: discovery, sessions, Browse, Read and
// Write (subscriptions are in subs.go).

import (
	"crypto/rand"
	"encoding/binary"
	"net/url"
	"os"
	"reflect"
	"slices"
	"time"
)

// Service limits.
const (
	uaMaxOperations  = 10000 // nodes in one Read, Write, Browse ...
	uaMaxCPs         = 10    // browse continuation points a session holds
	uaMinSession     = 10 * time.Second
	uaMaxSession     = time.Hour
	uaDefaultSession = time.Minute
)

// uaSession is a client's session.
type uaSession struct {
	id        uaNodeID
	token     uaNodeID
	name      string
	timeout   time.Duration
	last      time.Time
	conn      *uaConn // nil while no channel carries it
	clientDER []byte
	nonce     []byte // the last server nonce
	activated bool
	user      string // "" anonymous
	readOnly  bool
	subs      map[uint32]*uaSub
	publish   []uaPublishReq
	cps       map[string][]uaBrowseRef
}

// mayWrite says whether the session's user may write.
func (ss *uaSession) mayWrite() bool { return ss.activated && !ss.readOnly }

// uaOut is a response to send once s.mu is released.
type uaOut struct {
	conn      *uaConn
	requestID uint32
	body      []byte
}

// queue adds a response to send; s.mu is held.
func (s *Server) queue(u *uaConn, requestID uint32, body []byte) {
	if u != nil {
		s.outbox = append(s.outbox, uaOut{u, requestID, body})
	}
}

// flush sends the queued responses.
func (s *Server) flush() {
	s.mu.Lock()
	out := s.outbox
	s.outbox = nil
	s.mu.Unlock()
	for _, o := range out {
		if err := o.conn.reply(o.requestID, o.body); err != nil {
			_ = o.conn.conn.Close()
		}
	}
}

// detach takes a closed connection's sessions off it; s.mu is held.
func (s *Server) detach(u *uaConn) {
	for _, ss := range s.sessions {
		if ss.conn == u {
			ss.conn = nil
			ss.publish = nil
		}
	}
}

// service answers a request: the response, or nil for a Publish that waits.
func (s *Server) service(u *uaConn, requestID uint32, typ uint32, hdr uaRequestHeader, d *uaDec) []byte {
	defer s.flush()
	if typ == 467 {
		return s.activateSession(u, hdr, d)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch typ {
	case 422:
		return s.findServers(u, hdr, d)
	case 428:
		return s.getEndpoints(u, hdr, d)
	case 461:
		return s.createSession(u, hdr, d)
	}
	if typ == 473 { // a session may be closed before it is activated
		ss := s.sessions[hdr.token.String()]
		if ss == nil || ss.conn != u {
			return uaFault(hdr.handle, uaBadSessionIDInvalid)
		}
		return s.closeSession(ss, hdr, d)
	}
	ss, status := s.session(u, hdr)
	if status != uaGood {
		return uaFault(hdr.handle, status)
	}
	switch typ {
	case 479: // Cancel: nothing to cancel
		e := uaResponse(480+2, hdr.handle)
		e.u32(0)
		return e.b
	case 527:
		return s.browse(ss, hdr, d)
	case 533:
		return s.browseNext(ss, hdr, d)
	case 554:
		return s.translate(hdr, d)
	case 560:
		return s.registerNodes(hdr, d)
	case 566:
		return uaResponse(569, hdr.handle).b
	case 631:
		return s.read(u, ss, hdr, d)
	case 673:
		return s.write(u, ss, hdr, d)
	case 787:
		return s.createSubscription(ss, hdr, d)
	case 793:
		return s.modifySubscription(ss, hdr, d)
	case 799:
		return s.setPublishingMode(ss, hdr, d)
	case 847:
		return s.deleteSubscriptions(ss, hdr, d)
	case 751:
		return s.createMonitoredItems(u, ss, hdr, d)
	case 763:
		return s.modifyMonitoredItems(ss, hdr, d)
	case 769:
		return s.setMonitoringMode(ss, hdr, d)
	case 781:
		return s.deleteMonitoredItems(ss, hdr, d)
	case 826:
		return s.publishRequest(u, ss, requestID, hdr, d)
	case 832:
		return s.republish(ss, hdr, d)
	}
	return uaFault(hdr.handle, uaBadServiceUnsupported)
}

// uaResponse starts a response: its type id and header.
func uaResponse(typ, handle uint32) *uaEnc {
	e := &uaEnc{}
	e.nodeID(uaNum(0, typ))
	encodeUAResponseHeader(e, handle, uaGood)
	return e
}

// session is the activated session a request names, on this channel;
// s.mu is held.
func (s *Server) session(u *uaConn, hdr uaRequestHeader) (*uaSession, uint32) {
	ss := s.sessions[hdr.token.String()]
	if ss == nil || ss.conn != u {
		return nil, uaBadSessionIDInvalid
	}
	if !ss.activated {
		return nil, uaBadSessionNotActivated
	}
	ss.last = time.Now()
	return ss, uaGood
}

// endpointURL is the URL the client reached the server at.
func (u *uaConn) endpointURL() string {
	return "opc.tcp://" + u.conn.LocalAddr().String()
}

// application is the server's ApplicationDescription; s.mu is held.
func (s *Server) application(e *uaEnc, u *uaConn) {
	host, _ := os.Hostname()
	e.str(s.appURI)
	e.str(uaProductURI)
	e.text(host + " OPC UA (" + s.name + ")")
	e.u32(0) // Server
	e.nullStr()
	e.nullStr()
	e.strs([]string{u.endpointURL()})
}

// endpoints writes the server's EndpointDescriptions; s.mu is held.
func (s *Server) writeEndpoints(e *uaEnc, u *uaConn) {
	e.count(len(s.endpoints))
	for _, ep := range s.endpoints {
		e.str(u.endpointURL())
		s.application(e, u)
		if s.pki != nil {
			e.bytes(s.pki.certDER)
		} else {
			e.bytes(nil)
		}
		e.u32(ep.mode)
		e.str(ep.policy)
		var tokens int
		if s.anonymous != "off" {
			tokens++
		}
		users := s.users != "" && ep.mode == uaModeSignAndEncrypt
		if users {
			tokens++
		}
		e.count(tokens)
		if s.anonymous != "off" {
			e.str(uaPolicyIDAnon)
			e.u32(0)
			e.nullStr()
			e.nullStr()
			e.nullStr()
		}
		if users {
			e.str(uaPolicyIDUser)
			e.u32(1)
			e.nullStr()
			e.nullStr()
			e.nullStr() // the channel's policy encrypts the password
		}
		e.str(uaTransportUA)
		switch ep.mode {
		case uaModeNone:
			e.u8(0)
		case uaModeSign:
			e.u8(50)
		default:
			e.u8(100)
		}
	}
}

func (s *Server) findServers(u *uaConn, hdr uaRequestHeader, d *uaDec) []byte {
	e := uaResponse(425, hdr.handle)
	e.count(1)
	s.application(e, u)
	return e.b
}

func (s *Server) getEndpoints(u *uaConn, hdr uaRequestHeader, d *uaDec) []byte {
	d.str()  // endpoint URL
	d.strs() // locales
	profiles := d.strs()
	if d.err != nil {
		return uaFault(hdr.handle, uaBadDecodingError)
	}
	e := uaResponse(431, hdr.handle)
	if len(profiles) > 0 && !slices.Contains(profiles, uaTransportUA) {
		e.count(0)
		return e.b
	}
	s.writeEndpoints(e, u)
	return e.b
}

// secure says whether the channel signs (and perhaps encrypts).
func (u *uaConn) secure() bool { return u.policy != uaPolicyNone && u.policy != "" }

func (s *Server) createSession(u *uaConn, hdr uaRequestHeader, d *uaDec) []byte {
	appURI := d.str()
	d.str()       // product URI
	d.localized() // application name
	d.u32()       // application type
	d.str()       // gateway server URI
	d.str()       // discovery profile URI
	d.strs()      // discovery URLs
	d.str()       // server URI
	d.str()       // endpoint URL
	name := d.str()
	clientNonce := d.bytes()
	clientCert := d.bytes()
	timeout := time.Duration(d.f64() * float64(time.Millisecond))
	d.u32() // max response size
	if d.err != nil {
		return uaFault(hdr.handle, uaBadDecodingError)
	}
	if u.secure() {
		if string(clientCert) != string(u.clientDER) {
			return uaFault(hdr.handle, uaBadSecurityChecksFailed)
		}
		if len(clientNonce) < uaNonceLen {
			return uaFault(hdr.handle, uaBadNonceInvalid)
		}
		if len(u.clientCert.URIs) > 0 && !slices.ContainsFunc(u.clientCert.URIs, func(x *url.URL) bool { return x.String() == appURI }) {
			return uaFault(hdr.handle, uaBadCertificateUriInvalid)
		}
	}
	s.expireSessions(time.Now())
	if len(s.sessions) >= uaMaxSessions {
		return uaFault(hdr.handle, uaBadTooManySessions)
	}
	if timeout <= 0 {
		timeout = uaDefaultSession
	}
	timeout = min(max(timeout, uaMinSession), uaMaxSession)
	ss := &uaSession{id: uaOpaque(1, uaNonce()[:16]), token: uaOpaque(1, uaNonce()), name: name, timeout: timeout,
		last: time.Now(), conn: u, clientDER: clientCert, nonce: uaNonce(), subs: map[uint32]*uaSub{}, cps: map[string][]uaBrowseRef{}}
	s.sessions[ss.token.String()] = ss
	e := uaResponse(464, hdr.handle)
	e.nodeID(ss.id)
	e.nodeID(ss.token)
	e.f64(float64(timeout / time.Millisecond))
	e.bytes(ss.nonce)
	if s.pki != nil {
		e.bytes(s.pki.certDER)
	} else {
		e.bytes(nil)
	}
	s.writeEndpoints(e, u)
	e.count(0) // software certificates
	if u.secure() {
		sig, err := uaRSASign(s.pki.key, append(append([]byte{}, clientCert...), clientNonce...))
		if err != nil {
			delete(s.sessions, ss.token.String())
			return uaFault(hdr.handle, uaBadInternalError)
		}
		e.str(uaRSASHA256)
		e.bytes(sig)
	} else {
		e.nullStr()
		e.bytes(nil)
	}
	e.u32(uaMaxMessage)
	return e.b
}

// expireSessions ends the sessions idle past their timeout; s.mu is held.
func (s *Server) expireSessions(now time.Time) {
	for k, ss := range s.sessions {
		if now.Sub(ss.last) > ss.timeout {
			s.endSession(ss, uaBadSessionClosed)
			delete(s.sessions, k)
		}
	}
}

// endSession answers a session's waiting Publish requests with status;
// s.mu is held.
func (s *Server) endSession(ss *uaSession, status uint32) {
	for _, p := range ss.publish {
		s.queue(ss.conn, p.requestID, uaFault(p.handle, status))
	}
	ss.publish = nil
}

func (s *Server) activateSession(u *uaConn, hdr uaRequestHeader, d *uaDec) []byte {
	d.str() // client signature algorithm
	clientSig := d.bytes()
	for range d.count(8) { // software certificates
		d.bytes()
		d.bytes()
	}
	d.strs() // locales
	token := d.extObj()
	d.str()   // user token signature algorithm
	d.bytes() // user token signature
	if d.err != nil {
		return uaFault(hdr.handle, uaBadDecodingError)
	}
	s.mu.Lock()
	ss := s.sessions[hdr.token.String()]
	if ss == nil {
		s.mu.Unlock()
		return uaFault(hdr.handle, uaBadSessionIDInvalid)
	}
	if ss.conn != u && string(ss.clientDER) != string(u.clientDER) {
		s.mu.Unlock()
		return uaFault(hdr.handle, uaBadSecurityChecksFailed)
	}
	nonce := ss.nonce
	pki := s.pki
	anonymous, users := s.anonymous, s.users
	s.mu.Unlock()

	if u.secure() {
		pub := u.clientPub
		if err := uaRSAVerify(pub, append(append([]byte{}, pki.certDER...), nonce...), clientSig); err != nil {
			return uaFault(hdr.handle, uaBadApplicationSignatureInvalid)
		}
	}
	user, readOnly, status := s.identify(u, token, nonce, pki, anonymous, users)
	if status != uaGood {
		if status == uaBadUserAccessDenied {
			time.Sleep(time.Second) // slows guessing
		}
		return uaFault(hdr.handle, status)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessions[hdr.token.String()] != ss {
		return uaFault(hdr.handle, uaBadSessionIDInvalid)
	}
	if ss.conn != u {
		s.endSession(ss, uaBadSecureChannelIDInvalid)
		ss.conn = u
	}
	ss.activated, ss.user, ss.readOnly = true, user, readOnly
	ss.nonce = uaNonce()
	ss.last = time.Now()
	e := uaResponse(470, hdr.handle)
	e.bytes(ss.nonce)
	e.count(0)
	e.noDiags()
	return e.b
}

// identify checks a user identity token: the user ("" anonymous), whether
// they only read, or why they are refused.
func (s *Server) identify(u *uaConn, token uaExtObj, nonce []byte, pki *uaPKI, anonymous, users string) (string, bool, uint32) {
	switch {
	case token.typeID.null(), token.typeID == uaNum(0, 321):
		if anonymous == "off" {
			return "", false, uaBadIdentityTokenRejected
		}
		return "", anonymous != "write", uaGood
	case token.typeID == uaNum(0, 324):
		if users == "" || u.mode != uaModeSignAndEncrypt {
			return "", false, uaBadIdentityTokenRejected // a password only over an encrypted channel
		}
		d := &uaDec{b: token.body}
		d.str() // policy id
		name := d.str()
		secret := d.bytes()
		alg := d.str()
		if d.err != nil || name == "" {
			return "", false, uaBadIdentityTokenInvalid
		}
		password := string(secret)
		switch alg {
		case "":
		case uaRSAOAEP:
			plain, err := uaRSADecrypt(pki.key, secret)
			if err != nil || len(plain) < 4 {
				return "", false, uaBadIdentityTokenInvalid
			}
			n := int(binary.LittleEndian.Uint32(plain))
			if n < len(nonce) || n > len(plain)-4 || string(plain[4+n-len(nonce):4+n]) != string(nonce) {
				return "", false, uaBadIdentityTokenInvalid
			}
			password = string(plain[4 : 4+n-len(nonce)])
		default:
			return "", false, uaBadIdentityTokenInvalid
		}
		ok, readOnly := uaLogin(users, name, password)
		if !ok {
			return "", false, uaBadUserAccessDenied
		}
		return name, readOnly, uaGood
	}
	return "", false, uaBadIdentityTokenRejected
}

func (s *Server) closeSession(ss *uaSession, hdr uaRequestHeader, d *uaDec) []byte {
	d.boolean() // delete subscriptions: a session's subscriptions end with it
	s.endSession(ss, uaBadSessionClosed)
	delete(s.sessions, ss.token.String())
	return uaResponse(476, hdr.handle).b
}

// uaBrowseRef is one reference of a Browse result.
type uaBrowseRef struct {
	ref    uaRef
	target *uaNode
}

func (s *Server) browse(ss *uaSession, hdr uaRequestHeader, d *uaDec) []byte {
	d.nodeID() // view
	d.i64()
	d.u32()
	maxRefs := int(d.u32())
	n := d.count(10)
	if d.err != nil {
		return uaFault(hdr.handle, uaBadDecodingError)
	}
	if n == 0 {
		return uaFault(hdr.handle, uaBadNothingToDo)
	}
	e := uaResponse(530, hdr.handle)
	e.count(n)
	for range n {
		id := d.nodeID()
		dir := d.u32()
		refType := d.nodeID()
		subtypes := d.boolean()
		classMask := d.u32()
		d.u32() // result mask: every field is returned
		if d.err != nil {
			return uaFault(hdr.handle, uaBadDecodingError)
		}
		node := s.space.node(id)
		switch {
		case node == nil:
			uaBrowseResult(e, uaBadNodeIDUnknown, nil, nil)
			continue
		case dir > 2:
			uaBrowseResult(e, uaBadBrowseDirectionInvalid, nil, nil)
			continue
		case !refType.null() && (refType.ns != 0 || refType.kind != 0 ||
			(refType.num != uaRefReferences && uaRefParent[refType.num] == 0)):
			uaBrowseResult(e, uaBadReferenceTypeIDInvalid, nil, nil)
			continue
		}
		var refs []uaBrowseRef
		for _, r := range node.refs {
			if (dir == 0 && !r.forward) || (dir == 1 && r.forward) {
				continue
			}
			if !refType.null() && !uaRefIs(r.typ, refType.num, subtypes) {
				continue
			}
			t := s.space.node(r.target)
			if t == nil || (classMask != 0 && classMask&t.class == 0) {
				continue
			}
			refs = append(refs, uaBrowseRef{r, t})
		}
		var cp []byte
		if maxRefs > 0 && len(refs) > maxRefs {
			if len(ss.cps) >= uaMaxCPs {
				uaBrowseResult(e, uaBadNoContinuationPoints, nil, nil)
				continue
			}
			cp = make([]byte, 8)
			_, _ = rand.Read(cp)
			ss.cps[string(cp)] = refs[maxRefs:]
			ss.cps[string(cp)+"max"] = make([]uaBrowseRef, maxRefs)
			refs = refs[:maxRefs]
		}
		uaBrowseResult(e, uaGood, cp, refs)
	}
	e.noDiags()
	return e.b
}

// uaBrowseResult writes a BrowseResult.
func uaBrowseResult(e *uaEnc, status uint32, cp []byte, refs []uaBrowseRef) {
	e.u32(status)
	e.bytes(cp)
	e.count(len(refs))
	for _, r := range refs {
		e.nodeID(uaNum(0, r.ref.typ))
		e.boolean(r.ref.forward)
		e.expanded(r.target.id)
		e.qname(r.target.browse)
		e.text(r.target.display)
		e.u32(r.target.class)
		e.expanded(r.target.typeDef)
	}
}

func (s *Server) browseNext(ss *uaSession, hdr uaRequestHeader, d *uaDec) []byte {
	release := d.boolean()
	n := d.count(4)
	if d.err != nil {
		return uaFault(hdr.handle, uaBadDecodingError)
	}
	if n == 0 {
		return uaFault(hdr.handle, uaBadNothingToDo)
	}
	e := uaResponse(536, hdr.handle)
	e.count(n)
	for range n {
		cp := string(d.bytes())
		refs, ok := ss.cps[cp]
		if !ok || cp == "" {
			uaBrowseResult(e, uaBadContinuationPointInvalid, nil, nil)
			continue
		}
		maxRefs := len(ss.cps[cp+"max"])
		delete(ss.cps, cp)
		delete(ss.cps, cp+"max")
		if release {
			uaBrowseResult(e, uaGood, nil, nil)
			continue
		}
		var next []byte
		if len(refs) > maxRefs {
			next = []byte(cp)
			ss.cps[cp] = refs[maxRefs:]
			ss.cps[cp+"max"] = make([]uaBrowseRef, maxRefs)
			refs = refs[:maxRefs]
		}
		uaBrowseResult(e, uaGood, next, refs)
	}
	if d.err != nil {
		return uaFault(hdr.handle, uaBadDecodingError)
	}
	e.noDiags()
	return e.b
}

func (s *Server) translate(hdr uaRequestHeader, d *uaDec) []byte {
	n := d.count(5)
	if d.err != nil {
		return uaFault(hdr.handle, uaBadDecodingError)
	}
	if n == 0 {
		return uaFault(hdr.handle, uaBadNothingToDo)
	}
	e := uaResponse(557, hdr.handle)
	e.count(n)
	for range n {
		start := d.nodeID()
		m := d.count(8)
		type element struct {
			refType  uaNodeID
			inverse  bool
			subtypes bool
			name     uaQName
		}
		path := make([]element, 0, m)
		for range m {
			path = append(path, element{d.nodeID(), d.boolean(), d.boolean(), d.qname()})
		}
		if d.err != nil {
			return uaFault(hdr.handle, uaBadDecodingError)
		}
		status := uint32(uaGood)
		cur := []*uaNode{s.space.node(start)}
		switch {
		case cur[0] == nil:
			status = uaBadNodeIDUnknown
		case len(path) == 0:
			status = uaBadNothingToDo
		}
		for _, el := range path {
			if status != uaGood {
				break
			}
			if el.name.name == "" {
				status = uaBadBrowseNameInvalid
				break
			}
			var next []*uaNode
			for _, c := range cur {
				for _, r := range c.refs {
					if r.forward == el.inverse || (!el.refType.null() && !uaRefIs(r.typ, el.refType.num, el.subtypes)) {
						continue
					}
					if t := s.space.node(r.target); t != nil && t.browse == el.name && !slices.Contains(next, t) {
						next = append(next, t)
					}
				}
			}
			cur = next
			if len(cur) == 0 {
				status = uaBadNoMatch
			}
		}
		e.u32(status)
		if status != uaGood {
			e.count(0)
			continue
		}
		e.count(len(cur))
		for _, t := range cur {
			e.expanded(t.id)
			e.u32(0xFFFFFFFF)
		}
	}
	e.noDiags()
	return e.b
}

func (s *Server) registerNodes(hdr uaRequestHeader, d *uaDec) []byte {
	n := d.count(2)
	ids := make([]uaNodeID, 0, n)
	for range n {
		ids = append(ids, d.nodeID())
	}
	if d.err != nil {
		return uaFault(hdr.handle, uaBadDecodingError)
	}
	if n == 0 {
		return uaFault(hdr.handle, uaBadNothingToDo)
	}
	e := uaResponse(563, hdr.handle)
	e.count(n)
	for _, id := range ids {
		e.nodeID(id)
	}
	return e.b
}

// uaTimestamps keeps the timestamps a client asked for: 0 source, 1 server,
// 2 both, 3 neither. Attributes other than Value have no source time.
func uaTimestamps(dv uaDataValue, which uint32, value bool) uaDataValue {
	if !value {
		dv.source = time.Time{}
		if dv.server.IsZero() {
			dv.server = time.Now()
		}
	}
	if which == 0 || which == 3 {
		dv.server = time.Time{}
	}
	if which == 1 || which == 3 {
		dv.source = time.Time{}
	}
	if which == 1 || which == 2 {
		if dv.server.IsZero() {
			dv.server = time.Now()
		}
	}
	return dv
}

// readValueID is a ReadValueId.
type readValueID struct {
	node       uaNodeID
	attr       uint32
	indexRange string
	encoding   uaQName
}

func decodeReadValueID(d *uaDec) readValueID {
	return readValueID{d.nodeID(), d.u32(), d.str(), d.qname()}
}

// readOne reads one node attribute for a session.
func (s *Server) readOne(r readValueID, which uint32, ss *uaSession, u *uaConn) uaDataValue {
	n := s.space.node(r.node)
	if n == nil {
		return uaDataValue{status: uaBadNodeIDUnknown}
	}
	dv, ok := s.readAttribute(n, r.attr, ss, u)
	if !ok {
		return uaDataValue{status: uaBadAttributeIDInvalid}
	}
	if r.encoding.name != "" {
		return uaDataValue{status: uaBadDataEncodingInvalid}
	}
	if r.indexRange != "" {
		if r.attr != uaAttrValue {
			return uaDataValue{status: uaBadIndexRangeNoData}
		}
		dv = applyIndexRange(dv, r.indexRange)
	}
	return uaTimestamps(dv, which, r.attr == uaAttrValue)
}

func (s *Server) read(u *uaConn, ss *uaSession, hdr uaRequestHeader, d *uaDec) []byte {
	maxAge := d.f64()
	which := d.u32()
	n := d.count(9)
	if d.err != nil {
		return uaFault(hdr.handle, uaBadDecodingError)
	}
	switch {
	case maxAge < 0:
		return uaFault(hdr.handle, uaBadMaxAgeInvalid)
	case which > 3:
		return uaFault(hdr.handle, uaBadTimestampsToReturnInvalid)
	case n == 0:
		return uaFault(hdr.handle, uaBadNothingToDo)
	case n > uaMaxOperations:
		return uaFault(hdr.handle, uaBadTooManyOperations)
	}
	e := uaResponse(634, hdr.handle)
	e.count(n)
	for range n {
		r := decodeReadValueID(d)
		if d.err != nil {
			return uaFault(hdr.handle, uaBadDecodingError)
		}
		e.dataValue(s.readOne(r, which, ss, u))
	}
	e.noDiags()
	if s.cfg.OnRead != nil {
		s.cfg.OnRead()
	}
	return e.b
}

func (s *Server) write(u *uaConn, ss *uaSession, hdr uaRequestHeader, d *uaDec) []byte {
	n := d.count(9)
	if d.err != nil {
		return uaFault(hdr.handle, uaBadDecodingError)
	}
	switch {
	case n == 0:
		return uaFault(hdr.handle, uaBadNothingToDo)
	case n > uaMaxOperations:
		return uaFault(hdr.handle, uaBadTooManyOperations)
	}
	from := u.from
	if ss.user != "" {
		from += " (" + ss.user + ")"
	}
	results := make([]uint32, 0, n)
	for range n {
		id := d.nodeID()
		attr := d.u32()
		indexRange := d.str()
		dv := d.dataValue()
		if d.err != nil {
			return uaFault(hdr.handle, uaBadDecodingError)
		}
		results = append(results, s.writeOne(u, ss, id, attr, indexRange, dv, from))
	}
	e := uaResponse(676, hdr.handle)
	e.statuses(results)
	e.noDiags()
	return e.b
}

// writeOne writes one value; s.mu is held.
func (s *Server) writeOne(u *uaConn, ss *uaSession, id uaNodeID, attr uint32, indexRange string, dv uaDataValue, from string) uint32 {
	n := s.space.node(id)
	if n == nil {
		return uaBadNodeIDUnknown
	}
	if attr != uaAttrValue {
		if _, ok := s.readAttribute(n, attr, ss, u); !ok {
			return uaBadAttributeIDInvalid
		}
		return uaBadNotWritable
	}
	switch {
	case n.class != uaClassVariable:
		return uaBadAttributeIDInvalid
	case n.tag == "" || !n.writable:
		return uaBadNotWritable
	case !ss.mayWrite() || !u.writes:
		return uaBadUserAccessDenied
	case indexRange != "":
		return uaBadWriteNotSupported
	case dv.value == nil || dv.value.typ == 0:
		return uaBadTypeMismatch
	}
	cur, ok := s.cfg.Source.Read(n.tag)
	if !ok || cur.Value == nil {
		return uaBadWaitingForInitialData
	}
	v, status := uaConvert(reflect.TypeOf(cur.Value), *dv.value, cur.Value)
	if status != uaGood {
		return status
	}
	if err := s.cfg.Source.Write(n.tag, from, v); err != nil {
		return uaBadInternalError
	}
	if s.cfg.OnWrite != nil {
		s.cfg.OnWrite(n.tag, from, v)
	}
	return uaGood
}
