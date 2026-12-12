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

// The UA TCP transport and secure channel (OPC 10000-6, 6 and 7): Hello,
// OpenSecureChannel, message chunks, signing and encryption.

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// uaToken is a secure channel's security token and its keys.
type uaToken struct {
	id       uint32
	created  time.Time
	lifetime time.Duration
	client   uaKeys // the keys of the client's messages
	server   uaKeys // the keys of the server's
}

// uaConn is one client's connection: its UA TCP limits and secure channel.
type uaConn struct {
	s      *Server
	conn   net.Conn
	from   string
	writes bool // the interface it came on lets clients write

	// UA TCP, set by the Hello.
	recvBuf   uint32 // the largest chunk this server takes
	sendBuf   uint32 // the largest chunk the client takes
	maxMsg    uint32 // the largest response the client takes; 0 any
	maxChunks uint32 // the most chunks of a response; 0 any
	url       string // the endpoint URL the client asked for

	wmu        sync.Mutex // writes and the channel's security state
	channel    uint32
	policy     string
	mode       uint32
	clientDER  []byte
	clientCert *x509.Certificate
	clientPub  *rsa.PublicKey
	tokens     []*uaToken // newest last
	sendToken  *uaToken
	sendSeq    uint32
	recvSeq    uint32
	closed     bool

	partial  map[uint32][]byte // request id: chunks so far
	partialN map[uint32]int
}

// errUAClose ends a connection after an ERR message.
type errUAClose struct {
	status uint32
	reason string
}

func (e errUAClose) Error() string { return fmt.Sprintf("opcua: %08X %s", e.status, e.reason) }

// serveConn answers one client until it goes, ctx ends or it breaks the
// protocol.
func (s *Server) serveConn(ctx context.Context, conn net.Conn) {
	u := &uaConn{s: s, conn: conn, from: conn.RemoteAddr().String(),
		writes:  s.mayWrite(conn.LocalAddr()),
		partial: map[uint32][]byte{}, partialN: map[uint32]int{}}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	s.mu.Lock()
	s.conns[u] = true
	s.mu.Unlock()
	defer func() {
		stop()
		u.wmu.Lock()
		u.closed = true
		u.wmu.Unlock()
		_ = conn.Close()
		s.mu.Lock()
		delete(s.conns, u)
		s.detach(u)
		s.mu.Unlock()
	}()
	err := u.run()
	var ue errUAClose
	if errors.As(err, &ue) {
		u.sendErr(ue.status, ue.reason)
	}
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && ctx.Err() == nil {
		if s.cfg.OnError != nil {
			s.cfg.OnError(fmt.Errorf("opcua: client %s: %w", u.from, err))
		}
	}
}

// run reads the Hello, then messages, until an error.
func (u *uaConn) run() error {
	typ, body, err := u.read(uaHelloTimeout, uaMinBuffer)
	if err != nil {
		return err
	}
	if typ != "HELF" {
		return errUAClose{uaBadTCPMessageTypeInvalid, "the first message is not a Hello"}
	}
	if err := u.hello(body); err != nil {
		return err
	}
	for {
		typ, msg, err := u.read(u.idle(), u.recvBuf)
		if err != nil {
			return err
		}
		switch typ[:3] {
		case "OPN":
			if typ[3] != 'F' {
				return errUAClose{uaBadTCPMessageTypeInvalid, "an OpenSecureChannel is one chunk"}
			}
			err = u.open(msg)
		case "MSG":
			err = u.message(typ[3], msg)
		case "CLO":
			return io.EOF
		default:
			return errUAClose{uaBadTCPMessageTypeInvalid, "message type " + typ[:3]}
		}
		if err != nil {
			return err
		}
	}
}

// idle is how long the connection may stay silent: until its security
// token expires, with the quarter of its lifetime the client has to renew
// it, or the hello timeout before a channel opens.
func (u *uaConn) idle() time.Duration {
	u.wmu.Lock()
	defer u.wmu.Unlock()
	if len(u.tokens) == 0 {
		return uaHelloTimeout
	}
	t := u.tokens[len(u.tokens)-1]
	return time.Until(t.created.Add(t.lifetime * 5 / 4))
}

// read reads one message chunk: its type and chunk type ("MSGF") and all
// of it, header included.
func (u *uaConn) read(timeout time.Duration, limit uint32) (string, []byte, error) {
	if timeout <= 0 {
		return "", nil, errUAClose{uaBadSecureChannelTokenUnknown, "the security token expired"}
	}
	if err := u.conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return "", nil, err
	}
	var head [8]byte
	if _, err := io.ReadFull(u.conn, head[:]); err != nil {
		return "", nil, err
	}
	size := binary.LittleEndian.Uint32(head[4:])
	if size < 8+4 || size > limit {
		return "", nil, errUAClose{uaBadTCPMessageTooLarge, fmt.Sprintf("a chunk of %d bytes", size)}
	}
	msg := make([]byte, size)
	copy(msg, head[:])
	if _, err := io.ReadFull(u.conn, msg[8:]); err != nil {
		return "", nil, err
	}
	return string(head[:4]), msg, nil
}

// hello answers the client's Hello with an Acknowledge.
func (u *uaConn) hello(msg []byte) error {
	d := &uaDec{b: msg[8:]}
	version := d.u32()
	clientRecv, clientSend := d.u32(), d.u32()
	maxMsg, maxChunks := d.u32(), d.u32()
	u.url = d.str()
	if d.err != nil {
		return errUAClose{uaBadDecodingError, "the Hello does not decode"}
	}
	_ = version // any version: the server answers 0
	if clientRecv < uaMinBuffer || clientSend < uaMinBuffer {
		return errUAClose{uaBadInvalidArgument, "buffers under 8192 bytes"}
	}
	if len(u.url) > 4096 {
		return errUAClose{uaBadTCPEndpointURLInvalid, "endpoint URL too long"}
	}
	u.recvBuf = min(uaBufferSize, clientSend)
	u.sendBuf = min(uaBufferSize, clientRecv)
	u.maxMsg, u.maxChunks = maxMsg, maxChunks
	e := &uaEnc{}
	e.b = append(e.b, "ACKF"...)
	e.u32(28)
	e.u32(0)
	e.u32(u.recvBuf)
	e.u32(u.sendBuf)
	e.u32(uaMaxMessage)
	e.u32(uaMaxChunks)
	return u.write(e.b)
}

// write sends one chunk.
func (u *uaConn) write(b []byte) error {
	if err := u.conn.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	_, err := u.conn.Write(b)
	return err
}

// sendErr sends an Error message.
func (u *uaConn) sendErr(status uint32, reason string) {
	e := &uaEnc{}
	e.b = append(e.b, "ERRF"...)
	e.u32(0)
	e.u32(status)
	e.str(reason)
	binary.LittleEndian.PutUint32(e.b[4:], uint32(len(e.b)))
	u.wmu.Lock()
	defer u.wmu.Unlock()
	_ = u.write(e.b)
}

// open handles an OpenSecureChannel request: a new channel (Issue) or a new
// security token for this one (Renew).
func (u *uaConn) open(msg []byte) error {
	if len(msg) < 12 {
		return errUAClose{uaBadDecodingError, "short OpenSecureChannel"}
	}
	channel := binary.LittleEndian.Uint32(msg[8:])
	d := &uaDec{b: msg[12:]}
	policy := d.str()
	senderCert := d.bytes()
	receiverThumb := d.bytes()
	if d.err != nil {
		return errUAClose{uaBadDecodingError, "the security header does not decode"}
	}
	headEnd := len(msg) - len(d.b)
	var plain []byte
	var clientPub *rsa.PublicKey
	var clientCert *x509.Certificate
	switch policy {
	case uaPolicyNone:
		if !u.s.offers(uaPolicyNone, uaModeNone) {
			return errUAClose{uaBadSecurityPolicyRejected, "security policy None is not offered"}
		}
		plain = msg[headEnd:]
	case uaPolicyB256S2:
		u.s.mu.Lock()
		pki := u.s.pki
		u.s.mu.Unlock()
		if pki == nil || !(u.s.offers(policy, uaModeSign) || u.s.offers(policy, uaModeSignAndEncrypt)) {
			return errUAClose{uaBadSecurityPolicyRejected, "security policy Basic256Sha256 is not offered"}
		}
		if string(receiverThumb) != string(pki.thumb) {
			return errUAClose{uaBadCertificateInvalid, "the message is for another certificate"}
		}
		var status uint32
		var err error
		if u.channel != 0 && string(senderCert) == string(u.clientDER) {
			clientCert = u.clientCert
		} else if clientCert, status, err = pki.trust(senderCert); err != nil {
			return errUAClose{status, err.Error()}
		}
		clientPub = clientCert.PublicKey.(*rsa.PublicKey)
		dec, err := uaRSADecrypt(pki.key, msg[headEnd:])
		if err != nil {
			return errUAClose{uaBadSecurityChecksFailed, "the message does not decrypt"}
		}
		sigLen := clientPub.Size()
		if len(dec) < sigLen+8+1 {
			return errUAClose{uaBadSecurityChecksFailed, "short message"}
		}
		signed := append(append([]byte{}, msg[:headEnd]...), dec[:len(dec)-sigLen]...)
		if err := uaRSAVerify(clientPub, signed, dec[len(dec)-sigLen:]); err != nil {
			return errUAClose{uaBadSecurityChecksFailed, "the signature does not verify"}
		}
		plain, err = uaUnpad(dec[:len(dec)-sigLen], pki.key.Size() > 256)
		if err != nil {
			return errUAClose{uaBadSecurityChecksFailed, err.Error()}
		}
	default:
		return errUAClose{uaBadSecurityPolicyRejected, "security policy " + policy}
	}
	if len(plain) < 8 {
		return errUAClose{uaBadDecodingError, "short OpenSecureChannel"}
	}
	requestID := binary.LittleEndian.Uint32(plain[4:])
	d = &uaDec{b: plain[8:]}
	if typeID := d.nodeID(); typeID != uaNum(0, 446) {
		return errUAClose{uaBadTCPMessageTypeInvalid, "not an OpenSecureChannel request"}
	}
	hdr := decodeUARequestHeader(d)
	_ = d.u32() // client protocol version
	requestType := d.u32()
	mode := d.u32()
	clientNonce := d.bytes()
	lifetime := time.Duration(d.u32()) * time.Millisecond
	if d.err != nil {
		return errUAClose{uaBadDecodingError, "the OpenSecureChannel request does not decode"}
	}
	if !u.s.offers(policy, mode) {
		return errUAClose{uaBadSecurityModeRejected, fmt.Sprintf("security mode %d is not offered with %s", mode, policy)}
	}
	u.wmu.Lock()
	defer u.wmu.Unlock()
	switch requestType {
	case 0: // Issue
		if u.channel != 0 {
			return errUAClose{uaBadSecureChannelIDInvalid, "the channel is open"}
		}
		u.s.mu.Lock()
		u.channel = u.s.newID()
		u.s.mu.Unlock()
		u.policy, u.mode = policy, mode
		u.clientDER, u.clientCert, u.clientPub = senderCert, clientCert, clientPub
	case 1: // Renew
		if u.channel == 0 || channel != u.channel || policy != u.policy || mode != u.mode || string(senderCert) != string(u.clientDER) {
			return errUAClose{uaBadSecureChannelIDInvalid, "renewal of another channel"}
		}
	default:
		return errUAClose{uaBadInvalidArgument, "request type"}
	}
	var serverNonce []byte
	if policy != uaPolicyNone {
		if len(clientNonce) != uaNonceLen {
			return errUAClose{uaBadNonceInvalid, "the client nonce is not 32 bytes"}
		}
		serverNonce = uaNonce()
	} else {
		serverNonce = []byte{}
	}
	if lifetime == 0 || lifetime > uaMaxTokenLife {
		lifetime = uaMaxTokenLife
	}
	lifetime = max(lifetime, uaMinTokenLife)
	t := &uaToken{id: 1, created: time.Now(), lifetime: lifetime}
	if n := len(u.tokens); n > 0 {
		t.id = u.tokens[n-1].id + 1
	}
	if policy != uaPolicyNone {
		t.client = uaDeriveKeys(serverNonce, clientNonce)
		t.server = uaDeriveKeys(clientNonce, serverNonce)
	}
	u.tokens = append(u.tokens, t)
	if len(u.tokens) > 2 {
		u.tokens = u.tokens[len(u.tokens)-2:]
	}
	if u.sendToken == nil {
		u.sendToken = t // the first token; a renewed one is used once the client uses it
	}
	e := &uaEnc{}
	e.nodeID(uaNum(0, 449))
	encodeUAResponseHeader(e, hdr.handle, uaGood)
	e.u32(0) // server protocol version
	e.u32(u.channel)
	e.u32(t.id)
	e.time(t.created)
	e.u32(uint32(t.lifetime / time.Millisecond))
	e.bytes(serverNonce)
	return u.sendOpen(requestID, e.b)
}

// uaUnpad strips a signed and encrypted message's padding, whose sizes are
// its last byte (or two, extra for a key over 2048 bits).
func uaUnpad(b []byte, extra bool) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("no padding")
	}
	size, n := int(b[len(b)-1]), 1
	if extra {
		if len(b) < 2 {
			return nil, errors.New("no padding")
		}
		size, n = int(b[len(b)-2])|int(b[len(b)-1])<<8, 2
	}
	if size+n > len(b) {
		return nil, errors.New("padding longer than the message")
	}
	return b[:len(b)-size-n], nil
}

// sendOpen sends an OpenSecureChannel response, secured with the client's
// certificate (and this server's key) for Basic256Sha256. u.wmu is held.
func (u *uaConn) sendOpen(requestID uint32, body []byte) error {
	u.sendSeq++
	head := &uaEnc{}
	head.b = append(head.b, "OPNF"...)
	head.u32(0)
	head.u32(u.channel)
	plain := &uaEnc{}
	plain.u32(u.sendSeq)
	plain.u32(requestID)
	plain.b = append(plain.b, body...)
	if u.policy == uaPolicyNone {
		head.str(uaPolicyNone)
		head.bytes(nil)
		head.bytes(nil)
		out := append(head.b, plain.b...)
		binary.LittleEndian.PutUint32(out[4:], uint32(len(out)))
		return u.write(out)
	}
	u.s.mu.Lock()
	pki := u.s.pki
	u.s.mu.Unlock()
	head.str(u.policy)
	head.bytes(pki.certDER)
	head.bytes(uaThumbprint(u.clientDER))
	keySize := u.clientPub.Size()
	block := keySize - uaOAEPPadding
	sigLen := pki.key.Size()
	extra := 0
	if keySize > 256 {
		extra = 1
	}
	pad := (block - (len(plain.b)+1+extra+sigLen)%block) % block
	for range pad + 1 {
		plain.u8(byte(pad))
	}
	if extra == 1 {
		plain.u8(byte(pad >> 8))
	}
	size := len(head.b) + (len(plain.b)+sigLen)/block*keySize
	binary.LittleEndian.PutUint32(head.b[4:], uint32(size))
	sig, err := uaRSASign(pki.key, append(append([]byte{}, head.b...), plain.b...))
	if err != nil {
		return err
	}
	enc, err := uaRSAEncrypt(u.clientPub, append(plain.b, sig...))
	if err != nil {
		return err
	}
	return u.write(append(head.b, enc...))
}

// message handles a MSG chunk: when it completes a request, the request.
func (u *uaConn) message(chunk byte, msg []byte) error {
	requestID, body, err := u.unseal(msg)
	if err != nil {
		return err
	}
	switch chunk {
	case 'A':
		delete(u.partial, requestID)
		delete(u.partialN, requestID)
		return nil
	case 'C':
		if len(u.partial) > 8 && u.partial[requestID] == nil {
			return errUAClose{uaBadTCPMessageTooLarge, "too many requests in parts"}
		}
		u.partial[requestID] = append(u.partial[requestID], body...)
		u.partialN[requestID]++
		if len(u.partial[requestID]) > uaMaxMessage || u.partialN[requestID] >= uaMaxChunks {
			return errUAClose{uaBadTCPMessageTooLarge, "request too large"}
		}
		return nil
	case 'F':
		if p, ok := u.partial[requestID]; ok {
			body = append(p, body...)
			delete(u.partial, requestID)
			delete(u.partialN, requestID)
			if len(body) > uaMaxMessage {
				return errUAClose{uaBadTCPMessageTooLarge, "request too large"}
			}
		}
		return u.s.request(u, requestID, body)
	}
	return errUAClose{uaBadTCPMessageTypeInvalid, "chunk type"}
}

// unseal checks a symmetric chunk's channel, token, signature and sequence
// number, decrypts it, and returns its request id and body.
func (u *uaConn) unseal(msg []byte) (uint32, []byte, error) {
	u.wmu.Lock()
	defer u.wmu.Unlock()
	if len(msg) < 24 {
		return 0, nil, errUAClose{uaBadDecodingError, "short message"}
	}
	if u.channel == 0 || binary.LittleEndian.Uint32(msg[8:]) != u.channel {
		return 0, nil, errUAClose{uaBadTCPSecureChannelUnknown, "no such secure channel"}
	}
	tokenID := binary.LittleEndian.Uint32(msg[12:])
	var t *uaToken
	for _, x := range u.tokens {
		if x.id == tokenID {
			t = x
		}
	}
	if t == nil || time.Now().After(t.created.Add(t.lifetime*5/4)) {
		return 0, nil, errUAClose{uaBadSecureChannelTokenUnknown, "unknown or expired security token"}
	}
	if t != u.sendToken && t == u.tokens[len(u.tokens)-1] {
		u.sendToken = t // the client uses the renewed token: so does the server
		u.tokens = []*uaToken{t}
	}
	b := msg
	switch u.mode {
	case uaModeSignAndEncrypt:
		if (len(b)-16)%uaBlockSize != 0 {
			return 0, nil, errUAClose{uaBadSecurityChecksFailed, "not whole cipher blocks"}
		}
		b = append([]byte{}, b...)
		if err := uaAESCBC(t.client.enc, t.client.iv, b[16:], false); err != nil {
			return 0, nil, errUAClose{uaBadSecurityChecksFailed, err.Error()}
		}
		fallthrough
	case uaModeSign:
		if len(b) < 16+8+uaSymSigLen {
			return 0, nil, errUAClose{uaBadSecurityChecksFailed, "short message"}
		}
		end := len(b) - uaSymSigLen
		if !hmacEqual(uaHMAC(t.client.sign, b[:end]), b[end:]) {
			return 0, nil, errUAClose{uaBadSecurityChecksFailed, "the signature does not verify"}
		}
		b = b[:end]
		if u.mode == uaModeSignAndEncrypt {
			plain, err := uaUnpad(b[16:], false)
			if err != nil {
				return 0, nil, errUAClose{uaBadSecurityChecksFailed, err.Error()}
			}
			b = b[:16+len(plain)]
		}
	}
	if len(b) < 24 {
		return 0, nil, errUAClose{uaBadDecodingError, "short message"}
	}
	seq := binary.LittleEndian.Uint32(b[16:])
	if u.mode != uaModeNone && u.recvSeq != 0 && seq != u.recvSeq+1 && !(u.recvSeq > 4294966271 && seq < 1024) {
		return 0, nil, errUAClose{uaBadSequenceNumberInvalid, "sequence number out of order"}
	}
	u.recvSeq = seq
	return binary.LittleEndian.Uint32(b[20:]), b[24:], nil
}

// hmacEqual compares two signatures in constant time.
func hmacEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

// errUATooLarge is a response larger than the client takes.
var errUATooLarge = errors.New("opcua: response too large")

// send sends a response (a type id and its body), in chunks the client
// takes, secured as the channel is.
func (u *uaConn) send(requestID uint32, body []byte) error {
	u.wmu.Lock()
	defer u.wmu.Unlock()
	if u.closed || u.sendToken == nil {
		return net.ErrClosed
	}
	if u.maxMsg != 0 && uint32(len(body)) > u.maxMsg {
		return errUATooLarge
	}
	var room int
	switch u.mode {
	case uaModeNone:
		room = int(u.sendBuf) - 24
	case uaModeSign:
		room = int(u.sendBuf) - 24 - uaSymSigLen
	default:
		room = (int(u.sendBuf)-16)/uaBlockSize*uaBlockSize - 8 - uaSymSigLen - 1
	}
	chunks := (len(body) + room - 1) / room
	if chunks == 0 {
		chunks = 1
	}
	if u.maxChunks != 0 && uint32(chunks) > u.maxChunks {
		return errUATooLarge
	}
	t := u.sendToken
	for i := range chunks {
		part := body[min(i*room, len(body)):min((i+1)*room, len(body))]
		kind := byte('C')
		if i == chunks-1 {
			kind = 'F'
		}
		u.sendSeq++
		e := &uaEnc{}
		e.b = append(e.b, 'M', 'S', 'G', kind)
		e.u32(0)
		e.u32(u.channel)
		e.u32(t.id)
		e.u32(u.sendSeq)
		e.u32(requestID)
		e.b = append(e.b, part...)
		if u.mode == uaModeSignAndEncrypt {
			pad := (uaBlockSize - (len(e.b)-16+1+uaSymSigLen)%uaBlockSize) % uaBlockSize
			for range pad + 1 {
				e.u8(byte(pad))
			}
		}
		size := len(e.b)
		if u.mode != uaModeNone {
			size += uaSymSigLen
		}
		binary.LittleEndian.PutUint32(e.b[4:], uint32(size))
		if u.mode != uaModeNone {
			e.b = append(e.b, uaHMAC(t.server.sign, e.b)...)
		}
		if u.mode == uaModeSignAndEncrypt {
			if err := uaAESCBC(t.server.enc, t.server.iv, e.b[16:], true); err != nil {
				return err
			}
		}
		if err := u.write(e.b); err != nil {
			return err
		}
	}
	return nil
}

// uaRequestHeader is a request's RequestHeader.
type uaRequestHeader struct {
	token   uaNodeID
	handle  uint32
	timeout time.Duration // 0: none
}

func decodeUARequestHeader(d *uaDec) uaRequestHeader {
	var h uaRequestHeader
	h.token = d.nodeID()
	d.i64() // timestamp
	h.handle = d.u32()
	d.u32() // return diagnostics
	d.str() // audit entry id
	h.timeout = time.Duration(d.u32()) * time.Millisecond
	d.extObj()
	return h
}

func encodeUAResponseHeader(e *uaEnc, handle, status uint32) {
	e.time(time.Now())
	e.u32(handle)
	e.u32(status)
	e.noDiag()
	e.count(0) // string table
	e.nullExtObj()
}

// uaFault is a ServiceFault's body.
func uaFault(handle, status uint32) []byte {
	e := &uaEnc{}
	e.nodeID(uaNum(0, 397))
	encodeUAResponseHeader(e, handle, status)
	return e.b
}

// request decodes a request, answers it and sends the response; a Publish
// may be answered later.
func (s *Server) request(u *uaConn, requestID uint32, body []byte) error {
	d := &uaDec{b: body}
	typeID := d.nodeID()
	hdr := decodeUARequestHeader(d)
	if d.err != nil {
		return u.reply(requestID, uaFault(hdr.handle, uaBadDecodingError))
	}
	if typeID.ns != 0 || typeID.kind != 0 {
		return u.reply(requestID, uaFault(hdr.handle, uaBadServiceUnsupported))
	}
	if typeID.num == 452 { // CloseSecureChannel
		return io.EOF
	}
	resp := s.service(u, requestID, typeID.num, hdr, d)
	if resp == nil {
		return nil // a Publish waiting for a notification
	}
	return u.reply(requestID, resp)
}

// reply sends a response, or a ServiceFault when it is too large for the
// client.
func (u *uaConn) reply(requestID uint32, resp []byte) error {
	err := u.send(requestID, resp)
	if errors.Is(err, errUATooLarge) {
		h := &uaDec{b: resp}
		h.nodeID()
		h.i64()
		return u.send(requestID, uaFault(h.u32(), uaBadResponseTooLarge))
	}
	return err
}
