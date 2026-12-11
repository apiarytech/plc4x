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

// The OPC UA binary encoding (OPC 10000-6, 5.2) of the types the server
// uses: the built-in types, and requests and responses written field by
// field in services.go.

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// errUADecode is a message that does not decode: too short, or a length
// out of bounds.
var errUADecode = errors.New("opcua: message does not decode")

// uaMaxArray bounds an array's length in a request.
const uaMaxArray = 65536

// Built-in type ids (OPC 10000-6, 5.1.2), as a Variant names them.
const (
	uaBoolean         = 1
	uaSByte           = 2
	uaByte            = 3
	uaInt16           = 4
	uaUInt16          = 5
	uaInt32           = 6
	uaUInt32          = 7
	uaInt64           = 8
	uaUInt64          = 9
	uaFloat           = 10
	uaDouble          = 11
	uaString          = 12
	uaDateTime        = 13
	uaGUID            = 14
	uaByteString      = 15
	uaXMLElement      = 16
	uaNodeIDType      = 17
	uaExpandedNodeID  = 18
	uaStatusCodeType  = 19
	uaQualifiedName   = 20
	uaLocalizedText   = 21
	uaExtensionObject = 22
	uaDataValueType   = 23
	uaVariantType     = 24
	uaDiagnosticInfo  = 25
)

// uaNodeID is a NodeId: a namespace and a numeric, string, GUID or opaque
// identifier.
type uaNodeID struct {
	ns   uint16
	kind byte // 0 numeric, 1 string, 2 GUID, 3 opaque
	num  uint32
	str  string // the string, or the GUID's or opaque identifier's bytes
}

func uaNum(ns uint16, n uint32) uaNodeID    { return uaNodeID{ns: ns, num: n} }
func uaStr(ns uint16, s string) uaNodeID    { return uaNodeID{ns: ns, kind: 1, str: s} }
func uaOpaque(ns uint16, b []byte) uaNodeID { return uaNodeID{ns: ns, kind: 3, str: string(b)} }

// null says whether n is the null NodeId.
func (n uaNodeID) null() bool {
	switch n.kind {
	case 0:
		return n.ns == 0 && n.num == 0
	case 2:
		return n.ns == 0 && n.str == string(make([]byte, 16))
	}
	return n.ns == 0 && n.str == ""
}

// String is n in the text form, "ns=1;s=Level" or "i=85".
func (n uaNodeID) String() string {
	var id string
	switch n.kind {
	case 0:
		id = "i=" + strconv.FormatUint(uint64(n.num), 10)
	case 1:
		id = "s=" + n.str
	case 2:
		b := []byte(n.str)
		id = fmt.Sprintf("g=%08x-%04x-%04x-%x-%x", binary.LittleEndian.Uint32(b), binary.LittleEndian.Uint16(b[4:]),
			binary.LittleEndian.Uint16(b[6:]), b[8:10], b[10:16])
	default:
		id = "b=" + base64.StdEncoding.EncodeToString([]byte(n.str))
	}
	if n.ns == 0 {
		return id
	}
	return "ns=" + strconv.Itoa(int(n.ns)) + ";" + id
}

// parseUANodeID reads a NodeId's text form: "ns=1;s=Level", "i=2253",
// "ns=2;g=...", "ns=1;b=<base64>".
func parseUANodeID(s string) (uaNodeID, error) {
	var n uaNodeID
	rest := s
	if strings.HasPrefix(rest, "ns=") {
		nsText, after, ok := strings.Cut(rest[3:], ";")
		if !ok {
			return n, fmt.Errorf("node id %q: no ';' after the namespace", s)
		}
		ns, err := strconv.ParseUint(nsText, 10, 16)
		if err != nil {
			return n, fmt.Errorf("node id %q: the namespace is 0 to 65535", s)
		}
		n.ns, rest = uint16(ns), after
	}
	if len(rest) < 2 || rest[1] != '=' {
		return n, fmt.Errorf("node id %q: not i=, s=, g= or b=", s)
	}
	v := rest[2:]
	switch rest[0] {
	case 'i':
		num, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return n, fmt.Errorf("node id %q: a numeric identifier is 0 to 4294967295", s)
		}
		n.num = uint32(num)
	case 's':
		if v == "" {
			return n, fmt.Errorf("node id %q: empty string identifier", s)
		}
		n.kind, n.str = 1, v
	case 'g':
		h := strings.ReplaceAll(v, "-", "")
		if len(h) != 32 {
			return n, fmt.Errorf("node id %q: a GUID has 32 hex digits", s)
		}
		var raw [16]byte
		for i := range raw {
			b, err := strconv.ParseUint(h[2*i:2*i+2], 16, 8)
			if err != nil {
				return n, fmt.Errorf("node id %q: a GUID has 32 hex digits", s)
			}
			raw[i] = byte(b)
		}
		// Data1..Data3 are little endian on the wire.
		g := make([]byte, 16)
		binary.LittleEndian.PutUint32(g, binary.BigEndian.Uint32(raw[0:]))
		binary.LittleEndian.PutUint16(g[4:], binary.BigEndian.Uint16(raw[4:]))
		binary.LittleEndian.PutUint16(g[6:], binary.BigEndian.Uint16(raw[6:]))
		copy(g[8:], raw[8:])
		n.kind, n.str = 2, string(g)
	case 'b':
		b, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(b) == 0 {
			return n, fmt.Errorf("node id %q: an opaque identifier is base64", s)
		}
		n.kind, n.str = 3, string(b)
	default:
		return n, fmt.Errorf("node id %q: not i=, s=, g= or b=", s)
	}
	return n, nil
}

// uaQName is a QualifiedName.
type uaQName struct {
	ns   uint16
	name string
}

// uaDataValue is a DataValue.
type uaDataValue struct {
	value      *uaVariant // nil: no value
	status     uint32
	source     time.Time // zero: none
	server     time.Time
	hasStatus  bool // encode status even when it is Good
	sourcePico uint16
	serverPico uint16
}

// uaVariant is a Variant: a built-in type and a value of it, a scalar or a
// one-dimensional array ([]any).
type uaVariant struct {
	typ   byte
	array bool
	value any // scalar: bool, int8 ... float64, string, time.Time, []byte, uaNodeID, uint32 (StatusCode), uaQName, uaLocalized, uaExtObj
	items []any
}

// uaLocalized is a LocalizedText.
type uaLocalized struct{ locale, text string }

// uaExtObj is an ExtensionObject in its binary form.
type uaExtObj struct {
	typeID uaNodeID
	body   []byte // nil: no body
}

// uaEpoch is the DateTime epoch, 1601-01-01 UTC.
var uaEpoch = time.Date(1601, 1, 1, 0, 0, 0, 0, time.UTC)

// uaTicks is t as a DateTime: 100 ns intervals since uaEpoch; 0 for the zero
// time or one before the epoch.
func uaTicks(t time.Time) int64 {
	if t.IsZero() || t.Before(uaEpoch) {
		return 0
	}
	secs := t.Unix() - uaEpoch.Unix()
	if secs > math.MaxInt64/10_000_000-1 {
		return math.MaxInt64
	}
	return secs*10_000_000 + int64(t.Nanosecond())/100
}

// uaTime is a DateTime as a time; the zero time for 0 or less.
func uaTime(ticks int64) time.Time {
	if ticks <= 0 {
		return time.Time{}
	}
	return time.Unix(uaEpoch.Unix()+ticks/10_000_000, (ticks%10_000_000)*100).UTC()
}

// uaEnc builds a message.
type uaEnc struct{ b []byte }

func (e *uaEnc) u8(v byte) { e.b = append(e.b, v) }
func (e *uaEnc) boolean(v bool) {
	if v {
		e.u8(1)
	} else {
		e.u8(0)
	}
}
func (e *uaEnc) u16(v uint16)     { e.b = binary.LittleEndian.AppendUint16(e.b, v) }
func (e *uaEnc) u32(v uint32)     { e.b = binary.LittleEndian.AppendUint32(e.b, v) }
func (e *uaEnc) i32(v int32)      { e.u32(uint32(v)) }
func (e *uaEnc) u64(v uint64)     { e.b = binary.LittleEndian.AppendUint64(e.b, v) }
func (e *uaEnc) i64(v int64)      { e.u64(uint64(v)) }
func (e *uaEnc) f64(v float64)    { e.u64(math.Float64bits(v)) }
func (e *uaEnc) time(t time.Time) { e.i64(uaTicks(t)) }

// str writes a String; "" as the empty string.
func (e *uaEnc) str(s string) {
	e.i32(int32(len(s)))
	e.b = append(e.b, s...)
}

// nullStr writes a null String.
func (e *uaEnc) nullStr() { e.i32(-1) }

// optStr writes s, or a null String for "".
func (e *uaEnc) optStr(s string) {
	if s == "" {
		e.nullStr()
		return
	}
	e.str(s)
}

// bytes writes a ByteString; nil as null.
func (e *uaEnc) bytes(b []byte) {
	if b == nil {
		e.i32(-1)
		return
	}
	e.i32(int32(len(b)))
	e.b = append(e.b, b...)
}

// count writes an array's length.
func (e *uaEnc) count(n int) { e.i32(int32(n)) }

// strs writes an array of String.
func (e *uaEnc) strs(s []string) {
	e.count(len(s))
	for _, x := range s {
		e.str(x)
	}
}

func (e *uaEnc) nodeID(n uaNodeID) { e.nodeIDFlags(n, 0) }

func (e *uaEnc) nodeIDFlags(n uaNodeID, flags byte) {
	switch n.kind {
	case 0:
		switch {
		case n.ns == 0 && n.num <= 0xFF:
			e.u8(0x00 | flags)
			e.u8(byte(n.num))
		case n.ns <= 0xFF && n.num <= 0xFFFF:
			e.u8(0x01 | flags)
			e.u8(byte(n.ns))
			e.u16(uint16(n.num))
		default:
			e.u8(0x02 | flags)
			e.u16(n.ns)
			e.u32(n.num)
		}
	case 1:
		e.u8(0x03 | flags)
		e.u16(n.ns)
		e.str(n.str)
	case 2:
		e.u8(0x04 | flags)
		e.u16(n.ns)
		e.b = append(e.b, n.str...)
	default:
		e.u8(0x05 | flags)
		e.u16(n.ns)
		e.bytes([]byte(n.str))
	}
}

// expanded writes an ExpandedNodeId of the local server.
func (e *uaEnc) expanded(n uaNodeID) { e.nodeID(n) }

func (e *uaEnc) qname(q uaQName) {
	e.u16(q.ns)
	e.str(q.name)
}

func (e *uaEnc) localized(l uaLocalized) {
	var mask byte
	if l.locale != "" {
		mask |= 1
	}
	if l.text != "" {
		mask |= 2
	}
	e.u8(mask)
	if l.locale != "" {
		e.str(l.locale)
	}
	if l.text != "" {
		e.str(l.text)
	}
}

// text writes a LocalizedText without a locale.
func (e *uaEnc) text(s string) { e.localized(uaLocalized{text: s}) }

// extObj writes an ExtensionObject with a binary body.
func (e *uaEnc) extObj(typeID uint32, body []byte) {
	e.nodeID(uaNum(0, typeID))
	e.u8(1)
	e.bytes(body)
}

// nullExtObj writes an ExtensionObject with no body.
func (e *uaEnc) nullExtObj() {
	e.nodeID(uaNodeID{})
	e.u8(0)
}

// noDiag writes an empty DiagnosticInfo.
func (e *uaEnc) noDiag() { e.u8(0) }

// noDiags writes an empty array of DiagnosticInfo.
func (e *uaEnc) noDiags() { e.count(0) }

func (e *uaEnc) statuses(s []uint32) {
	e.count(len(s))
	for _, x := range s {
		e.u32(x)
	}
}

func (e *uaEnc) dataValue(d uaDataValue) {
	var mask byte
	if d.value != nil {
		mask |= 0x01
	}
	if d.status != 0 || d.hasStatus {
		mask |= 0x02
	}
	if !d.source.IsZero() {
		mask |= 0x04
	}
	if !d.server.IsZero() {
		mask |= 0x08
	}
	if d.sourcePico != 0 {
		mask |= 0x10
	}
	if d.serverPico != 0 {
		mask |= 0x20
	}
	e.u8(mask)
	if d.value != nil {
		e.variant(*d.value)
	}
	if mask&0x02 != 0 {
		e.u32(d.status)
	}
	if mask&0x04 != 0 {
		e.time(d.source)
	}
	if mask&0x10 != 0 {
		e.u16(d.sourcePico)
	}
	if mask&0x08 != 0 {
		e.time(d.server)
	}
	if mask&0x20 != 0 {
		e.u16(d.serverPico)
	}
}

func (e *uaEnc) variant(v uaVariant) {
	if v.typ == 0 {
		e.u8(0)
		return
	}
	if v.array {
		e.u8(v.typ | 0x80)
		e.count(len(v.items))
		for _, x := range v.items {
			e.scalar(v.typ, x)
		}
		return
	}
	e.u8(v.typ)
	e.scalar(v.typ, v.value)
}

// scalar writes one value of a built-in type.
func (e *uaEnc) scalar(typ byte, x any) {
	switch typ {
	case uaBoolean:
		e.boolean(x.(bool))
	case uaSByte:
		e.u8(byte(x.(int8)))
	case uaByte:
		e.u8(x.(uint8))
	case uaInt16:
		e.u16(uint16(x.(int16)))
	case uaUInt16:
		e.u16(x.(uint16))
	case uaInt32:
		e.i32(x.(int32))
	case uaUInt32, uaStatusCodeType:
		e.u32(x.(uint32))
	case uaInt64:
		e.i64(x.(int64))
	case uaUInt64:
		e.u64(x.(uint64))
	case uaFloat:
		e.u32(math.Float32bits(x.(float32)))
	case uaDouble:
		e.f64(x.(float64))
	case uaString:
		e.str(x.(string))
	case uaDateTime:
		e.time(x.(time.Time))
	case uaByteString:
		e.bytes(x.([]byte))
	case uaNodeIDType:
		e.nodeID(x.(uaNodeID))
	case uaQualifiedName:
		e.qname(x.(uaQName))
	case uaLocalizedText:
		e.localized(x.(uaLocalized))
	case uaExtensionObject:
		o := x.(uaExtObj)
		e.nodeID(o.typeID)
		if o.body == nil {
			e.u8(0)
		} else {
			e.u8(1)
			e.bytes(o.body)
		}
	default:
		panic(fmt.Sprintf("opcua: no encoding for built-in type %d", typ))
	}
}

// uaDec reads a message. After the first error every read returns zero and
// err stays set.
type uaDec struct {
	b   []byte
	err error
}

func (d *uaDec) take(n int) []byte {
	if d.err != nil || n < 0 || n > len(d.b) {
		d.fail()
		return nil
	}
	out := d.b[:n]
	d.b = d.b[n:]
	return out
}

func (d *uaDec) fail() {
	if d.err == nil {
		d.err = errUADecode
	}
	d.b = nil
}

func (d *uaDec) u8() byte {
	if b := d.take(1); b != nil {
		return b[0]
	}
	return 0
}
func (d *uaDec) boolean() bool { return d.u8() != 0 }
func (d *uaDec) u16() uint16 {
	if b := d.take(2); b != nil {
		return binary.LittleEndian.Uint16(b)
	}
	return 0
}
func (d *uaDec) u32() uint32 {
	if b := d.take(4); b != nil {
		return binary.LittleEndian.Uint32(b)
	}
	return 0
}
func (d *uaDec) i32() int32 { return int32(d.u32()) }
func (d *uaDec) u64() uint64 {
	if b := d.take(8); b != nil {
		return binary.LittleEndian.Uint64(b)
	}
	return 0
}
func (d *uaDec) i64() int64      { return int64(d.u64()) }
func (d *uaDec) f64() float64    { return math.Float64frombits(d.u64()) }
func (d *uaDec) time() time.Time { return uaTime(d.i64()) }

// length reads a String's, ByteString's or array's length: -1 for null.
// A length the rest of the message cannot hold fails.
func (d *uaDec) length(min int) int {
	n := d.i32()
	if n < 0 {
		return -1
	}
	if d.err == nil && (int(n) > uaMaxArray*64 || int(n)*min > len(d.b)) {
		d.fail()
		return -1
	}
	return int(n)
}

func (d *uaDec) str() string {
	n := d.length(1)
	if n < 0 {
		return ""
	}
	return string(d.take(n))
}

func (d *uaDec) bytes() []byte {
	n := d.length(1)
	if n < 0 {
		return nil
	}
	return append([]byte(nil), d.take(n)...)
}

// count reads an array's length, at least min bytes an element; -1 (null)
// reads as 0.
func (d *uaDec) count(min int) int {
	n := d.length(min)
	if n > uaMaxArray {
		d.fail()
		return 0
	}
	return max(n, 0)
}

func (d *uaDec) strs() []string {
	n := d.count(4)
	out := make([]string, 0, n)
	for range n {
		out = append(out, d.str())
	}
	return out
}

func (d *uaDec) u32s() []uint32 {
	n := d.count(4)
	out := make([]uint32, 0, n)
	for range n {
		out = append(out, d.u32())
	}
	return out
}

func (d *uaDec) nodeID() uaNodeID {
	n, _ := d.nodeIDFlags()
	return n
}

// nodeIDFlags reads a NodeId and the flags of its encoding byte (an
// ExpandedNodeId's 0x80 and 0x40).
func (d *uaDec) nodeIDFlags() (uaNodeID, byte) {
	enc := d.u8()
	var n uaNodeID
	switch enc & 0x0F {
	case 0x00:
		n.num = uint32(d.u8())
	case 0x01:
		n.ns = uint16(d.u8())
		n.num = uint32(d.u16())
	case 0x02:
		n.ns = d.u16()
		n.num = d.u32()
	case 0x03:
		n.ns = d.u16()
		n.kind, n.str = 1, d.str()
	case 0x04:
		n.ns = d.u16()
		n.kind, n.str = 2, string(d.take(16))
	case 0x05:
		n.ns = d.u16()
		n.kind, n.str = 3, string(d.bytes())
	default:
		d.fail()
	}
	return n, enc & 0xC0
}

// expanded reads an ExpandedNodeId; one with a namespace URI or a server
// index reads as the null NodeId (no node of this server).
func (d *uaDec) expanded() uaNodeID {
	n, flags := d.nodeIDFlags()
	local := true
	if flags&0x80 != 0 {
		_ = d.str()
		local = false
	}
	if flags&0x40 != 0 {
		if d.u32() != 0 {
			local = false
		}
	}
	if !local {
		return uaNodeID{}
	}
	return n
}

func (d *uaDec) qname() uaQName {
	return uaQName{ns: d.u16(), name: d.str()}
}

func (d *uaDec) localized() uaLocalized {
	var l uaLocalized
	mask := d.u8()
	if mask&1 != 0 {
		l.locale = d.str()
	}
	if mask&2 != 0 {
		l.text = d.str()
	}
	return l
}

func (d *uaDec) extObj() uaExtObj {
	o := uaExtObj{typeID: d.nodeID()}
	switch d.u8() {
	case 0:
	case 1, 2: // binary, XML
		o.body = d.bytes()
		if o.body == nil {
			o.body = []byte{}
		}
	default:
		d.fail()
	}
	return o
}

// diag skips a DiagnosticInfo.
func (d *uaDec) diag() {
	mask := d.u8()
	if mask&0x01 != 0 {
		d.i32()
	}
	if mask&0x02 != 0 {
		d.i32()
	}
	if mask&0x08 != 0 {
		d.i32()
	}
	if mask&0x04 != 0 {
		d.i32()
	}
	if mask&0x10 != 0 {
		d.str()
	}
	if mask&0x20 != 0 {
		d.u32()
	}
	if mask&0x40 != 0 {
		d.diag()
	}
}

func (d *uaDec) dataValue() uaDataValue {
	var v uaDataValue
	mask := d.u8()
	if mask&0x01 != 0 {
		x := d.variant()
		v.value = &x
	}
	if mask&0x02 != 0 {
		v.status, v.hasStatus = d.u32(), true
	}
	if mask&0x04 != 0 {
		v.source = d.time()
	}
	if mask&0x10 != 0 {
		v.sourcePico = d.u16()
	}
	if mask&0x08 != 0 {
		v.server = d.time()
	}
	if mask&0x20 != 0 {
		v.serverPico = d.u16()
	}
	return v
}

func (d *uaDec) variant() uaVariant {
	mask := d.u8()
	v := uaVariant{typ: mask & 0x3F, array: mask&0x80 != 0}
	if v.typ == 0 {
		return v
	}
	if v.typ > uaDiagnosticInfo {
		d.fail()
		return v
	}
	if v.array {
		n := d.count(1)
		v.items = make([]any, 0, n)
		for range n {
			v.items = append(v.items, d.scalar(v.typ))
		}
		if mask&0x40 != 0 { // dimensions
			for range d.count(4) {
				d.i32()
			}
		}
	} else {
		v.value = d.scalar(v.typ)
	}
	return v
}

// scalar reads one value of a built-in type.
func (d *uaDec) scalar(typ byte) any {
	switch typ {
	case uaBoolean:
		return d.boolean()
	case uaSByte:
		return int8(d.u8())
	case uaByte:
		return d.u8()
	case uaInt16:
		return int16(d.u16())
	case uaUInt16:
		return d.u16()
	case uaInt32:
		return d.i32()
	case uaUInt32, uaStatusCodeType:
		return d.u32()
	case uaInt64:
		return d.i64()
	case uaUInt64:
		return d.u64()
	case uaFloat:
		return math.Float32frombits(d.u32())
	case uaDouble:
		return d.f64()
	case uaString, uaXMLElement:
		return d.str()
	case uaDateTime:
		return d.time()
	case uaGUID:
		return string(d.take(16))
	case uaByteString:
		return d.bytes()
	case uaNodeIDType:
		return d.nodeID()
	case uaExpandedNodeID:
		return d.expanded()
	case uaQualifiedName:
		return d.qname()
	case uaLocalizedText:
		return d.localized()
	case uaExtensionObject:
		return d.extObj()
	case uaDataValueType:
		return d.dataValue()
	case uaVariantType:
		return d.variant()
	case uaDiagnosticInfo:
		d.diag()
		return nil
	}
	d.fail()
	return nil
}
