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

// The OPC UA server's address space: the standard Root, Objects, Types,
// Views and Server nodes a client looks for, and the Tags folder of bound
// tags; their attributes, references and values.

import (
	"fmt"
	"math"
	"reflect"
	"strconv"
	"strings"
	"time"
)

// Node classes.
const (
	uaClassObject       = 1
	uaClassVariable     = 2
	uaClassObjectType   = 8
	uaClassVariableType = 16
)

// Reference types (namespace 0).
const (
	uaRefReferences   = 31
	uaRefNonHierarch  = 32
	uaRefHierarchical = 33
	uaRefHasChild     = 34
	uaRefOrganizes    = 35
	uaRefHasEventSrc  = 36
	uaRefHasTypeDef   = 40
	uaRefAggregates   = 44
	uaRefHasSubtype   = 45
	uaRefHasProperty  = 46
	uaRefHasComponent = 47
	uaRefHasNotifier  = 48
)

// uaRefParent is each reference type's supertype.
var uaRefParent = map[uint32]uint32{
	uaRefNonHierarch: uaRefReferences, uaRefHierarchical: uaRefReferences,
	uaRefHasChild: uaRefHierarchical, uaRefOrganizes: uaRefHierarchical, uaRefHasEventSrc: uaRefHierarchical,
	uaRefHasNotifier: uaRefHasEventSrc, uaRefAggregates: uaRefHasChild, uaRefHasSubtype: uaRefHasChild,
	uaRefHasProperty: uaRefAggregates, uaRefHasComponent: uaRefAggregates, uaRefHasTypeDef: uaRefNonHierarch,
}

// uaRefIs says whether ref is base or, with subtypes, a subtype of it.
func uaRefIs(ref, base uint32, subtypes bool) bool {
	for {
		if ref == base {
			return true
		}
		if !subtypes {
			return false
		}
		p, ok := uaRefParent[ref]
		if !ok {
			return false
		}
		ref = p
	}
}

// Attribute ids.
const (
	uaAttrNodeID        = 1
	uaAttrNodeClass     = 2
	uaAttrBrowseName    = 3
	uaAttrDisplayName   = 4
	uaAttrDescription   = 5
	uaAttrWriteMask     = 6
	uaAttrUserWriteMask = 7
	uaAttrIsAbstract    = 8
	uaAttrEventNotifier = 12
	uaAttrValue         = 13
	uaAttrDataType      = 14
	uaAttrValueRank     = 15
	uaAttrArrayDims     = 16
	uaAttrAccessLevel   = 17
	uaAttrUserAccess    = 18
	uaAttrMinSampling   = 19
	uaAttrHistorizing   = 20
	uaAttrAccessLevelEx = 27
)

// Data types (namespace 0) the server's variables have beyond the
// built-in types.
const (
	uaTypeBaseData     = 24
	uaTypeDuration     = 290
	uaTypeUtcTime      = 294
	uaTypeServerState  = 852
	uaTypeServerStatus = 862
	uaTypeBuildInfo    = 338
)

// uaNamespaceTags is namespace 1's URI.
const uaNamespaceTags = "urn:apiarytech:opcua:tags"

// uaRef is a reference from a node.
type uaRef struct {
	typ     uint32
	forward bool
	target  uaNodeID
}

// uaNode is a node of the address space.
type uaNode struct {
	id       uaNodeID
	class    uint32
	browse   uaQName
	display  string
	desc     string
	typeDef  uaNodeID
	refs     []uaRef
	abstract bool

	// A variable: a fixed data type and value, or a tag's.
	dataType uint32
	rank     int32
	value    func() uaDataValue
	tag      string
	writable bool // an InOut binding
}

// uaSpace is the address space.
type uaSpace struct {
	nodes map[string]*uaNode
	tags  []*uaNode // the Tags folder's variables, in binding order
}

func (sp *uaSpace) node(id uaNodeID) *uaNode { return sp.nodes[id.String()] }

func (sp *uaSpace) add(n *uaNode) *uaNode {
	sp.nodes[n.id.String()] = n
	if !n.typeDef.null() {
		n.refs = append(n.refs, uaRef{uaRefHasTypeDef, true, n.typeDef})
	}
	return n
}

// link adds a reference and its inverse.
func (sp *uaSpace) link(from *uaNode, typ uint32, to *uaNode) {
	from.refs = append(from.refs, uaRef{typ, true, to.id})
	to.refs = append(to.refs, uaRef{typ, false, from.id})
}

// newUASpace builds the address space of a server's bindings.
func newUASpace(s *Server, vars []Variable) (*uaSpace, error) {
	sp := &uaSpace{nodes: map[string]*uaNode{}}
	folder := uaNum(0, 61)
	obj := func(id uint32, name string, typeDef uaNodeID) *uaNode {
		return sp.add(&uaNode{id: uaNum(0, id), class: uaClassObject, browse: uaQName{0, name}, display: name, typeDef: typeDef})
	}
	for _, t := range []struct {
		id    uint32
		class uint32
		name  string
	}{{58, uaClassObjectType, "BaseObjectType"}, {61, uaClassObjectType, "FolderType"},
		{62, uaClassVariableType, "BaseVariableType"}, {63, uaClassVariableType, "BaseDataVariableType"},
		{68, uaClassVariableType, "PropertyType"}, {2004, uaClassObjectType, "ServerType"},
		{2138, uaClassVariableType, "ServerStatusType"}, {3051, uaClassVariableType, "BuildInfoType"}} {
		sp.add(&uaNode{id: uaNum(0, t.id), class: t.class, browse: uaQName{0, t.name}, display: t.name,
			abstract: t.id == 58 || t.id == 62, rank: -2, dataType: uaTypeBaseData})
	}
	root := obj(84, "Root", folder)
	objects := obj(85, "Objects", folder)
	types := obj(86, "Types", folder)
	views := obj(87, "Views", folder)
	sp.link(root, uaRefOrganizes, objects)
	sp.link(root, uaRefOrganizes, types)
	sp.link(root, uaRefOrganizes, views)

	server := obj(2253, "Server", uaNum(0, 2004))
	sp.link(objects, uaRefOrganizes, server)
	fixed := func(id uint32, name string, parent *uaNode, ref uint32, typeDef uint32, dataType uint32, rank int32, value func() uaVariant) {
		n := sp.add(&uaNode{id: uaNum(0, id), class: uaClassVariable, browse: uaQName{0, name}, display: name,
			typeDef: uaNum(0, typeDef), dataType: dataType, rank: rank})
		n.value = func() uaDataValue {
			v := value()
			return uaDataValue{value: &v, source: time.Now(), server: time.Now()}
		}
		sp.link(parent, ref, n)
	}
	strArray := func(items ...string) uaVariant {
		v := uaVariant{typ: uaString, array: true}
		for _, x := range items {
			v.items = append(v.items, x)
		}
		return v
	}
	fixed(2254, "ServerArray", server, uaRefHasProperty, 68, uaString, 1, func() uaVariant {
		s.mu.Lock()
		defer s.mu.Unlock()
		return strArray(s.appURI)
	})
	fixed(2255, "NamespaceArray", server, uaRefHasProperty, 68, uaString, 1, func() uaVariant {
		return strArray("http://opcfoundation.org/UA/", uaNamespaceTags)
	})
	fixed(2267, "ServiceLevel", server, uaRefHasProperty, 68, uaByte, -1, func() uaVariant {
		return uaVariant{typ: uaByte, value: uint8(255)}
	})
	fixed(2994, "Auditing", server, uaRefHasProperty, 68, uaBoolean, -1, func() uaVariant {
		return uaVariant{typ: uaBoolean, value: false}
	})
	status := sp.add(&uaNode{id: uaNum(0, 2256), class: uaClassVariable, browse: uaQName{0, "ServerStatus"}, display: "ServerStatus",
		typeDef: uaNum(0, 2138), dataType: uaTypeServerStatus, rank: -1})
	status.value = func() uaDataValue {
		v := uaVariant{typ: uaExtensionObject, value: uaExtObj{typeID: uaNum(0, 864), body: s.serverStatus()}}
		return uaDataValue{value: &v, source: time.Now(), server: time.Now()}
	}
	sp.link(server, uaRefHasComponent, status)
	fixed(2257, "StartTime", status, uaRefHasComponent, 63, uaTypeUtcTime, -1, func() uaVariant {
		return uaVariant{typ: uaDateTime, value: s.start}
	})
	fixed(2258, "CurrentTime", status, uaRefHasComponent, 63, uaTypeUtcTime, -1, func() uaVariant {
		return uaVariant{typ: uaDateTime, value: time.Now()}
	})
	fixed(2259, "State", status, uaRefHasComponent, 63, uaTypeServerState, -1, func() uaVariant {
		return uaVariant{typ: uaInt32, value: int32(0)} // Running
	})
	fixed(2260, "BuildInfo", status, uaRefHasComponent, 3051, uaTypeBuildInfo, -1, func() uaVariant {
		return uaVariant{typ: uaExtensionObject, value: uaExtObj{typeID: uaNum(0, 340), body: s.buildInfo()}}
	})

	tags := sp.add(&uaNode{id: uaStr(1, "Tags"), class: uaClassObject, browse: uaQName{1, "Tags"}, display: "Tags",
		typeDef: folder})
	sp.link(objects, uaRefOrganizes, tags)
	for _, b := range vars {
		id, err := uaVariableID(b)
		if err != nil {
			return nil, fmt.Errorf("tag %q: %w", b.Tag, err)
		}
		if sp.node(id) != nil {
			return nil, fmt.Errorf("tag %q: node %s is bound twice", b.Tag, id)
		}
		name := b.Tag
		if id.kind == 1 {
			name = id.str
		}
		n := sp.add(&uaNode{id: id, class: uaClassVariable, browse: uaQName{1, name}, display: name,
			typeDef: uaNum(0, 63), tag: b.Tag, writable: b.Writable, desc: b.Description})
		sp.link(tags, uaRefOrganizes, n)
		sp.tags = append(sp.tags, n)
	}
	return sp, nil
}

// uaVariableID is a variable's NodeId.
func uaVariableID(b Variable) (uaNodeID, error) {
	if b.Tag == "" {
		return uaNodeID{}, fmt.Errorf("a variable without a tag")
	}
	addr := strings.TrimSpace(b.NodeID)
	if addr == "" {
		return uaStr(1, b.Tag), nil
	}
	if strings.HasPrefix(addr, "ns=") || strings.HasPrefix(addr, "i=") || strings.HasPrefix(addr, "s=") {
		id, err := parseUANodeID(addr)
		if err != nil {
			return id, err
		}
		if id.ns != 1 {
			return id, fmt.Errorf("node %s: a tag's node is in namespace 1", addr)
		}
		return id, nil
	}
	return uaStr(1, addr), nil
}

// serverStatus is the ServerStatusDataType body of the ServerStatus value.
func (s *Server) serverStatus() []byte {
	e := &uaEnc{}
	e.time(s.start)
	e.time(time.Now())
	e.i32(0) // Running
	e.b = append(e.b, s.buildInfo()...)
	e.u32(0)
	e.text("")
	return e.b
}

// buildInfo is the BuildInfo body.
func (s *Server) buildInfo() []byte {
	e := &uaEnc{}
	e.str(uaProductURI)
	e.str("apiarytech")
	e.str("apiarytech OPC UA server")
	e.str("1")
	e.str("1")
	e.time(s.start)
	return e.b
}

// uaTimeType and uaDurationTypes are the Go types served as DateTime and
// as Duration (milliseconds).
var (
	uaTimeType      = reflect.TypeFor[time.Time]()
	uaDurationTypes = map[reflect.Type]bool{reflect.TypeFor[time.Duration](): true}
)

// uaScalarType is the built-in type and data type a Go type is served as;
// 0 when it cannot be.
func uaScalarType(t reflect.Type) (builtin byte, dataType uint32) {
	if uaDurationTypes[t] {
		return uaDouble, uaTypeDuration
	}
	switch t.Kind() {
	case reflect.Bool:
		return uaBoolean, uaBoolean
	case reflect.Int8:
		return uaSByte, uaSByte
	case reflect.Uint8:
		return uaByte, uaByte
	case reflect.Int16:
		return uaInt16, uaInt16
	case reflect.Uint16:
		return uaUInt16, uaUInt16
	case reflect.Int32:
		return uaInt32, uaInt32
	case reflect.Uint32:
		return uaUInt32, uaUInt32
	case reflect.Int64, reflect.Int:
		return uaInt64, uaInt64
	case reflect.Uint64, reflect.Uint:
		return uaUInt64, uaUInt64
	case reflect.Float32:
		return uaFloat, uaFloat
	case reflect.Float64:
		return uaDouble, uaDouble
	case reflect.String:
		return uaString, uaString
	case reflect.Struct:
		if t.ConvertibleTo(uaTimeType) {
			return uaDateTime, uaDateTime
		}
	}
	return 0, 0
}

// uaScalar is one Go value as its built-in type's Go value.
func uaScalar(v reflect.Value, builtin byte) any {
	if uaDurationTypes[v.Type()] {
		return float64(v.Int()) / float64(time.Millisecond)
	}
	switch builtin {
	case uaBoolean:
		return v.Bool()
	case uaSByte:
		return int8(v.Int())
	case uaByte:
		return uint8(v.Uint())
	case uaInt16:
		return int16(v.Int())
	case uaUInt16:
		return uint16(v.Uint())
	case uaInt32:
		return int32(v.Int())
	case uaUInt32:
		return uint32(v.Uint())
	case uaInt64:
		return v.Int()
	case uaUInt64:
		return v.Uint()
	case uaFloat:
		return float32(v.Float())
	case uaDouble:
		return v.Float()
	case uaString:
		return v.String()
	case uaDateTime:
		return v.Convert(uaTimeType).Interface().(time.Time)
	}
	return nil
}

// uaValueOf is a tag's value as a Variant, its data type and value rank;
// ok false for a type the server cannot serve.
func uaValueOf(x any) (v uaVariant, dataType uint32, rank int32, ok bool) {
	if x == nil {
		return v, 0, 0, false
	}
	rv := reflect.ValueOf(x)
	if rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array {
		b, dt := uaScalarType(rv.Type().Elem())
		if b == 0 {
			return v, 0, 0, false
		}
		v = uaVariant{typ: b, array: true, items: make([]any, rv.Len())}
		for i := range v.items {
			v.items[i] = uaScalar(rv.Index(i), b)
		}
		return v, dt, 1, true
	}
	b, dt := uaScalarType(rv.Type())
	if b == 0 {
		return v, 0, 0, false
	}
	return uaVariant{typ: b, value: uaScalar(rv, b)}, dt, -1, true
}

// uaQualityStatus is a tag quality's status code.
func uaQualityStatus(q Quality) uint32 {
	switch q {
	case QualityGood:
		return uaGood
	case QualityUncertain:
		return uaUncertain
	case QualityBad:
		return uaBad
	}
	return uaBadWaitingForInitialData
}

// tagValue is a tag variable's value.
func (s *Server) tagValue(n *uaNode) uaDataValue {
	now := time.Now()
	t, ok := s.cfg.Source.Read(n.tag)
	if !ok {
		return uaDataValue{status: uaBadWaitingForInitialData, server: now}
	}
	v, _, _, ok := uaValueOf(t.Value)
	if !ok {
		if t.Value == nil {
			return uaDataValue{status: uaBadWaitingForInitialData, server: now}
		}
		return uaDataValue{status: uaBadNotSupported, server: now}
	}
	dv := uaDataValue{value: &v, status: uaQualityStatus(t.Quality), source: t.Time, server: now}
	if dv.status == uaBadWaitingForInitialData {
		dv.value = nil
	}
	return dv
}

// value is a variable's value.
func (s *Server) value(n *uaNode) uaDataValue {
	if n.value != nil {
		return n.value()
	}
	return s.tagValue(n)
}

// uaAccess is a variable's AccessLevel and, for a session, UserAccessLevel.
func (s *Server) access(n *uaNode, sess *uaSession, u *uaConn) (level, user byte) {
	level = 1 // CurrentRead
	if n.writable {
		level |= 2 // CurrentWrite
	}
	user = 1
	if n.writable && sess != nil && sess.mayWrite() && u != nil && u.writes {
		user |= 2
	}
	return level, user
}

// readAttribute is one attribute of a node; ok false when the node has no
// such attribute.
func (s *Server) readAttribute(n *uaNode, attr uint32, sess *uaSession, u *uaConn) (uaDataValue, bool) {
	val := func(v uaVariant) (uaDataValue, bool) { return uaDataValue{value: &v}, true }
	switch attr {
	case uaAttrNodeID:
		return val(uaVariant{typ: uaNodeIDType, value: n.id})
	case uaAttrNodeClass:
		return val(uaVariant{typ: uaInt32, value: int32(n.class)})
	case uaAttrBrowseName:
		return val(uaVariant{typ: uaQualifiedName, value: n.browse})
	case uaAttrDisplayName:
		return val(uaVariant{typ: uaLocalizedText, value: uaLocalized{text: n.display}})
	case uaAttrDescription:
		return val(uaVariant{typ: uaLocalizedText, value: uaLocalized{text: n.desc}})
	case uaAttrWriteMask, uaAttrUserWriteMask:
		return val(uaVariant{typ: uaUInt32, value: uint32(0)})
	}
	switch n.class {
	case uaClassObject:
		if attr == uaAttrEventNotifier {
			return val(uaVariant{typ: uaByte, value: uint8(0)})
		}
	case uaClassObjectType:
		if attr == uaAttrIsAbstract {
			return val(uaVariant{typ: uaBoolean, value: n.abstract})
		}
	case uaClassVariableType:
		switch attr {
		case uaAttrIsAbstract:
			return val(uaVariant{typ: uaBoolean, value: n.abstract})
		case uaAttrDataType:
			return val(uaVariant{typ: uaNodeIDType, value: uaNum(0, n.dataType)})
		case uaAttrValueRank:
			return val(uaVariant{typ: uaInt32, value: n.rank})
		case uaAttrArrayDims:
			return val(uaVariant{typ: uaUInt32, array: true})
		}
	case uaClassVariable:
		switch attr {
		case uaAttrValue:
			return s.value(n), true
		case uaAttrDataType, uaAttrValueRank, uaAttrArrayDims:
			dt, rank, dims := n.dataType, n.rank, -1
			if n.tag != "" {
				dt, rank = uaTypeBaseData, -2
				if t, ok := s.cfg.Source.Read(n.tag); ok {
					if v, d, r, ok := uaValueOf(t.Value); ok {
						dt, rank = d, r
						if v.array {
							dims = len(v.items)
						}
					}
				}
			}
			switch attr {
			case uaAttrDataType:
				return val(uaVariant{typ: uaNodeIDType, value: uaNum(0, dt)})
			case uaAttrValueRank:
				return val(uaVariant{typ: uaInt32, value: rank})
			}
			if dims < 0 {
				return uaDataValue{}, true // no dimensions: a null value
			}
			return val(uaVariant{typ: uaUInt32, array: true, items: []any{uint32(dims)}})
		case uaAttrAccessLevel, uaAttrUserAccess:
			level, user := s.access(n, sess, u)
			if attr == uaAttrUserAccess {
				level = user
			}
			return val(uaVariant{typ: uaByte, value: level})
		case uaAttrAccessLevelEx:
			level, _ := s.access(n, sess, u)
			return val(uaVariant{typ: uaUInt32, value: uint32(level)})
		case uaAttrMinSampling:
			return val(uaVariant{typ: uaDouble, value: float64(uaMinSampling / time.Millisecond)})
		case uaAttrHistorizing:
			return val(uaVariant{typ: uaBoolean, value: false})
		}
	}
	return uaDataValue{}, false
}

// uaIndexRange reads a one-dimensional NumericRange, "3" or "2:5".
func uaIndexRange(r string) (lo, hi int, err error) {
	a, b, isRange := strings.Cut(r, ":")
	lo, err = strconv.Atoi(a)
	if err != nil || lo < 0 {
		return 0, 0, fmt.Errorf("index range %q", r)
	}
	hi = lo
	if isRange {
		hi, err = strconv.Atoi(b)
		if err != nil || hi <= lo {
			return 0, 0, fmt.Errorf("index range %q", r)
		}
	}
	return lo, hi, nil
}

// applyIndexRange narrows a value to an index range.
func applyIndexRange(dv uaDataValue, r string) uaDataValue {
	lo, hi, err := uaIndexRange(r)
	if err != nil {
		return uaDataValue{status: uaBadIndexRangeInvalid}
	}
	if dv.value == nil {
		return dv
	}
	v := *dv.value
	switch {
	case v.array:
		if lo >= len(v.items) {
			return uaDataValue{status: uaBadIndexRangeNoData}
		}
		v.items = v.items[lo:min(hi+1, len(v.items))]
	case v.typ == uaString:
		s := v.value.(string)
		if lo >= len(s) {
			return uaDataValue{status: uaBadIndexRangeNoData}
		}
		v.value = s[lo:min(hi+1, len(s))]
	default:
		return uaDataValue{status: uaBadIndexRangeNoData}
	}
	dv.value = &v
	return dv
}

// uaConvert converts a written Variant to a tag value's Go type: a number
// to any numeric type it fits, a Boolean to a BOOL, a String to a string, a
// DateTime to a date or time, milliseconds to a TIME.
func uaConvert(t reflect.Type, v uaVariant, current any) (any, uint32) {
	if v.array {
		cur := reflect.ValueOf(current)
		if t.Kind() != reflect.Slice || cur.Len() != len(v.items) {
			return nil, uaBadTypeMismatch
		}
		out := reflect.MakeSlice(t, len(v.items), len(v.items))
		for i, x := range v.items {
			e, st := uaConvertScalar(t.Elem(), v.typ, x)
			if st != uaGood {
				return nil, st
			}
			out.Index(i).Set(reflect.ValueOf(e))
		}
		return out.Interface(), uaGood
	}
	if t.Kind() == reflect.Slice || t.Kind() == reflect.Array {
		return nil, uaBadTypeMismatch
	}
	return uaConvertScalar(t, v.typ, v.value)
}

func uaConvertScalar(t reflect.Type, typ byte, x any) (any, uint32) {
	out := reflect.New(t).Elem()
	if uaDurationTypes[t] {
		f, ok := uaFloat64(x)
		if !ok || math.Abs(f) > float64(math.MaxInt64)/float64(time.Millisecond) {
			return nil, uaBadTypeMismatch
		}
		out.SetInt(int64(math.Round(f * float64(time.Millisecond))))
		return out.Interface(), uaGood
	}
	switch t.Kind() {
	case reflect.Bool:
		b, ok := x.(bool)
		if !ok {
			return nil, uaBadTypeMismatch
		}
		out.SetBool(b)
	case reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Int:
		i, st := uaInt(x)
		if st != uaGood {
			return nil, st
		}
		if out.OverflowInt(i) {
			return nil, uaBadOutOfRange
		}
		out.SetInt(i)
	case reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uint:
		i, st := uaUint(x)
		if st != uaGood {
			return nil, st
		}
		if out.OverflowUint(i) {
			return nil, uaBadOutOfRange
		}
		out.SetUint(i)
	case reflect.Float32, reflect.Float64:
		f, ok := uaFloat64(x)
		if !ok {
			return nil, uaBadTypeMismatch
		}
		if t.Kind() == reflect.Float32 && !math.IsInf(f, 0) && !math.IsNaN(f) && math.Abs(f) > math.MaxFloat32 {
			return nil, uaBadOutOfRange
		}
		out.SetFloat(f)
	case reflect.String:
		s, ok := x.(string)
		if !ok || typ != uaString {
			return nil, uaBadTypeMismatch
		}
		out.SetString(s)
	case reflect.Struct:
		tm, ok := x.(time.Time)
		if !ok || !uaTimeType.ConvertibleTo(t) {
			return nil, uaBadTypeMismatch
		}
		out.Set(reflect.ValueOf(tm).Convert(t))
	default:
		return nil, uaBadTypeMismatch
	}
	return out.Interface(), uaGood
}

// uaFloat64 is a numeric Variant value as a float64.
func uaFloat64(x any) (float64, bool) {
	switch v := x.(type) {
	case float32:
		return float64(v), true
	case float64:
		return v, true
	}
	if i, st := uaInt(x); st == uaGood {
		return float64(i), true
	}
	if u, st := uaUint(x); st == uaGood {
		return float64(u), true
	}
	return 0, false
}

// uaInt is an integer Variant value, or a float one with no fraction, as an
// int64.
func uaInt(x any) (int64, uint32) {
	switch v := x.(type) {
	case int8:
		return int64(v), uaGood
	case int16:
		return int64(v), uaGood
	case int32:
		return int64(v), uaGood
	case int64:
		return v, uaGood
	case uint8:
		return int64(v), uaGood
	case uint16:
		return int64(v), uaGood
	case uint32:
		return int64(v), uaGood
	case uint64:
		if v > math.MaxInt64 {
			return 0, uaBadOutOfRange
		}
		return int64(v), uaGood
	case float32, float64:
		f, _ := uaFloat64(v)
		if f != math.Trunc(f) || math.IsInf(f, 0) || math.IsNaN(f) {
			return 0, uaBadTypeMismatch
		}
		if f < math.MinInt64 || f >= math.MaxInt64 {
			return 0, uaBadOutOfRange
		}
		return int64(f), uaGood
	}
	return 0, uaBadTypeMismatch
}

// uaUint is an integer Variant value as a uint64.
func uaUint(x any) (uint64, uint32) {
	if v, ok := x.(uint64); ok {
		return v, uaGood
	}
	if f, ok := x.(float64); ok && f >= math.MaxInt64 && f < math.MaxUint64 && f == math.Trunc(f) {
		return uint64(f), uaGood
	}
	i, st := uaInt(x)
	if st != uaGood {
		return 0, st
	}
	if i < 0 {
		return 0, uaBadOutOfRange
	}
	return uint64(i), uaGood
}
