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
	"encoding/binary"
	"time"

	"github.com/apache/plc4x/plc4go/spi/errors"
)

// sdoTransfer is a segmented transfer in progress. The one SDO channel carries one at a time.
type sdoTransfer struct {
	entry *entry
	// upload is from the server to the client.
	upload bool
	// data is what is left to send, or what has come so far.
	data []byte
	// size is the announced size of a download, 0 for none.
	size   uint32
	toggle byte
	last   time.Time
}

// handleSDO answers one request of the SDO client (CiA 301, 7.2.4).
func (s *Server) handleSDO(request []byte, now time.Time) {
	command := request[0]
	at := address{binary.LittleEndian.Uint16(request[1:3]), request[3]}
	switch command >> 5 {
	case 0:
		s.downloadSegment(request, now)
	case 1:
		s.initiateDownload(at, request, now)
	case 2:
		s.initiateUpload(at, now)
	case 3:
		s.uploadSegment(command, now)
	case 4:
		s.transfer = nil
	default:
		// Block transfers, or nothing CiA 301 knows.
		s.abort(at, abortCommand)
	}
}

func (s *Server) answer(data []byte) {
	response := make([]byte, 8)
	copy(response, data)
	s.send(0x580+uint32(s.cfg.NodeID), response)
}

func (s *Server) answerAt(command byte, at address, data []byte) {
	s.answer(append([]byte{command, byte(at.index), byte(at.index >> 8), at.sub}, data...))
}

func (s *Server) abort(at address, code AbortCode) {
	s.transfer = nil
	s.answerAt(0x80, at, binary.LittleEndian.AppendUint32(nil, uint32(code)))
}

func (s *Server) initiateUpload(at address, now time.Time) {
	s.transfer = nil
	e, code := s.dict.find(at)
	if code != noAbort {
		s.abort(at, code)
		return
	}
	data := e.data
	if e.tag != "" {
		value, ok := s.cfg.Source.Read(e.tag)
		if !ok {
			s.abort(at, abortNoData)
			return
		}
		var err error
		if data, err = encode(e.dataType, value); err != nil {
			s.report(errors.Wrapf(err, "%s (%s)", e.address, e.name))
			s.abort(at, abortCannotStore)
			return
		}
		if s.cfg.OnRead != nil {
			s.cfg.OnRead(e.tag)
		}
	}
	if len(data) >= 1 && len(data) <= 4 {
		s.answerAt(0x43|byte(4-len(data))<<2, at, data)
		return
	}
	s.transfer = &sdoTransfer{entry: e, upload: true, data: data, last: now}
	s.answerAt(0x41, at, binary.LittleEndian.AppendUint32(nil, uint32(len(data))))
}

func (s *Server) uploadSegment(command byte, now time.Time) {
	t := s.transfer
	if t == nil || !t.upload {
		s.abort(address{}, abortCommand)
		return
	}
	if command&0x10 != t.toggle {
		s.abort(t.entry.address, abortToggle)
		return
	}
	count := min(len(t.data), 7)
	response := append([]byte{t.toggle | byte(7-count)<<1}, t.data[:count]...)
	t.data = t.data[count:]
	t.toggle ^= 0x10
	t.last = now
	if len(t.data) == 0 {
		response[0] |= 1
		s.transfer = nil
	}
	s.answer(response)
}

func (s *Server) initiateDownload(at address, request []byte, now time.Time) {
	s.transfer = nil
	e, code := s.dict.find(at)
	if code == noAbort && !e.writable {
		code = abortReadOnly
	}
	if code != noAbort {
		s.abort(at, code)
		return
	}
	command := request[0]
	sized := command&1 != 0
	if command&2 != 0 {
		data := request[4:]
		switch {
		case sized:
			data = data[:4-command>>2&3]
		case e.dataType.size() != 0:
			// The client doesn't say how many of the four bytes count; the type does.
			data = data[:min(e.dataType.size(), 4)]
		}
		if code := s.download(e, append([]byte{}, data...)); code != noAbort {
			s.abort(at, code)
			return
		}
		s.answerAt(0x60, at, nil)
		return
	}
	t := &sdoTransfer{entry: e, last: now}
	if sized {
		t.size = binary.LittleEndian.Uint32(request[4:])
		if code := checkLength(e, int64(t.size)); code != noAbort {
			s.abort(at, code)
			return
		}
	}
	s.transfer = t
	s.answerAt(0x60, at, nil)
}

func (s *Server) downloadSegment(request []byte, now time.Time) {
	t := s.transfer
	if t == nil || t.upload {
		s.abort(address{}, abortCommand)
		return
	}
	command := request[0]
	if command&0x10 != t.toggle {
		s.abort(t.entry.address, abortToggle)
		return
	}
	t.data = append(t.data, request[1:8-command>>1&7]...)
	if len(t.data) > maxStringLength {
		s.abort(t.entry.address, abortLengthTooHigh)
		return
	}
	t.last = now
	if command&1 != 0 {
		code := noAbort
		if t.size != 0 && int(t.size) != len(t.data) {
			code = abortLength
		} else {
			code = s.download(t.entry, t.data)
		}
		if code != noAbort {
			s.abort(t.entry.address, code)
			return
		}
		s.transfer = nil
	}
	s.answer([]byte{0x20 | t.toggle})
	t.toggle ^= 0x10
}

func checkLength(e *entry, length int64) AbortCode {
	size := int64(e.dataType.size())
	switch {
	case size == 0 && length > maxStringLength, size != 0 && length > size:
		return abortLengthTooHigh
	case length < size:
		return abortLengthTooLow
	}
	return noAbort
}

// download takes a value the client wrote.
func (s *Server) download(e *entry, data []byte) AbortCode {
	if code := checkLength(e, int64(len(data))); code != noAbort {
		return code
	}
	if e.tag != "" {
		return s.write(e, "SDO", data)
	}
	if e.check != nil {
		if code := e.check(toUint(data)); code != noAbort {
			return code
		}
	}
	e.data = data
	if e.changed != nil {
		e.changed()
	}
	return noAbort
}

// write hands a value to the Source.
func (s *Server) write(e *entry, from string, data []byte) AbortCode {
	value := decode(e.dataType, data)
	if err := s.cfg.Source.Write(e.tag, from, value); err != nil {
		s.report(errors.Wrapf(err, "%s wrote %s (%s)", from, e.address, e.name))
		return abortCannotStore
	}
	if s.cfg.OnWrite != nil {
		s.cfg.OnWrite(e.tag, from, value)
	}
	return noAbort
}
