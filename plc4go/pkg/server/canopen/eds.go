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
	"fmt"
	"strings"
	"time"
)

// EDS is the electronic data sheet of the device (CiA 306), the file a master's configuration tool
// reads to know its objects. The node id is left open, as the format has it.
func (s *Server) EDS(now time.Time) string {
	var eds strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&eds, format+"\r\n", args...) }
	section := func(name string) { line("\r\n[%s]", name) }

	name := edsText(s.cfg.Name)
	if name == "" {
		name = "CANopen device"
	}
	line("[FileInfo]")
	line("FileName=device.eds")
	line("FileVersion=1")
	line("FileRevision=0")
	line("EDSVersion=4.0")
	line("Description=%s", name)
	line("CreationTime=%s", now.Format("03:04PM"))
	line("CreationDate=%s", now.Format("01-02-2006"))
	line("CreatedBy=PLC4X")

	section("DeviceInfo")
	line("VendorName=")
	line("VendorNumber=0x%X", s.cfg.Vendor)
	line("ProductName=%s", name)
	line("ProductNumber=0x%X", s.cfg.Product)
	line("RevisionNumber=0x%X", s.cfg.Revision)
	line("OrderCode=")
	for _, rate := range []int{10, 20, 50, 125, 250, 500, 800, 1000} {
		line("BaudRate_%d=1", rate)
	}
	line("SimpleBootUpMaster=0")
	line("SimpleBootUpSlave=1")
	line("Granularity=1")
	line("DynamicChannelsSupported=0")
	line("GroupMessaging=0")
	line("NrOfRXPDO=%d", pdoCount)
	line("NrOfTXPDO=%d", pdoCount)
	line("LSS_Supported=0")

	section("DummyUsage")
	for index := 1; index <= 7; index++ {
		line("Dummy%04X=1", index)
	}

	var mandatory, optional, manufacturer []uint16
	for _, index := range s.dict.sortedIndexes() {
		switch {
		case index == 0x1000 || index == 0x1001 || index == 0x1018:
			mandatory = append(mandatory, index)
		case index >= 0x2000 && index < 0x6000:
			manufacturer = append(manufacturer, index)
		default:
			optional = append(optional, index)
		}
	}
	for _, group := range []struct {
		name    string
		indexes []uint16
	}{{"MandatoryObjects", mandatory}, {"OptionalObjects", optional}, {"ManufacturerObjects", manufacturer}} {
		section(group.name)
		line("SupportedObjects=%d", len(group.indexes))
		for i, index := range group.indexes {
			line("%d=0x%04X", i+1, index)
		}
		for _, index := range group.indexes {
			info := s.dict.indexes[index]
			subs := s.dict.subs(index)
			section(fmt.Sprintf("%04X", index))
			line("ParameterName=%s", edsText(info.name))
			line("ObjectType=0x%X", info.objectType)
			if info.objectType == objectVar {
				writeEDSEntry(line, subs[0])
				continue
			}
			line("SubNumber=%d", len(subs))
			for _, e := range subs {
				section(fmt.Sprintf("%04Xsub%X", index, e.sub))
				line("ParameterName=%s", edsText(e.name))
				line("ObjectType=0x%X", objectVar)
				writeEDSEntry(line, e)
			}
		}
	}
	return eds.String()
}

func writeEDSEntry(line func(string, ...any), e *entry) {
	access := "ro"
	if e.writable {
		access = "rw"
	}
	value := e.eds
	switch {
	case e.tag != "" || value != "":
	case e.dataType == VISIBLE_STRING:
		value = edsText(string(e.initial))
	default:
		value = fmt.Sprintf("0x%X", toUint(e.initial))
	}
	mapping := 0
	if e.mappable {
		mapping = 1
	}
	line("DataType=0x%04X", types[e.dataType].code)
	line("AccessType=%s", access)
	line("DefaultValue=%s", value)
	line("PDOMapping=%d", mapping)
}

// edsText makes a text safe for a line of the file.
func edsText(text string) string {
	text = strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return '_'
		}
		return r
	}, text)
	return text[:min(len(text), 241)]
}
