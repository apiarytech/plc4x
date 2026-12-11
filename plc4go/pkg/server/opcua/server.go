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

// Package opcua is an OPC UA server over UA TCP (OPC 10000-6, 10000-4): it
// serves a set of variables, read from and written to a Source, in one
// folder, Tags, under Objects. It answers discovery, sessions, Browse,
// BrowseNext, TranslateBrowsePathsToNodeIds, Read, Write and subscriptions
// to data changes, over the None and Basic256Sha256 security policies, to
// anonymous clients and to users with a password.
//
// The encoding is written field by field here (codec.go), so the server
// needs nothing of the OPC UA driver's generated model.
package opcua

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"sync"
	"time"
)

// Quality is how trustworthy a value is.
type Quality int

const (
	QualityUnknown   Quality = iota // no value yet: read as BadWaitingForInitialData
	QualityGood                     // Good
	QualityUncertain                // Uncertain
	QualityBad                      // Bad
)

// Value is a variable's value: a bool, an integer or float type, a string,
// a time.Time (or a type convertible to one), a time.Duration (served as a
// Duration in milliseconds), or a slice of one of them.
type Value struct {
	Value   any
	Quality Quality
	Time    time.Time // the source timestamp; zero for none
}

// Source holds the variables' values.
type Source interface {
	// Read returns a variable's value; ok false when it has none.
	Read(tag string) (v Value, ok bool)
	// Write sets a variable to value, of the Go type Read returned it in.
	// from names the client: its address, and its user if one logged in.
	Write(tag, from string, value any) error
}

// Variable is one variable the server serves.
type Variable struct {
	// Tag is the name Source reads and writes it by.
	Tag string
	// NodeID is its node id in namespace 1, as text: "" for ns=1;s=<Tag>,
	// "Level" for ns=1;s=Level, or "ns=1;i=7".
	NodeID string
	// Description is for people.
	Description string
	// Writable lets a client write it: one whose user may write, from an
	// address MayWrite allows.
	Writable bool
}

// Security is a security mode the server offers an endpoint in.
type Security int

const (
	// SecurityNone: messages are neither signed nor encrypted.
	SecurityNone Security = iota
	// SecuritySign: Basic256Sha256, signed.
	SecuritySign
	// SecuritySignAndEncrypt: Basic256Sha256, signed and encrypted.
	SecuritySignAndEncrypt
)

// Access is what a client may do.
type Access int

const (
	AccessRead  Access = iota // read and browse
	AccessWrite               // also write the writable variables
	AccessNone                // nothing: anonymous clients are refused
)

// Config configures a server.
type Config struct {
	// Name names the server in its application name.
	Name string
	// Variables are the variables it serves.
	Variables []Variable
	// Source reads and writes their values.
	Source Source
	// Security lists the endpoints' modes: default SecurityNone, and
	// SecuritySignAndEncrypt too when PKIDir is set.
	Security []Security
	// PKIDir holds the server's certificate, made on the first start, and
	// the client certificates it trusts (crypto.go). Needed for
	// SecuritySign and SecuritySignAndEncrypt.
	PKIDir string
	// Anonymous is what a client without a user name may do.
	Anonymous Access
	// UsersFile lists the users who log in with a password (crypto.go).
	// A password is taken only on a SecuritySignAndEncrypt endpoint.
	UsersFile string
	// MayWrite says whether a client that reached the server at local may
	// write; nil lets every client write.
	MayWrite func(local net.Addr) bool
	// MaxClients bounds the clients connected at once; 0 is 8.
	MaxClients int
	// OnError reports a client's connection that failed.
	OnError func(error)
	// OnRead and OnWrite report each Read request served, and each value
	// written.
	OnRead  func()
	OnWrite func(tag, from string, value any)
}

// Server is an OPC UA server.
type Server struct {
	cfg       Config
	name      string
	endpoints []uaEndpoint
	pkiDir    string
	anonymous string // read, write or off
	users     string // users file
	space     *uaSpace
	start     time.Time

	mu       sync.Mutex // the fields below, sessions and subscriptions
	pki      *uaPKI
	appURI   string
	sessions map[string]*uaSession // by authentication token
	nextID   uint32                // channel, session and subscription ids
	conns    map[*uaConn]bool
	outbox   []uaOut
}

// New checks a configuration and builds the server's address space.
func New(cfg Config) (*Server, error) {
	if cfg.Source == nil {
		return nil, errors.New("opcua: no Source")
	}
	s := &Server{cfg: cfg, name: cfg.Name, pkiDir: cfg.PKIDir, users: cfg.UsersFile,
		sessions: map[string]*uaSession{}, conns: map[*uaConn]bool{}}
	security := cfg.Security
	if len(security) == 0 {
		security = []Security{SecurityNone}
		if cfg.PKIDir != "" {
			security = append(security, SecuritySignAndEncrypt)
		}
	}
	for _, m := range security {
		var e uaEndpoint
		switch m {
		case SecurityNone:
			e = uaEndpoint{uaPolicyNone, uaModeNone}
		case SecuritySign:
			e = uaEndpoint{uaPolicyB256S2, uaModeSign}
		case SecuritySignAndEncrypt:
			e = uaEndpoint{uaPolicyB256S2, uaModeSignAndEncrypt}
		default:
			return nil, fmt.Errorf("opcua: security mode %d", m)
		}
		if e.mode != uaModeNone && cfg.PKIDir == "" {
			return nil, errors.New("opcua: signing and encryption need a PKI directory for the server's certificate")
		}
		if !slices.Contains(s.endpoints, e) {
			s.endpoints = append(s.endpoints, e)
		}
	}
	switch cfg.Anonymous {
	case AccessRead:
		s.anonymous = "read"
	case AccessWrite:
		s.anonymous = "write"
	case AccessNone:
		s.anonymous = "off"
	default:
		return nil, fmt.Errorf("opcua: anonymous access %d", cfg.Anonymous)
	}
	if s.anonymous == "off" && (s.users == "" || !s.hasEndpoint(uaModeSignAndEncrypt)) {
		return nil, errors.New("opcua: without anonymous access a client logs in with a user name, which needs a users file and a sign-and-encrypt endpoint")
	}
	if s.users != "" && !s.hasEndpoint(uaModeSignAndEncrypt) {
		return nil, errors.New("opcua: users log in only on a sign-and-encrypt endpoint")
	}
	var err error
	if s.space, err = newUASpace(s, cfg.Variables); err != nil {
		return nil, fmt.Errorf("opcua: %w", err)
	}
	return s, nil
}

// hasEndpoint says whether the server offers a security mode.
func (s *Server) hasEndpoint(mode uint32) bool {
	return slices.ContainsFunc(s.endpoints, func(e uaEndpoint) bool { return e.mode == mode })
}

// offers says whether the server offers a policy in a mode.
func (s *Server) offers(policy string, mode uint32) bool {
	return slices.Contains(s.endpoints, uaEndpoint{policy, mode})
}

// newID is a fresh channel, session or subscription id; s.mu is held.
func (s *Server) newID() uint32 {
	s.nextID++
	if s.nextID == 0 {
		s.nextID = 1
	}
	return s.nextID
}

// uaEndpoint is one security mode the server offers.
type uaEndpoint struct {
	policy string
	mode   uint32
}

// Serve answers the clients ln accepts until ctx ends (nil) or ln fails.
// It closes ln.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer func() {
		if stop() {
			_ = ln.Close()
		}
	}()
	if err := s.setup(); err != nil {
		return err
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	tickCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.tick(tickCtx)
	}()
	maxClients := s.cfg.MaxClients
	if maxClients <= 0 {
		maxClients = 8
	}
	slots := make(chan struct{}, maxClients)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("opcua: accept: %w", err)
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = conn.Close() // too many clients
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			s.serveConn(ctx, conn)
		}()
	}
}

// Certificate is the server's certificate (DER), once Serve has loaded or
// made it; nil without a PKI directory.
func (s *Server) Certificate() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pki == nil {
		return nil
	}
	return s.pki.certDER
}

// setup loads, or makes, the server's certificate when an endpoint needs
// it, and sets its application URI.
func (s *Server) setup() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.start = time.Now()
	host, _ := os.Hostname()
	if host == "" {
		host = "localhost"
	}
	s.appURI = "urn:" + host + ":apiarytech:opcua"
	if s.pkiDir == "" {
		return nil
	}
	if s.pki == nil {
		p, err := loadUAPKI(s.pkiDir, s.appURI)
		if err != nil {
			return fmt.Errorf("opcua: %w", err)
		}
		s.pki = p
	}
	s.appURI = s.pki.appURI
	return nil
}

// tick runs the subscriptions and ends idle sessions until ctx ends.
func (s *Server) tick(ctx context.Context) {
	t := time.NewTicker(uaTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s.runSubscriptions(now)
		}
	}
}

// mayWrite says whether a client at local may write.
func (s *Server) mayWrite(local net.Addr) bool {
	return s.cfg.MayWrite == nil || s.cfg.MayWrite(local)
}
