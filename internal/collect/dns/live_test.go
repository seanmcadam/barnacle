// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestStdResolverLiveRecords(t *testing.T) {
	server := startRecordDNS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r := stdResolver{}

	a, err := r.Resolve(ctx, Query{Server: server.addr, Name: "a.example", Type: TypeA})
	if err != nil || a.NXDOMAIN || len(a.Values) != 1 || a.Values[0] != "192.0.2.10" {
		t.Fatalf("A = %+v %v", a, err)
	}
	aaaa, err := r.Resolve(ctx, Query{Server: server.addr, Name: "aaaa.example", Type: TypeAAAA})
	if err != nil || aaaa.NXDOMAIN || len(aaaa.Values) != 1 || aaaa.Values[0] != "2001:db8::10" {
		t.Fatalf("AAAA = %+v %v", aaaa, err)
	}
	cname, err := r.Resolve(ctx, Query{Server: server.addr, Name: "alias.example", Type: TypeCNAME})
	if err != nil || cname.NXDOMAIN || len(cname.Values) != 1 || !strings.EqualFold(strings.TrimSuffix(cname.Values[0], "."), "canonical.example") {
		t.Fatalf("CNAME = %+v %v", cname, err)
	}
	mx, err := r.Resolve(ctx, Query{Server: server.addr, Name: "mx.example", Type: TypeMX})
	if err != nil || mx.NXDOMAIN || len(mx.Values) != 1 || mx.Values[0] != "10 mail.example." {
		t.Fatalf("MX = %+v %v", mx, err)
	}
	txt, err := r.Resolve(ctx, Query{Server: server.addr, Name: "txt.example", Type: TypeTXT})
	if err != nil || txt.NXDOMAIN || len(txt.Values) != 1 || txt.Values[0] != "v=spf1 -all" {
		t.Fatalf("TXT = %+v %v", txt, err)
	}
	ns, err := r.Resolve(ctx, Query{Server: server.addr, Name: "ns.example", Type: TypeNS})
	if err != nil || ns.NXDOMAIN || len(ns.Values) != 1 || !strings.EqualFold(strings.TrimSuffix(ns.Values[0], "."), "ns1.example") {
		t.Fatalf("NS = %+v %v", ns, err)
	}
	ptr, err := r.Resolve(ctx, Query{Server: server.addr, Name: "192.0.2.10", Type: TypePTR})
	if err != nil || ptr.NXDOMAIN || len(ptr.Values) != 1 || !strings.EqualFold(strings.TrimSuffix(ptr.Values[0], "."), "ptr.example") {
		t.Fatalf("PTR = %+v %v", ptr, err)
	}

	miss, err := r.Resolve(ctx, Query{Server: server.addr, Name: "missing.example", Type: TypeA})
	if err != nil || !miss.NXDOMAIN {
		t.Fatalf("NXDOMAIN = %+v %v", miss, err)
	}
	emptyA, err := r.Resolve(ctx, Query{Server: server.addr, Name: "empty.example", Type: TypeA})
	if err != nil || !emptyA.NXDOMAIN {
		t.Fatalf("empty A = %+v %v", emptyA, err)
	}
	emptyAAAA, err := r.Resolve(ctx, Query{Server: server.addr, Name: "empty6.example", Type: TypeAAAA})
	if err != nil || !emptyAAAA.NXDOMAIN {
		t.Fatalf("empty AAAA = %+v %v", emptyAAAA, err)
	}
}

func TestStdResolverLiveErrors(t *testing.T) {
	server := startRecordDNS(t)
	r := stdResolver{}
	ctx := context.Background()

	if _, err := r.Resolve(ctx, Query{Server: "", Name: "a.example", Type: TypeA}); err == nil {
		t.Fatal("empty server accepted")
	}
	if _, err := r.Resolve(ctx, Query{Server: server.addr, Name: "a.example", Type: "SOA"}); err == nil {
		t.Fatal("unsupported type accepted")
	}
	if _, err := r.Resolve(ctx, Query{Server: server.addr, Name: "not-an-address", Type: TypePTR}); err == nil {
		t.Fatal("non-address PTR accepted")
	}

	silent := startSilentDNS(t)
	canceled, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	errCh := make(chan error, 1)
	go func() {
		close(started)
		_, err := r.Resolve(canceled, Query{Server: silent, Name: "a.example", Type: TypeA})
		errCh <- err
	}()
	<-started
	cancel()
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("cancelled resolve succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled resolve did not return")
	}

	fail := startRecordDNS(t)
	fail.setFail()
	if _, err := r.Resolve(ctx, Query{Server: fail.addr, Name: "a.example", Type: TypeCNAME}); err == nil {
		t.Fatal("SERVFAIL CNAME succeeded")
	}
	if _, err := r.Resolve(ctx, Query{Server: fail.addr, Name: "mx.example", Type: TypeMX}); err == nil {
		t.Fatal("SERVFAIL MX succeeded")
	}
	if _, err := r.Resolve(ctx, Query{Server: fail.addr, Name: "txt.example", Type: TypeTXT}); err == nil {
		t.Fatal("SERVFAIL TXT succeeded")
	}
	if _, err := r.Resolve(ctx, Query{Server: fail.addr, Name: "ns.example", Type: TypeNS}); err == nil {
		t.Fatal("SERVFAIL NS succeeded")
	}
	if _, err := r.Resolve(ctx, Query{Server: fail.addr, Name: "192.0.2.10", Type: TypePTR}); err == nil {
		t.Fatal("SERVFAIL PTR succeeded")
	}
	if _, err := r.Resolve(ctx, Query{Server: fail.addr, Name: "aaaa.example", Type: TypeAAAA}); err == nil {
		t.Fatal("SERVFAIL AAAA succeeded")
	}
}

func TestLiveCollectorUsesStdResolver(t *testing.T) {
	server := startRecordDNS(t)
	col, err := New(Options{
		Name: "live", Server: server.addr, Query: "a.example", Type: TypeA,
		Timeout: 2 * time.Second, Liveness: true,
		Clock: clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ok := false
	for _, sample := range got.Samples {
		if sample.Series.Name == model.MetricDNSOK && sample.Value == 1 {
			ok = true
		}
	}
	if !got.Success || !ok {
		t.Fatalf("live collect = %+v", got)
	}
}

func TestStdResolverEmptyCNAME(t *testing.T) {
	server := startRecordDNS(t)
	server.setEmptyCNAME()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got, err := stdResolver{}.Resolve(ctx, Query{Server: server.addr, Name: "blank.example", Type: TypeCNAME})
	// A zero-length CNAME target is the DNS root. net.Resolver returns
	// ".", so the collector's empty-name NXDOMAIN branch is not reached.
	if err != nil {
		t.Fatal(err)
	}
	if got.NXDOMAIN || len(got.Values) != 1 || got.Values[0] != "." {
		t.Fatalf("empty CNAME = %+v", got)
	}
}

func startSilentDNS(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	return pc.LocalAddr().String()
}

type recordDNS struct {
	mu         sync.Mutex
	addr       string
	fail       bool
	emptyCNAME bool
}

func (s *recordDNS) setEmptyCNAME() {
	s.mu.Lock()
	s.emptyCNAME = true
	s.mu.Unlock()
}

func (s *recordDNS) setFail() {
	s.mu.Lock()
	s.fail = true
	s.mu.Unlock()
}

func (s *recordDNS) flags() (fail, emptyCNAME bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fail, s.emptyCNAME
}

func startRecordDNS(t *testing.T) *recordDNS {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		_ = pc.Close()
		t.Fatal(err)
	}
	server := &recordDNS{addr: ln.Addr().String()}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 1500)
		for {
			n, peer, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			reply, err := server.reply(buf[:n])
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(reply, peer)
		}
	}()
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go server.serveTCP(conn)
		}
	}()
	t.Cleanup(func() {
		_ = pc.Close()
		_ = ln.Close()
		wg.Wait()
	})
	return server
}

func (s *recordDNS) serveTCP(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n < 12 || n > 4096 {
		return
	}
	query := make([]byte, n)
	if _, err := io.ReadFull(conn, query); err != nil {
		return
	}
	reply, err := s.reply(query)
	if err != nil {
		return
	}
	var out [2]byte
	binary.BigEndian.PutUint16(out[:], uint16(len(reply)))
	_, _ = conn.Write(append(out[:], reply...))
}

func (s *recordDNS) reply(query []byte) ([]byte, error) {
	if len(query) < 12 {
		return nil, errors.New("short query")
	}
	question, err := dnsQuestion(query[12:])
	if err != nil {
		return nil, err
	}
	name, qtype, err := dnsQNameType(question)
	if err != nil {
		return nil, err
	}
	reply := make([]byte, 12, 128)
	copy(reply[:2], query[:2])
	flags := uint16(0x8180)
	fail, _ := s.flags()
	if fail {
		flags = 0x8182
	}
	binary.BigEndian.PutUint16(reply[2:4], flags)
	binary.BigEndian.PutUint16(reply[4:6], 1)
	reply = append(reply, question...)
	if fail {
		return reply, nil
	}
	answers := s.answers(name, qtype)
	if answers == nil {
		binary.BigEndian.PutUint16(reply[2:4], 0x8183)
		return reply, nil
	}
	binary.BigEndian.PutUint16(reply[6:8], uint16(len(answers)))
	for _, ans := range answers {
		reply = append(reply, ans...)
	}
	return reply, nil
}

func (s *recordDNS) isEmptyCNAME() bool {
	_, empty := s.flags()
	return empty
}

func (s *recordDNS) answers(name string, qtype uint16) [][]byte {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	switch {
	case name == "a.example" && qtype == 1:
		return [][]byte{dnsA("a.example", net.ParseIP("192.0.2.10").To4())}
	case name == "aaaa.example" && qtype == 28:
		return [][]byte{dnsAAAA("aaaa.example", net.ParseIP("2001:db8::10"))}
	case name == "alias.example" && qtype == 5:
		return [][]byte{dnsCNAME("alias.example", "canonical.example")}
	case name == "blank.example" && qtype == 5 && s.isEmptyCNAME():
		return [][]byte{dnsCNAME("blank.example", "")}
	case name == "mx.example" && qtype == 15:
		return [][]byte{dnsMX("mx.example", 10, "mail.example")}
	case name == "txt.example" && qtype == 16:
		return [][]byte{dnsTXT("txt.example", "v=spf1 -all")}
	case name == "ns.example" && qtype == 2:
		return [][]byte{dnsNS("ns.example", "ns1.example")}
	case (name == "10.2.0.192.in-addr.arpa" || strings.HasSuffix(name, ".in-addr.arpa")) && qtype == 12:
		return [][]byte{dnsPTR(name, "ptr.example")}
	case name == "empty.example" && qtype == 1:
		return [][]byte{}
	case name == "empty6.example" && qtype == 28:
		return [][]byte{}
	case name == "canonical.example" && (qtype == 1 || qtype == 28):
		return [][]byte{}
	default:
		return nil
	}
}

func dnsQNameType(question []byte) (string, uint16, error) {
	var labels []string
	offset := 0
	for {
		if offset >= len(question) {
			return "", 0, errors.New("truncated question")
		}
		n := int(question[offset])
		offset++
		if n == 0 {
			break
		}
		if n > 63 || offset+n > len(question) {
			return "", 0, errors.New("bad label")
		}
		labels = append(labels, string(question[offset:offset+n]))
		offset += n
	}
	if offset+4 > len(question) {
		return "", 0, errors.New("truncated type")
	}
	return strings.Join(labels, "."), binary.BigEndian.Uint16(question[offset : offset+2]), nil
}

func dnsName(name string) []byte {
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return []byte{0}
	}
	var out []byte
	for _, label := range strings.Split(name, ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}

func dnsRR(name string, qtype uint16, rdata []byte) []byte {
	out := dnsName(name)
	var hdr [10]byte
	binary.BigEndian.PutUint16(hdr[0:2], qtype)
	binary.BigEndian.PutUint16(hdr[2:4], 1)
	binary.BigEndian.PutUint32(hdr[4:8], 60)
	binary.BigEndian.PutUint16(hdr[8:10], uint16(len(rdata)))
	out = append(out, hdr[:]...)
	return append(out, rdata...)
}

func dnsA(name string, ip net.IP) []byte { return dnsRR(name, 1, ip.To4()) }

func dnsAAAA(name string, ip net.IP) []byte { return dnsRR(name, 28, ip.To16()) }

func dnsCNAME(name, target string) []byte { return dnsRR(name, 5, dnsName(target)) }

func dnsNS(name, host string) []byte { return dnsRR(name, 2, dnsName(host)) }

func dnsPTR(name, host string) []byte { return dnsRR(name, 12, dnsName(host)) }

func dnsMX(name string, pref uint16, host string) []byte {
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], pref)
	return dnsRR(name, 15, append(p[:], dnsName(host)...))
}

func dnsTXT(name, text string) []byte {
	rdata := append([]byte{byte(len(text))}, text...)
	return dnsRR(name, 16, rdata)
}
