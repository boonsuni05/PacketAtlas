// Package atlas reconstructs packet evidence before comparing independent captures.
package atlas

import (
	"fmt"
	"strings"
)

type Packet struct {
	Number                             int
	NS                                 int64
	From, To                           string // IPv4:port
	DNS                                bool
	Reply                              bool
	ID, Question, QType, Class, Stream string
	Flags, Seq, Ack                    uint32
}
type Evidence struct {
	Number  int    `json:"number"`
	Role    string `json:"role"`
	EpochNS int64  `json:"epoch_ns"`
	From    string `json:"from"`
	To      string `json:"to"`
}
type Exchange struct {
	Protocol string     `json:"protocol"`
	Key      string     `json:"key"`
	Packets  []Evidence `json:"packets"`
	MS       *float64   `json:"duration_ms"`
	Note     string     `json:"note,omitempty"`
}

func (e *Exchange) add(p Packet, role string) {
	e.Packets = append(e.Packets, Evidence{p.Number, role, p.NS, p.From, p.To})
}
func (e *Exchange) finish(p Packet) {
	ns := p.NS - e.Packets[0].EpochNS
	if ns < 0 {
		e.Note = "timestamp precedes start"
		return
	}
	ms := float64(ns) / 1e6
	e.MS = &ms
	e.Note = ""
}

type flow struct {
	e                       *Exchange
	client, server          string
	syn, peer               uint32
	initial, synack, closed bool
}
type Builder struct {
	Exchanges []*Exchange
	dns       map[[4]string]*flow
	tcp       map[[3]string]*flow
}

func (b *Builder) start(protocol, key, note string) *Exchange {
	e := &Exchange{Protocol: protocol, Key: key, Note: note}
	b.Exchanges = append(b.Exchanges, e)
	return e
}
func (b *Builder) Observe(p Packet) {
	if p.DNS {
		b.observeDNS(p)
		return
	}
	b.observeTCP(p)
}
func (b *Builder) observeDNS(p Packet) {
	if b.dns == nil {
		b.dns = make(map[[4]string]*flow)
	}
	client, server := p.From, p.To
	if p.Reply {
		client, server = server, client
	}
	key := fmt.Sprintf("%s type=%s class=%s", strings.ToLower(strings.TrimSuffix(p.Question, ".")), p.QType, p.Class)
	id := [4]string{client, server, p.ID, key}
	f := b.dns[id]
	if !p.Reply {
		if f == nil || f.closed {
			// After a response, a reused ID and identical question can also be
			// a delayed duplicate. Preserve the new evidence without timing it.
			reused := f != nil
			f = &flow{e: b.start("DNS", key, "missing response"), initial: !reused}
			if reused {
				f.e.Note = "reused DNS transaction key; possible delayed duplicate"
			}
			b.dns[id] = f
			f.e.add(p, "query")
		} else {
			f.e.add(p, "repeated query")
		}
		return
	}
	if f == nil {
		f = &flow{e: b.start("DNS", key, "missing query")}
		b.dns[id] = f
	}
	if f.closed {
		f.e.add(p, "repeated response")
		return
	}
	f.e.add(p, "response")
	if f.initial {
		f.e.finish(p)
	}
	f.closed = true
}
func (b *Builder) observeTCP(p Packet) {
	if b.tcp == nil {
		b.tcp = make(map[[3]string]*flow)
	}
	a, z := p.From, p.To
	if a > z {
		a, z = z, a
	}
	id := [3]string{p.Stream, a, z}
	f := b.tcp[id]
	syn, ack := p.Flags&2 != 0, p.Flags&16 != 0
	if p.Flags&5 != 0 {
		if f != nil && !f.closed {
			f.e.add(p, "reset/close")
			f.closed = true
			f.e.Note = "closed before handshake completed"
		}
		return
	}
	if syn && !ack {
		if f != nil && f.initial && f.client == p.From && f.syn == p.Seq {
			f.e.add(p, "repeated SYN")
			return
		}
		f = &flow{e: b.start("TCP", p.To, "missing SYN-ACK"), client: p.From, server: p.To, syn: p.Seq, initial: true}
		b.tcp[id] = f
		f.e.add(p, "SYN")
		return
	}
	if syn && ack {
		if f == nil || f.client != p.To || f.syn+1 != p.Ack {
			// Retain an orphan without displacing a pending valid SYN.
			orphan := &flow{e: b.start("TCP", p.From, "missing initial SYN"), client: p.To, server: p.From, syn: p.Ack - 1}
			if f == nil {
				b.tcp[id] = orphan
			}
			f = orphan
		}
		if f.synack && f.peer == p.Seq {
			f.e.add(p, "repeated SYN-ACK")
			return
		}
		if f.synack || f.closed {
			f.e.add(p, "conflicting SYN-ACK")
			f.e.MS = nil
			f.e.Note = "conflicting handshake evidence"
			f.closed = true
			return
		}
		f.e.add(p, "SYN-ACK")
		f.synack = true
		f.peer = p.Seq
		if f.initial {
			f.e.Note = "missing final ACK"
		}
		return
	}
	if f != nil && !f.closed && f.synack && ack && p.From == f.client && p.To == f.server && p.Seq == f.syn+1 && p.Ack == f.peer+1 {
		f.e.add(p, "ACK")
		if f.initial {
			f.e.finish(p)
		}
		f.closed = true
	}
}
