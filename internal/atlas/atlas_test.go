package atlas

import "testing"

func TestHandshakeEvidence(t *testing.T) {
	b := Builder{}
	packets := []Packet{
		{Number: 1, From: "c", To: "s", Flags: 2, Seq: 0xffffffff},
		{Number: 2, From: "c", To: "s", NS: 5e6, Flags: 2, Seq: 0xffffffff},
		{Number: 3, From: "s", To: "c", NS: 10e6, Flags: 18, Seq: 80, Ack: 0},
		{Number: 4, From: "s", To: "c", NS: 12e6, Flags: 18, Seq: 80, Ack: 0},
		{Number: 5, From: "c", To: "s", NS: 16e6, Flags: 16, Seq: 0, Ack: 80},
		{Number: 6, From: "c", To: "s", NS: 30e6, Flags: 16, Seq: 0, Ack: 81},
	}
	for _, p := range packets {
		b.Observe(p)
	}
	e := b.Exchanges[0]
	if len(b.Exchanges) != 1 || e.MS == nil || *e.MS != 30 || len(e.Packets) != 5 || e.Packets[4].Number != 6 {
		t.Fatalf("unexpected exchange %+v", e)
	}
}
func TestDNSRetriesAndOrphans(t *testing.T) {
	b := Builder{}
	q := Packet{Number: 1, DNS: true, From: "c", To: "s", ID: "8", Question: "HOST."}
	b.Observe(q)
	q.Number++
	q.NS = 5e6
	b.Observe(q)
	r := q
	r.From, r.To = r.To, r.From
	r.Reply = true
	r.Number++
	r.NS = 20e6
	b.Observe(r)
	r.Number++
	b.Observe(r)
	r.ID = "9"
	r.Number++
	b.Observe(r)
	if len(b.Exchanges) != 2 || *b.Exchanges[0].MS != 20 || len(b.Exchanges[0].Packets) != 4 || b.Exchanges[1].MS != nil {
		t.Fatal(b.Exchanges)
	}
}
func TestNoSpeculativeMatch(t *testing.T) {
	a := &Exchange{Protocol: "TCP", Key: "s"}
	for _, tc := range []struct {
		left, right []*Exchange
		status      string
	}{
		{[]*Exchange{a}, nil, "unmatched"},
		{[]*Exchange{a}, []*Exchange{a}, "incomplete"},
		{[]*Exchange{a, a}, []*Exchange{a}, "ambiguous"},
	} {
		g := Compare("a", "b", tc.left, tc.right).Groups[0]
		if g.Status != tc.status || g.Delta != nil || len(g.Baseline) != len(tc.left) {
			t.Fatal(g)
		}
	}
}

func TestRepeatedCompletedDNSKey(t *testing.T) {
	var b Builder
	q := Packet{DNS: true, Number: 1, From: "c", To: "s", ID: "7", Question: "example"}
	r := q
	r.Reply, r.From, r.To, r.Number, r.NS = true, "s", "c", 2, 10e6
	b.Observe(q)
	b.Observe(r)
	q.Number, q.NS, r.Number, r.NS = 3, 20e6, 4, 30e6
	b.Observe(q)
	b.Observe(r)
	if len(b.Exchanges) != 2 || b.Exchanges[0].MS == nil || b.Exchanges[1].MS != nil || len(b.Exchanges[1].Packets) != 2 {
		t.Fatal(b.Exchanges)
	}
}
