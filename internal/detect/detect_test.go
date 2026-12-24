package detect

import (
	"net/netip"
	"testing"
	"time"

	"github.com/HarishSingaravelan/bgp-watch/internal/asrel"
	"github.com/HarishSingaravelan/bgp-watch/internal/bgp"
	"github.com/HarishSingaravelan/bgp-watch/internal/mrt"
)

const us = 100

var home = netip.MustParsePrefix("192.0.2.0/24")

func watch() *Watch {
	return &Watch{ASN: us, ROAs: []ROA{{Prefix: home, MaxLength: 24, Origins: []uint32{us}}}}
}

// Tier-1 networks 1 and 2 peer. 10 and 11 buy from 1, and 11 also buys from 2.
// We (100) buy from 10 and peer with 11.
func graph() *asrel.Graph {
	g := asrel.New()
	g.AddPeers(1, 2)
	g.AddCustomer(1, 10)
	g.AddCustomer(1, 11)
	g.AddCustomer(2, 11)
	g.AddCustomer(10, us)
	g.AddPeers(11, us)
	return g
}

func TestCheck(t *testing.T) {
	cases := []struct {
		name    string
		prefix  string
		path    []uint32 // nearest first, as on the wire
		kind    Kind     // empty means normal
		culprit uint32
	}{
		{"up, across, and stop", "192.0.2.0/24", []uint32{2, 1, 10, us}, "", 0},
		{"direct peer", "192.0.2.0/24", []uint32{11, us}, "", 0},
		{"padding is not a leak", "192.0.2.0/24", []uint32{2, 1, 10, 10, 10, us, us}, "", 0},
		{"peer passes our route to its provider", "192.0.2.0/24", []uint32{1, 11, us}, Leak, 11},
		{"customer passes one provider's route to another", "192.0.2.0/24", []uint32{2, 11, 1, 10, us}, Leak, 11},
		{"wrong origin", "192.0.2.0/24", []uint32{1, 666}, Hijack, 666},
		{"more specific by a stranger", "192.0.2.1/32", []uint32{1, 666}, Hijack, 666},
		{"more specific with our number forged", "192.0.2.0/25", []uint32{1, us}, Hijack, us},
		{"someone else's prefix", "198.51.100.0/24", []uint32{1, 666}, "", 0},
		{"a covering prefix is not ours to judge", "192.0.0.0/16", []uint32{1, 666}, "", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := watch().Check(netip.MustParsePrefix(c.prefix), &bgp.Update{Path: c.path}, graph())
			switch {
			case c.kind == "" && f != nil:
				t.Errorf("false alarm: %+v", *f)
			case c.kind != "" && f == nil:
				t.Error("missed")
			case f != nil && (f.Kind != c.kind || f.Culprit != c.culprit):
				t.Errorf("got %s by AS%d, want %s by AS%d", f.Kind, f.Culprit, c.kind, c.culprit)
			}
		})
	}
}

func TestUnknownRelationships(t *testing.T) {
	g := graph()
	for c := range uint32(50) { // network 9 is large and has no known link to 11
		g.AddCustomer(9, 1000+c)
	}
	f := watch().Check(home, &bgp.Update{Path: []uint32{9, 11, us}}, g)
	if f == nil || f.Certain {
		t.Errorf("want an uncertain leak, got %+v", f)
	}
	// 8 and 11 are similar in size, so there is no evidence and nobody is accused.
	if f := watch().Check(home, &bgp.Update{Path: []uint32{8, 11, us}}, g); f != nil {
		t.Errorf("accused without evidence: %+v", *f)
	}
}

func TestIncidentLifeCycle(t *testing.T) {
	d := NewDetector(watch(), graph())
	var events []string
	d.Notify = func(e string, _ time.Time, _ *Incident) { events = append(events, e) }
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	peer := func(n byte) netip.Addr { return netip.AddrFrom4([4]byte{10, 0, 0, n}) }
	feed := func(sec int, n byte, path ...uint32) {
		u := &bgp.Update{Path: path, Announced: []netip.Prefix{home}}
		if path == nil {
			u = &bgp.Update{Withdrawn: []netip.Prefix{home}}
		}
		at := start.Add(time.Duration(sec) * time.Second)
		d.Feed("test", mrt.Record{Time: at, PeerAS: uint32(n), PeerIP: peer(n), Update: u})
	}
	feed(0, 1, 1, 666)
	feed(10, 2, 2, 666)       // a second network confirms it
	feed(20, 1)               // gone from one
	feed(30, 2, 2, 1, 10, us) // replaced by the good route at the other
	feed(60, 1, 1, 666)       // back within the quiet time: the same incident
	feed(70, 1)
	feed(1000, 2, 2, 1, 10, us) // long after, so it has ended

	want := []string{"opened", "confirmed", "ended"}
	if len(events) != 3 || events[0] != want[0] || events[1] != want[1] || events[2] != want[2] {
		t.Fatalf("events %v, want %v", events, want)
	}
	i := d.Incidents[0]
	if got := i.Confirmed.Sub(i.FirstSeen); got != 10*time.Second {
		t.Errorf("confirmed after %s", got)
	}
	if got := i.Ended.Sub(start); got != 70*time.Second {
		t.Errorf("ended at %s, want when it was last seen", got)
	}
}
