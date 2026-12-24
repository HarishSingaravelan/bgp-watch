package detect

import (
	"net/netip"
	"slices"
	"time"

	"github.com/HarishSingaravelan/bgp-watch/internal/asrel"
	"github.com/HarishSingaravelan/bgp-watch/internal/mrt"
)

// Vantage is one session on one collector: one point from which we see the internet.
type Vantage struct {
	Collector string
	Peer      netip.Addr
}

// Key identifies an incident, however many vantage points see it.
type Key struct {
	Kind    Kind
	Prefix  netip.Prefix
	Culprit uint32
}

// Incident is one problem over time.
type Incident struct {
	Key
	Reason    string
	Certain   bool
	FirstSeen time.Time
	// Confirmed is when a second network saw it. One network alone may just be odd.
	Confirmed time.Time
	Ended     time.Time
	Path      []uint32 // the first bad path seen
	Networks  map[uint32]bool
	MaxActive int
	active    map[Vantage]bool
	emptyAt   time.Time
}

// Open reports whether some vantage point still has the bad route.
func (i *Incident) Open() bool { return i.Ended.IsZero() }

type route struct {
	from   Vantage
	prefix netip.Prefix
}

// Detector turns a stream of updates into incidents.
type Detector struct {
	Watch *Watch
	Rels  *asrel.Graph
	// Quiet is how long an incident must be gone everywhere before it counts as over.
	// Bad routes flap, and each flap should not be a new incident.
	Quiet time.Duration
	// Notify is called when an incident opens, is confirmed, or ends.
	Notify func(event string, at time.Time, i *Incident)

	Checked   int // announcements of watched prefixes or by the watched network
	Incidents []*Incident
	open      map[Key]*Incident
	bad       map[route]Key
}

// NewDetector returns a Detector with sensible defaults.
func NewDetector(w *Watch, g *asrel.Graph) *Detector {
	return &Detector{
		Watch: w, Rels: g, Quiet: 5 * time.Minute,
		Notify: func(string, time.Time, *Incident) {},
		open:   map[Key]*Incident{}, bad: map[route]Key{},
	}
}

// Relevant is a cheap test for whether an update can matter to this detector at all.
func (d *Detector) Relevant(r mrt.Record) bool {
	if d.Watch.AllPrefixes {
		// Any later update for these prefixes can matter, so keep withdrawals too.
		if o, ok := r.Origin(); ok && o == d.Watch.ASN || len(r.Withdrawn) > 0 {
			return true
		}
	}
	return slices.ContainsFunc(r.Announced, d.Watch.Covers) ||
		slices.ContainsFunc(r.Withdrawn, d.Watch.Covers)
}

// Feed processes one update. Updates must arrive in time order.
func (d *Detector) Feed(collector string, r mrt.Record) {
	d.expire(r.Time)
	from := Vantage{collector, r.PeerIP}
	for _, p := range r.Withdrawn {
		d.clear(route{from, p}, r.Time)
	}
	for _, p := range r.Announced {
		at := route{from, p}
		if o, _ := r.Origin(); d.Watch.Covers(p) || d.Watch.AllPrefixes && o == d.Watch.ASN {
			d.Checked++
		}
		f := d.Watch.Check(p, r.Update, d.Rels)
		if f == nil {
			d.clear(at, r.Time) // a good route replaces a bad one
			continue
		}
		key := Key{f.Kind, p, f.Culprit}
		if old, ok := d.bad[at]; ok && old != key {
			d.clear(at, r.Time)
		}
		d.bad[at] = key
		i := d.open[key]
		if i == nil {
			i = &Incident{
				Key: key, Reason: f.Reason, Certain: f.Certain, FirstSeen: r.Time,
				Path: r.Path, Networks: map[uint32]bool{}, active: map[Vantage]bool{},
			}
			d.open[key] = i
			d.Incidents = append(d.Incidents, i)
			d.Notify("opened", r.Time, i)
		}
		i.Certain = i.Certain || f.Certain
		i.active[from] = true
		i.MaxActive = max(i.MaxActive, len(i.active))
		i.emptyAt = time.Time{}
		i.Networks[r.PeerAS] = true
		if len(i.Networks) == 2 && i.Confirmed.IsZero() {
			i.Confirmed = r.Time
			d.Notify("confirmed", r.Time, i)
		}
	}
}

func (d *Detector) clear(at route, now time.Time) {
	key, ok := d.bad[at]
	if !ok {
		return
	}
	delete(d.bad, at)
	if i := d.open[key]; i != nil {
		delete(i.active, at.from)
		if len(i.active) == 0 {
			i.emptyAt = now
		}
	}
}

func (d *Detector) expire(now time.Time) {
	for key, i := range d.open {
		if !i.emptyAt.IsZero() && now.Sub(i.emptyAt) >= d.Quiet {
			i.Ended = i.emptyAt
			delete(d.open, key)
			d.Notify("ended", i.Ended, i)
		}
	}
}
