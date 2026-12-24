// Package detect decides whether a route to a watched network is a hijack or a leak, and
// groups what many vantage points see into incidents.
package detect

import (
	"net/netip"
	"slices"

	"github.com/HarishSingaravelan/bgp-watch/internal/asrel"
	"github.com/HarishSingaravelan/bgp-watch/internal/bgp"
)

// ROA says who may announce a prefix and how specific they may be (RFC 6482).
type ROA struct {
	Prefix    netip.Prefix `json:"prefix"`
	MaxLength int          `json:"max_length"`
	Origins   []uint32     `json:"origins"`
}

// Watch is the network being protected.
type Watch struct {
	Name string `json:"name"`
	ASN  uint32 `json:"asn"`
	ROAs []ROA  `json:"roas"`
	// AllPrefixes also checks the network's other prefixes for leaks. Expect false alarms:
	// large networks buy local transit in many countries, which looks the same from outside.
	AllPrefixes bool `json:"all_prefixes"`
}

// Covers reports whether p is one of the watched prefixes, or part of one.
func (w *Watch) Covers(p netip.Prefix) bool {
	return slices.ContainsFunc(w.ROAs, func(r ROA) bool {
		return r.Prefix.Bits() <= p.Bits() && r.Prefix.Contains(p.Addr())
	})
}

// Kind of problem.
type Kind string

const (
	Hijack Kind = "hijack"
	Leak   Kind = "leak"
)

// Finding is one bad route.
type Finding struct {
	Kind Kind
	// Culprit is the network that caused it: the false origin, or the one that leaked.
	Culprit uint32
	Reason  string
	// Certain is false when a relationship had to be guessed.
	Certain bool
}

// Check judges one announcement. It returns nil for a normal route, and for a route that
// has nothing to do with the watched network.
func (w *Watch) Check(p netip.Prefix, u *bgp.Update, g *asrel.Graph) *Finding {
	origin, ok := u.Origin()
	if !ok {
		return nil
	}
	if f := w.checkOrigin(p, origin); f != nil {
		return f
	}
	if origin == w.ASN && (w.AllPrefixes || w.Covers(p)) {
		return checkLeak(u.Path, g)
	}
	return nil
}

// checkOrigin is RPKI origin validation, limited to our own prefixes.
func (w *Watch) checkOrigin(p netip.Prefix, origin uint32) *Finding {
	if !w.Covers(p) {
		return nil
	}
	originOK := false
	for _, r := range w.ROAs {
		if r.Prefix.Bits() > p.Bits() || !r.Prefix.Contains(p.Addr()) {
			continue
		}
		if slices.Contains(r.Origins, origin) {
			if p.Bits() <= r.MaxLength {
				return nil
			}
			originOK = true
		}
	}
	switch {
	case originOK:
		return &Finding{Hijack, origin, "RPKI invalid: more specific than the ROA allows", true}
	case w.moreSpecific(p):
		return &Finding{Hijack, origin, "RPKI invalid: wrong origin, and a more specific prefix, which wins wherever it is accepted", true}
	}
	return &Finding{Hijack, origin, "RPKI invalid: wrong origin", true}
}

func (w *Watch) moreSpecific(p netip.Prefix) bool {
	for _, r := range w.ROAs {
		if r.Prefix.Contains(p.Addr()) && p.Bits() > r.MaxLength {
			return true
		}
	}
	return false
}

// checkLeak looks for a "valley". A normal route climbs from customer to provider, crosses
// at most one peering link, and then only goes down to customers. If it goes down or
// sideways and then up or sideways again, someone passed on a route they should have kept
// (RFC 7908). That someone is the network at the bottom of the valley.
func checkLeak(path []uint32, g *asrel.Graph) *Finding {
	// Start from the origin, and drop repeats, which are only padding.
	hops := slices.Clone(path)
	slices.Reverse(hops)
	hops = slices.Compact(hops)

	past := false // true once the route has stopped climbing
	certain := true
	for i := 0; i+1 < len(hops); i++ {
		from, to := hops[i], hops[i+1]
		rel := g.Of(from, to)
		guessed := false
		if rel == asrel.Unknown {
			// Guess that a network with far more customers is the provider.
			switch a, b := g.Customers(from), g.Customers(to); {
			case b >= 10*(a+1):
				rel = asrel.Provider
			case a >= 10*(b+1):
				rel = asrel.Customer
			default:
				// Similar size: no evidence either way, so do not accuse anyone.
				rel = asrel.Peer
				if past {
					return nil
				}
			}
			guessed = true
		}
		if past && (rel == asrel.Provider || rel == asrel.Peer) {
			reason := "route leak: learned from a provider or peer, then passed to a " + rel.String()
			return &Finding{Leak, from, reason, certain && !guessed}
		}
		if rel != asrel.Provider {
			past = true
			certain = certain && !guessed
		}
	}
	return nil
}
