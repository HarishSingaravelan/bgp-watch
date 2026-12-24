// Package bgp decodes BGP UPDATE messages (RFC 4271) from raw bytes.
package bgp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// Path attribute type codes.
const (
	attrASPath       = 2
	attrCommunities  = 8
	attrMPReach      = 14
	attrMPUnreach    = 15
	attrAS4Path      = 17
	attrOnlyToCust   = 35 // RFC 9234
	flagExtendedLen  = 0x10
	headerLen        = 19
	typeUpdate       = 2
	segmentSet       = 1
	segmentSequence  = 2
	safiUnicast      = 1
	afiIPv4, afiIPv6 = 1, 2
)

// ErrNotUpdate means the message is valid BGP but carries no routes, such as a KEEPALIVE.
var ErrNotUpdate = errors.New("not an UPDATE message")

var errShort = errors.New("message is shorter than its length fields say")

// Update is one decoded UPDATE.
type Update struct {
	Announced []netip.Prefix
	Withdrawn []netip.Prefix
	// Path is the AS path, nearest network first and origin last.
	Path []uint32
	// OriginSet is true when the path ends in an unordered AS_SET, so it has no single origin.
	OriginSet   bool
	Communities []uint32
	// OnlyToCustomer is the RFC 9234 attribute, or 0 when absent.
	OnlyToCustomer uint32
}

// Origin returns the network that claims to own the prefix.
func (u *Update) Origin() (uint32, bool) {
	if len(u.Path) == 0 || u.OriginSet {
		return 0, false
	}
	return u.Path[len(u.Path)-1], true
}

// reader walks a byte slice and remembers if it ever ran past the end.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad = true
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) uint(n int) uint32 {
	var v uint32
	for _, c := range r.take(n) {
		v = v<<8 | uint32(c)
	}
	return v
}

// Parse decodes a whole BGP message, header included. as4 says whether the session used
// 4-byte AS numbers, which the message itself does not reveal.
func Parse(msg []byte, as4 bool) (*Update, error) {
	if len(msg) < headerLen {
		return nil, errShort
	}
	if msg[18] != typeUpdate {
		return nil, ErrNotUpdate
	}
	if n := int(binary.BigEndian.Uint16(msg[16:18])); n < headerLen || n > len(msg) {
		return nil, errShort
	} else {
		msg = msg[:n]
	}

	r := &reader{b: msg[headerLen:]}
	u := &Update{}
	var err error
	if u.Withdrawn, err = prefixes(r.take(int(r.uint(2))), afiIPv4); err != nil {
		return nil, err
	}
	attrs := &reader{b: r.take(int(r.uint(2)))}
	if r.bad {
		return nil, errShort
	}
	if err := u.attributes(attrs, as4); err != nil {
		return nil, err
	}
	// Whatever is left is the list of announced IPv4 prefixes.
	v4, err := prefixes(r.b, afiIPv4)
	if err != nil {
		return nil, err
	}
	u.Announced = append(u.Announced, v4...)
	return u, nil
}

// ParseEither is for sources that do not say which kind of session a message came from.
// Reading 2-byte numbers as 4-byte ones runs past the end of the path, so the wrong guess
// fails and the right one is left.
func ParseEither(msg []byte) (*Update, error) {
	u, err := Parse(msg, true)
	if err == nil || errors.Is(err, ErrNotUpdate) {
		return u, err
	}
	return Parse(msg, false)
}

func (u *Update) attributes(r *reader, as4 bool) error {
	var as4Path []uint32
	for len(r.b) > 0 && !r.bad {
		flags, code := r.uint(1), r.uint(1)
		size := 1
		if flags&flagExtendedLen != 0 {
			size = 2
		}
		v := &reader{b: r.take(int(r.uint(size)))}
		if r.bad {
			return errShort
		}
		var err error
		switch code {
		case attrASPath:
			width := 2
			if as4 {
				width = 4
			}
			u.Path, u.OriginSet, err = asPath(v, width)
		case attrAS4Path:
			as4Path, _, err = asPath(v, 4)
		case attrCommunities:
			for len(v.b) >= 4 {
				u.Communities = append(u.Communities, v.uint(4))
			}
		case attrOnlyToCust:
			u.OnlyToCustomer = v.uint(4)
		case attrMPReach:
			afi, safi := v.uint(2), v.uint(1)
			v.take(int(v.uint(1))) // next hop
			v.take(1)              // reserved
			if safi == safiUnicast && !v.bad {
				var p []netip.Prefix
				p, err = prefixes(v.b, int(afi))
				u.Announced = append(u.Announced, p...)
			}
		case attrMPUnreach:
			afi, safi := v.uint(2), v.uint(1)
			if safi == safiUnicast && !v.bad {
				var p []netip.Prefix
				p, err = prefixes(v.b, int(afi))
				u.Withdrawn = append(u.Withdrawn, p...)
			}
		}
		if err != nil {
			return err
		}
		if v.bad {
			return errShort
		}
	}
	if r.bad {
		return errShort
	}
	// An old 2-byte session replaces large AS numbers with a placeholder and carries the
	// real ones in AS4_PATH, which covers the end of the path (RFC 6793).
	if n := len(as4Path); !as4 && n > 0 && n <= len(u.Path) {
		copy(u.Path[len(u.Path)-n:], as4Path)
	}
	return nil
}

func asPath(r *reader, width int) (path []uint32, endsInSet bool, err error) {
	for len(r.b) > 0 {
		kind, count := r.uint(1), int(r.uint(1))
		if kind != segmentSet && kind != segmentSequence {
			// Confederation segments stay inside one network and never reach a collector.
			return nil, false, fmt.Errorf("unexpected AS path segment type %d", kind)
		}
		for range count {
			path = append(path, r.uint(width))
		}
		if r.bad {
			return nil, false, errShort
		}
		endsInSet = kind == segmentSet
	}
	return path, endsInSet, nil
}

// prefixes reads routes packed as one length byte, then only as many address bytes as
// that length needs. A /24 therefore takes 4 bytes in total.
func prefixes(b []byte, afi int) ([]netip.Prefix, error) {
	var out []netip.Prefix
	size := 4
	if afi == afiIPv6 {
		size = 16
	} else if afi != afiIPv4 {
		return nil, nil
	}
	r := &reader{b: b}
	for len(r.b) > 0 {
		bits := int(r.uint(1))
		raw := r.take((bits + 7) / 8)
		if r.bad || bits > size*8 {
			return nil, errShort
		}
		var addr netip.Addr
		if size == 4 {
			var a [4]byte
			copy(a[:], raw)
			addr = netip.AddrFrom4(a)
		} else {
			var a [16]byte
			copy(a[:], raw)
			addr = netip.AddrFrom16(a)
		}
		out = append(out, netip.PrefixFrom(addr, bits).Masked())
	}
	return out, nil
}
