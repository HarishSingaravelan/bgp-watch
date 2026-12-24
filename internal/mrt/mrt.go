// Package mrt reads the MRT files (RFC 6396) in which route collectors archive BGP messages.
package mrt

import (
	"bufio"
	"compress/bzip2"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/HarishSingaravelan/bgp-watch/internal/bgp"
)

const (
	typeBGP4MP   = 16
	typeBGP4MPET = 17 // the same, with microseconds
	maxRecord    = 1 << 20
)

// Record is one UPDATE and the session a collector heard it on.
type Record struct {
	Time   time.Time
	PeerAS uint32
	PeerIP netip.Addr
	*bgp.Update
}

// Stats counts what was skipped, so that nothing is dropped silently.
type Stats struct{ Updates, Other, Malformed int }

// ReadFile calls fn for every UPDATE in a .gz, .bz2 or plain MRT file.
func ReadFile(path string, fn func(Record)) (Stats, error) {
	f, err := os.Open(path)
	if err != nil {
		return Stats{}, err
	}
	defer f.Close()
	var r io.Reader = bufio.NewReaderSize(f, 1<<16)
	switch {
	case strings.HasSuffix(path, ".gz"):
		if r, err = gzip.NewReader(r); err != nil {
			return Stats{}, err
		}
	case strings.HasSuffix(path, ".bz2"):
		r = bzip2.NewReader(r)
	}
	return Read(bufio.NewReaderSize(r, 1<<16), fn)
}

// Read is ReadFile for a stream that is already uncompressed.
func Read(r io.Reader, fn func(Record)) (Stats, error) {
	var st Stats
	var head [12]byte
	for {
		if _, err := io.ReadFull(r, head[:]); errors.Is(err, io.EOF) {
			return st, nil
		} else if err != nil {
			return st, err
		}
		kind, sub := binary.BigEndian.Uint16(head[4:]), binary.BigEndian.Uint16(head[6:])
		size := binary.BigEndian.Uint32(head[8:])
		if size > maxRecord {
			return st, fmt.Errorf("record of %d bytes: file is damaged", size)
		}
		body := make([]byte, size)
		if _, err := io.ReadFull(r, body); err != nil {
			return st, err
		}
		at := time.Unix(int64(binary.BigEndian.Uint32(head[:])), 0).UTC()
		if kind == typeBGP4MPET && len(body) >= 4 {
			at = at.Add(time.Duration(binary.BigEndian.Uint32(body)) * time.Microsecond)
			body = body[4:]
		} else if kind != typeBGP4MP {
			st.Other++
			continue
		}
		rec, err := message(sub, body)
		switch {
		case errors.Is(err, bgp.ErrNotUpdate):
			st.Other++
		case err != nil:
			st.Malformed++
		default:
			rec.Time = at
			st.Updates++
			fn(rec)
		}
	}
}

func message(sub uint16, b []byte) (Record, error) {
	as := 2
	switch sub {
	case 1: // MESSAGE, with 2-byte AS numbers
	case 4: // MESSAGE_AS4
		as = 4
	default: // session state changes, and add-path variants we do not decode
		return Record{}, bgp.ErrNotUpdate
	}
	// peer AS, local AS, interface, address family, peer IP, local IP, message
	need := 2*as + 4
	if len(b) < need {
		return Record{}, errors.New("short BGP4MP record")
	}
	var peer uint32
	for _, c := range b[:as] {
		peer = peer<<8 | uint32(c)
	}
	ip := 4
	if binary.BigEndian.Uint16(b[2*as+2:]) == 2 {
		ip = 16
	}
	if len(b) < need+2*ip {
		return Record{}, errors.New("short BGP4MP record")
	}
	addr, _ := netip.AddrFromSlice(b[need : need+ip])
	u, err := bgp.Parse(b[need+2*ip:], as == 4)
	if err != nil {
		return Record{}, err
	}
	return Record{PeerAS: peer, PeerIP: addr, Update: u}, nil
}
