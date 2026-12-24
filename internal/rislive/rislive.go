// Package rislive reads RIPE's public real-time feed of BGP messages.
package rislive

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/HarishSingaravelan/bgp-watch/internal/bgp"
	"github.com/HarishSingaravelan/bgp-watch/internal/mrt"
)

const url = "https://ris-live.ripe.net/v1/stream/?format=json&client=bgp-watch"

type message struct {
	Data struct {
		Timestamp float64
		Peer      string
		PeerASN   string `json:"peer_asn"`
		Host      string
		Type      string
		Raw       string
	}
}

// Stream calls fn for every UPDATE until ctx ends or the connection drops. It decodes the
// raw bytes itself and does not use the fields RIPE has already decoded.
func Stream(ctx context.Context, fn func(collector string, r mrt.Record)) (mrt.Stats, error) {
	var st mrt.Stats
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return st, err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return st, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return st, fmt.Errorf("RIS Live: %s", res.Status)
	}
	sc := bufio.NewScanner(res.Body)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var m message
		if json.Unmarshal(sc.Bytes(), &m) != nil || m.Data.Type != "UPDATE" {
			st.Other++
			continue
		}
		raw, err1 := hex.DecodeString(m.Data.Raw)
		peer, err2 := netip.ParseAddr(m.Data.Peer)
		as, err3 := strconv.ParseUint(m.Data.PeerASN, 10, 32)
		u, err4 := bgp.ParseEither(raw)
		if errors.Join(err1, err2, err3, err4) != nil {
			st.Malformed++
			continue
		}
		st.Updates++
		sec, frac := math.Modf(m.Data.Timestamp)
		fn(m.Data.Host, mrt.Record{
			Time: time.Unix(int64(sec), int64(frac*1e9)).UTC(), PeerAS: uint32(as), PeerIP: peer, Update: u,
		})
	}
	return st, sc.Err()
}
