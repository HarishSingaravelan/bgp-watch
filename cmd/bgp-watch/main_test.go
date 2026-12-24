package main

import (
	"cmp"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/HarishSingaravelan/bgp-watch/internal/asrel"
	"github.com/HarishSingaravelan/bgp-watch/internal/detect"
	"github.com/HarishSingaravelan/bgp-watch/internal/mrt"
)

// The files hold every message about 1.1.1.0/24 and 1.0.0.0/24 that four Route Views
// collectors recorded from 18:45 to 19:00 UTC on 27 June 2024.
func TestFindsTheRealIncident(t *testing.T) {
	raw, err := os.ReadFile("../../watch/cloudflare-dns.json")
	if err != nil {
		t.Fatal(err)
	}
	var w detect.Watch
	if err := json.Unmarshal(raw, &w); err != nil {
		t.Fatal(err)
	}
	// CAIDA's data cannot be redistributed, so only the few links this needs are here.
	// It has no entry for 262504 and 1031, so the code must work that one out by size.
	g := asrel.New()
	g.AddCustomer(267613, 13335)
	g.AddCustomer(267613, 262504)
	g.AddPeers(1031, 50763)
	for n := range uint32(500) {
		g.AddCustomer(1031, 4200000000+n)
	}

	var all []heard
	files, _ := filepath.Glob("testdata/*.mrt.gz")
	if len(files) != 4 {
		t.Fatalf("fixture files: %v", files)
	}
	for _, f := range files {
		c := strings.TrimSuffix(filepath.Base(f), ".mrt.gz")
		if _, err := mrt.ReadFile(f, func(r mrt.Record) { all = append(all, heard{c, r}) }); err != nil {
			t.Fatal(err)
		}
	}
	slices.SortStableFunc(all, func(a, b heard) int {
		return cmp.Or(a.Time.Compare(b.Time), cmp.Compare(a.collector, b.collector))
	})
	d := detect.NewDetector(&w, g)
	for _, h := range all {
		d.Feed(h.collector, h.Record)
	}

	want := map[string]struct {
		culprit uint32
		at      string
	}{
		"leak 1.1.1.0/24":   {262504, "18:49"},
		"leak 1.0.0.0/24":   {262504, "18:49"},
		"hijack 1.1.1.1/32": {267613, "18:52"},
		"hijack 1.0.0.1/32": {267613, "18:54"},
	}
	for _, i := range d.Incidents {
		key := string(i.Kind) + " " + i.Prefix.String()
		x, ok := want[key]
		if !ok || i.Culprit != x.culprit || i.FirstSeen.Format("15:04") != x.at || i.Confirmed.IsZero() {
			t.Errorf("unexpected: %s by AS%d at %s, confirmed %s", key, i.Culprit, i.FirstSeen, i.Confirmed)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Errorf("missed: %v", want)
	}
}

func TestPeriodRejectsBadInput(t *testing.T) {
	for _, c := range [][2]string{{"", ""}, {"yesterday", "today"}, {"2024-06-27T19:00", "2024-06-27T18:00"}} {
		if _, _, err := period("replay", c[0], c[1]); err == nil {
			t.Errorf("accepted %q to %q", c[0], c[1])
		}
	}
}
