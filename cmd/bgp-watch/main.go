// Command bgp-watch finds hijacks and leaks of a network's routes in public BGP data.
//
//	bgp-watch replay -start 2024-06-27T18:45 -end 2024-06-27T19:15
//	bgp-watch live -for 5m
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/HarishSingaravelan/bgp-watch/internal/archive"
	"github.com/HarishSingaravelan/bgp-watch/internal/asrel"
	"github.com/HarishSingaravelan/bgp-watch/internal/detect"
	"github.com/HarishSingaravelan/bgp-watch/internal/mrt"
	"github.com/HarishSingaravelan/bgp-watch/internal/rislive"
)

func main() {
	if len(os.Args) < 2 || (os.Args[1] != "replay" && os.Args[1] != "live") {
		fmt.Fprintln(os.Stderr, "usage: bgp-watch replay|live [flags]   (-h lists the flags)")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(mode string, args []string) error {
	fs := flag.NewFlagSet(mode, flag.ExitOnError)
	watchFile := fs.String("watch", "watch/cloudflare-dns.json", "the network to protect")
	relFile := fs.String("rels", "", "CAIDA relationship file (default: the right month's, downloaded once, about 2 MB)")
	out := fs.String("json", "", "also write the incidents to this file")
	quiet := fs.Bool("quiet", false, "print only the summary")
	start := fs.String("start", "", "replay: first minute, UTC, such as 2024-06-27T18:45")
	end := fs.String("end", "", "replay: end, UTC")
	collectors := fs.String("collectors", "route-views.eqix,route-views.ny,route-views.telxatl,rrc15,rrc24", "replay: comma-separated")
	duration := fs.Duration("for", 5*time.Minute, "live: how long to listen")
	all := fs.Bool("all", false, "check all of the network's prefixes for leaks (many false alarms)")
	fs.Parse(args)

	raw, err := os.ReadFile(*watchFile)
	if err != nil {
		return err
	}
	var w detect.Watch
	if err := json.Unmarshal(raw, &w); err != nil {
		return fmt.Errorf("%s: %w", *watchFile, err)
	}
	w.AllPrefixes = w.AllPrefixes || *all
	from, to, err := period(mode, *start, *end)
	if err != nil {
		return err
	}
	if *relFile == "" {
		if *relFile, err = asrel.Fetch("data/caida", from); err != nil {
			return err
		}
	}
	rels, err := asrel.Load(*relFile)
	if err != nil {
		return err
	}
	d := detect.NewDetector(&w, rels)
	if !*quiet {
		d.Notify = report
	}

	began := time.Now()
	var st mrt.Stats
	if mode == "live" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		ctx, cancel := context.WithTimeout(ctx, *duration)
		defer cancel()
		st, err = rislive.Stream(ctx, d.Feed)
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			err = nil
		}
	} else {
		st, err = replay(d, strings.Split(*collectors, ","), from, to)
	}
	if err != nil {
		return err
	}
	summary(d, st, time.Since(began))
	if *out != "" {
		return save(*out, d, st)
	}
	return nil
}

// period is what to replay. For live mode it is last month, because CAIDA's file for the
// current month may not be out yet.
func period(mode, start, end string) (from, to time.Time, err error) {
	if mode == "live" {
		return time.Now().UTC().AddDate(0, 0, -31), time.Time{}, nil
	}
	const layout = "2006-01-02T15:04"
	if from, err = time.Parse(layout, start); err != nil {
		return from, to, fmt.Errorf("-start: %w", err)
	}
	if to, err = time.Parse(layout, end); err != nil {
		return from, to, fmt.Errorf("-end: %w", err)
	}
	if !from.Before(to) {
		return from, to, errors.New("-start must be before -end")
	}
	return from, to, nil
}

type heard struct {
	collector string
	mrt.Record
}

// replay works through the period in 15-minute windows. Within each one it downloads every
// collector's files at once, then feeds the relevant updates in time order.
func replay(d *detect.Detector, collectors []string, from, to time.Time) (mrt.Stats, error) {
	var total mrt.Stats
	const window = 15 * time.Minute
	slots := make(chan struct{}, 6)
	for t := from.Truncate(window); t.Before(to); t = t.Add(window) {
		var (
			mu   sync.Mutex
			wg   sync.WaitGroup
			got  []heard
			errs []error
		)
		for _, c := range collectors {
			for f := t; f.Before(t.Add(window)); f = f.Add(archive.Step(c)) {
				wg.Go(func() {
					slots <- struct{}{}
					defer func() { <-slots }()
					var mine []heard
					st, err := archive.Stream(archive.URL(c, f), func(r mrt.Record) {
						if !r.Time.Before(from) && r.Time.Before(to) && d.Relevant(r) {
							mine = append(mine, heard{c, r})
						}
					})
					mu.Lock()
					defer mu.Unlock()
					got = append(got, mine...)
					total.Updates += st.Updates
					total.Other += st.Other
					total.Malformed += st.Malformed
					if err != nil {
						errs = append(errs, err)
					}
				})
			}
		}
		wg.Wait()
		// A gap in the data could hide an incident, so it is an error and not a warning.
		if err := errors.Join(errs...); err != nil {
			return total, err
		}
		slices.SortStableFunc(got, func(a, b heard) int {
			return cmp.Or(a.Time.Compare(b.Time), cmp.Compare(a.collector, b.collector))
		})
		for _, h := range got {
			d.Feed(h.collector, h.Record)
		}
	}
	return total, nil
}

func report(event string, at time.Time, i *detect.Incident) {
	sure := ""
	if !i.Certain {
		sure = " (likely)"
	}
	fmt.Printf("%s  %-9s %-6s %-20s by AS%d%s\n", at.Format("2006-01-02 15:04:05"), event, i.Kind, i.Prefix, i.Culprit, sure)
	if event == "opened" {
		fmt.Printf("%22s%s\n%22spath %v\n", "", i.Reason, "", i.Path)
	}
}

func summary(d *detect.Detector, st mrt.Stats, took time.Duration) {
	fmt.Printf("\n%d updates read in %s (%d malformed), %d announcements checked, %d incidents\n",
		st.Updates, took.Round(100*time.Millisecond), st.Malformed, d.Checked, len(d.Incidents))
}

type incidentJSON struct {
	Kind      detect.Kind `json:"kind"`
	Prefix    string      `json:"prefix"`
	Culprit   uint32      `json:"culprit_asn"`
	Reason    string      `json:"reason"`
	Certain   bool        `json:"certain"`
	FirstSeen time.Time   `json:"first_seen"`
	Confirmed *time.Time  `json:"confirmed,omitempty"`
	Ended     *time.Time  `json:"ended,omitempty"`
	Networks  int         `json:"networks_seeing_it"`
	Path      []uint32    `json:"first_path"`
}

func save(path string, d *detect.Detector, st mrt.Stats) error {
	ptr := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		return &t
	}
	list := []incidentJSON{}
	for _, i := range d.Incidents {
		list = append(list, incidentJSON{
			i.Kind, i.Prefix.String(), i.Culprit, i.Reason, i.Certain, i.FirstSeen,
			ptr(i.Confirmed), ptr(i.Ended), len(i.Networks), i.Path,
		})
	}
	b, err := json.MarshalIndent(map[string]any{
		"updates_read": st.Updates, "malformed": st.Malformed,
		"announcements_checked": d.Checked, "incidents": list,
	}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}
