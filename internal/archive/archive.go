// Package archive finds and streams the update files that route collectors publish.
package archive

import (
	"bufio"
	"compress/bzip2"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/HarishSingaravelan/bgp-watch/internal/mrt"
)

var client = &http.Client{Timeout: 3 * time.Minute}

// Step is how much time one archive file covers.
func Step(collector string) time.Duration {
	if strings.HasPrefix(collector, "rrc") {
		return 5 * time.Minute
	}
	return 15 * time.Minute
}

// URL returns where a collector's file starting at t is published.
func URL(collector string, t time.Time) string {
	t = t.UTC()
	if strings.HasPrefix(collector, "rrc") { // RIPE RIS
		return fmt.Sprintf("https://data.ris.ripe.net/%s/%s/updates.%s.gz",
			collector, t.Format("2006.01"), t.Format("20060102.1504"))
	}
	dir := "/" + collector
	if collector == "route-views2" { // the oldest one lives at the top level
		dir = ""
	}
	return fmt.Sprintf("https://archive.routeviews.org%s/bgpdata/%s/UPDATES/updates.%s.bz2",
		dir, t.Format("2006.01"), t.Format("20060102.1504"))
}

// Stream decodes a file as it downloads, so nothing is written to disk.
func Stream(url string, fn func(mrt.Record)) (mrt.Stats, error) {
	var st mrt.Stats
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return st, err
	}
	req.Header.Set("User-Agent", "bgp-watch")
	res, err := client.Do(req)
	if err != nil {
		return st, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return st, fmt.Errorf("%s: %s", url, res.Status)
	}
	var r io.Reader = bufio.NewReaderSize(res.Body, 1<<16)
	if strings.HasSuffix(url, ".gz") {
		if r, err = gzip.NewReader(r); err != nil {
			return st, err
		}
	} else {
		r = bzip2.NewReader(r)
	}
	return mrt.Read(bufio.NewReaderSize(r, 1<<16), fn)
}
