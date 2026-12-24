package archive

import (
	"testing"
	"time"
)

func TestURL(t *testing.T) {
	at := time.Date(2024, 6, 27, 18, 45, 0, 0, time.UTC)
	for collector, want := range map[string]string{
		"rrc15":            "https://data.ris.ripe.net/rrc15/2024.06/updates.20240627.1845.gz",
		"route-views.eqix": "https://archive.routeviews.org/route-views.eqix/bgpdata/2024.06/UPDATES/updates.20240627.1845.bz2",
		"route-views2":     "https://archive.routeviews.org/bgpdata/2024.06/UPDATES/updates.20240627.1845.bz2",
	} {
		if got := URL(collector, at); got != want {
			t.Errorf("%s: %s", collector, got)
		}
	}
}
