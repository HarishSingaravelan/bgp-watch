// Package asrel knows which networks buy from, sell to or peer with each other, from the
// CAIDA AS Relationships dataset. The relationships are inferred, so some are missing and
// a few are wrong.
package asrel

import (
	"bufio"
	"compress/bzip2"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Rel is what the second network is to the first.
type Rel int8

const (
	Unknown Rel = iota
	Provider
	Peer
	Customer
)

func (r Rel) String() string { return [...]string{"unknown", "provider", "peer", "customer"}[r] }

// Graph holds the relationships.
type Graph struct {
	rel       map[[2]uint32]Rel
	customers map[uint32]int
}

// New returns an empty graph.
func New() *Graph { return &Graph{rel: map[[2]uint32]Rel{}, customers: map[uint32]int{}} }

// AddCustomer records that provider sells to customer.
func (g *Graph) AddCustomer(provider, customer uint32) {
	g.rel[[2]uint32{provider, customer}] = Customer
	g.rel[[2]uint32{customer, provider}] = Provider
	g.customers[provider]++
}

// AddPeers records that a and b exchange traffic as equals.
func (g *Graph) AddPeers(a, b uint32) {
	g.rel[[2]uint32{a, b}] = Peer
	g.rel[[2]uint32{b, a}] = Peer
}

// Of returns what `to` is to `from`.
func (g *Graph) Of(from, to uint32) Rel { return g.rel[[2]uint32{from, to}] }

// Customers returns how many direct customers a network has.
func (g *Graph) Customers(as uint32) int { return g.customers[as] }

// Load reads a CAIDA serial-1 or serial-2 file, plain or .bz2.
func Load(path string) (*Graph, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".bz2") {
		r = bzip2.NewReader(bufio.NewReader(f))
	}
	g := New()
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") {
			continue
		}
		p := strings.Split(line, "|")
		if len(p) < 3 {
			return nil, fmt.Errorf("unexpected line %q", line)
		}
		a, err1 := strconv.ParseUint(p[0], 10, 32)
		b, err2 := strconv.ParseUint(p[1], 10, 32)
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("unexpected line %q", line)
		}
		if p[2] == "-1" {
			g.AddCustomer(uint32(a), uint32(b))
		} else {
			g.AddPeers(uint32(a), uint32(b))
		}
	}
	return g, sc.Err()
}

// Fetch makes sure the file for the month of t is in dir, and returns its path. CAIDA asks
// users not to redistribute the data, so it is downloaded and never committed.
func Fetch(dir string, t time.Time) (string, error) {
	name := t.Format("200601") + "01.as-rel2.txt.bz2"
	path := filepath.Join(dir, name)
	if _, err := os.Stat(path); err == nil {
		return path, nil
	}
	res, err := http.Get("https://publicdata.caida.org/datasets/as-relationships/serial-2/" + name)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: %s", name, res.Status)
	}
	b, err := io.ReadAll(res.Body)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return path, os.WriteFile(path, b, 0o644)
}
