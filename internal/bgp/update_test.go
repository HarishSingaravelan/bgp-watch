package bgp

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

// The fixture holds real messages from RIPE's live feed, each with its raw bytes and
// RIPE's own decoding. Our parser must agree with theirs on every one.
func TestAgreesWithRIPE(t *testing.T) {
	f, err := os.Open("testdata/rislive.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	n := 0
	for ; sc.Scan(); n++ {
		var want struct {
			Raw           string
			Path          []uint32
			Community     [][2]uint32
			Withdrawals   []string
			Announcements []struct{ Prefixes []string }
		}
		if err := json.Unmarshal(sc.Bytes(), &want); err != nil {
			t.Fatal(err)
		}
		raw, _ := hex.DecodeString(want.Raw)
		got, err := Parse(raw, true)
		if err != nil {
			t.Fatalf("message %d: %v", n, err)
		}
		if !slices.Equal(got.Path, want.Path) {
			t.Errorf("message %d: path %v, want %v", n, got.Path, want.Path)
		}
		var comm []uint32
		for _, c := range want.Community {
			comm = append(comm, c[0]<<16|c[1])
		}
		if !slices.Equal(got.Communities, comm) {
			t.Errorf("message %d: communities %v, want %v", n, got.Communities, comm)
		}
		var ann []string
		for _, a := range want.Announcements {
			ann = append(ann, a.Prefixes...)
		}
		same(t, n, "announced", got.Announced, ann)
		same(t, n, "withdrawn", got.Withdrawn, want.Withdrawals)
	}
	if n < 300 {
		t.Fatalf("only %d messages in the fixture", n)
	}
}

// same compares as sets, because RIPE lists each prefix once per next hop.
func same(t *testing.T, n int, what string, got []netip.Prefix, want []string) {
	t.Helper()
	set := func(in []string) []string { slices.Sort(in); return slices.Compact(in) }
	var a, b []string
	for _, p := range got {
		a = append(a, p.String())
	}
	for _, s := range want {
		b = append(b, netip.MustParsePrefix(s).String())
	}
	if !slices.Equal(set(a), set(b)) {
		t.Errorf("message %d: %s %v, want %v", n, what, a, b)
	}
}

func message(t *testing.T, body string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(body, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	size := headerLen + len(b)
	return append(append(slices.Repeat([]byte{0xff}, 16), byte(size>>8), byte(size), typeUpdate), b...)
}

// An old session shows AS 23456 in place of large numbers. AS4_PATH holds the real ones.
func TestOldSessionRecoversLargeASNumbers(t *testing.T) {
	// AS_PATH 65001 23456, AS4_PATH 267613, then 1.1.1.1/32
	msg := message(t, "0000 0012 40 02 06 02 02 FDE9 5BA0  C0 11 06 02 01 0004155D  20 01010101")
	u, err := Parse(msg, false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(u.Path, []uint32{65001, 267613}) {
		t.Errorf("path %v", u.Path)
	}
	if len(u.Announced) != 1 || u.Announced[0] != netip.MustParsePrefix("1.1.1.1/32") {
		t.Errorf("announced %v", u.Announced)
	}
}

// RIPE's live feed does not say that this peer, AS61292, still uses 2-byte numbers. The
// message is real, and the path is the one RIPE decoded.
func TestFindsOutThatASessionIsOld(t *testing.T) {
	raw, _ := hex.DecodeString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00A5020000008E800F20000201202A0AB382302602F919093520" +
		"240AABB52C2A12BEC41B8020240AA145400101004002120208EF6C1B1B5BA05BA05BA05BA0B8A85BA0C0112202080000EF6C00001B1B" +
		"00031DB000031DB000031DB000031DB00000B8A800035301E0200C0000D8DE000003E800000001800E1B000201102A02ED03FFFF0000" +
		"000000000000000100282A0F628432")
	if _, err := Parse(raw, true); err == nil {
		t.Error("read as a 4-byte session without complaint")
	}
	u, err := ParseEither(raw)
	if err != nil {
		t.Fatal(err)
	}
	if want := []uint32{61292, 6939, 204208, 204208, 204208, 204208, 47272, 217857}; !slices.Equal(u.Path, want) {
		t.Errorf("path %v, want %v", u.Path, want)
	}
}

func TestSetHasNoSingleOrigin(t *testing.T) {
	u, err := Parse(message(t, "0000 000D 40 02 0A 01 02 00000001 00000002"), true)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := u.Origin(); ok {
		t.Error("an AS_SET must not give an origin")
	}
}

func TestKeepaliveIsNotAnError(t *testing.T) {
	msg := message(t, "")
	msg[18] = 4
	if _, err := Parse(msg, true); !errors.Is(err, ErrNotUpdate) {
		t.Errorf("got %v", err)
	}
}

// Routers must survive broken messages, so the parser must never panic.
func FuzzParse(f *testing.F) {
	file, err := os.Open("testdata/rislive.jsonl")
	if err != nil {
		f.Fatal(err)
	}
	defer file.Close()
	sc := bufio.NewScanner(file)
	sc.Buffer(nil, 1<<20)
	for i := 0; sc.Scan(); i++ {
		if i%10 != 0 {
			continue
		}
		var m struct{ Raw string }
		_ = json.Unmarshal(sc.Bytes(), &m)
		raw, _ := hex.DecodeString(m.Raw)
		f.Add(raw, true)
	}
	f.Fuzz(func(_ *testing.T, b []byte, as4 bool) { _, _ = Parse(b, as4) })
}
