package mrt

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"
	"time"
)

func record(kind, sub uint16, body []byte) []byte {
	h := make([]byte, 12)
	binary.BigEndian.PutUint32(h, 1719514377)
	binary.BigEndian.PutUint16(h[4:], kind)
	binary.BigEndian.PutUint16(h[6:], sub)
	binary.BigEndian.PutUint32(h[8:], uint32(len(body)))
	return append(h, body...)
}

// session is peer AS 398465, local AS 6447, interface 0, IPv4, and two addresses.
var session = []byte{0, 6, 0x14, 0x81, 0, 0, 0x19, 0x2f, 0, 0, 0, 1, 10, 0, 0, 1, 10, 0, 0, 2}

func hijack() []byte {
	body := []byte{
		0, 0, 0, 13, // nothing withdrawn, 13 bytes of attributes
		0x40, 2, 10, 2, 2, 0, 6, 0x14, 0x81, 0, 4, 0x15, 0x5d, // path 398465 267613
		32, 1, 1, 1, 1,
	}
	size := 19 + len(body)
	msg := append(slices.Repeat([]byte{0xff}, 16), byte(size>>8), byte(size), 2)
	return slices.Concat(session, msg, body)
}

func TestRead(t *testing.T) {
	withMicros := append([]byte{0, 0x07, 0xa1, 0x20}, hijack()...) // 500000 microseconds
	file := slices.Concat(
		record(16, 4, hijack()),
		record(17, 4, withMicros),
		record(16, 5, []byte{1, 2, 3}), // a session going up or down
		record(16, 4, session[:8]),     // cut short
	)
	var got []Record
	st, err := Read(bytes.NewReader(file), func(r Record) { got = append(got, r) })
	if err != nil {
		t.Fatal(err)
	}
	if st != (Stats{Updates: 2, Other: 1, Malformed: 1}) {
		t.Errorf("stats %+v", st)
	}
	r := got[0]
	if r.PeerAS != 398465 || r.Announced[0].String() != "1.1.1.1/32" || !slices.Equal(r.Path, []uint32{398465, 267613}) {
		t.Errorf("record %+v %+v", r, r.Update)
	}
	if d := got[1].Time.Sub(got[0].Time); d != 500*time.Millisecond {
		t.Errorf("microseconds were read as %s", d)
	}
}

func TestDamagedFileIsAnError(t *testing.T) {
	file := record(16, 4, hijack())
	if _, err := Read(bytes.NewReader(file[:len(file)-3]), func(Record) {}); err == nil {
		t.Error("a file cut in the middle must not look complete")
	}
}
