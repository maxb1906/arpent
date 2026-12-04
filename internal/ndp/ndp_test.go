package ndp

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func row(ip string, mac []byte, state uint32, router bool) []byte {
	r := make([]byte, rowSize)
	binary.LittleEndian.PutUint16(r, afInet6)
	a := netip.MustParseAddr(ip).As16()
	copy(r[8:], a[:])
	copy(r[offMAC:], mac)
	binary.LittleEndian.PutUint32(r[offMACLen:], uint32(len(mac)))
	binary.LittleEndian.PutUint32(r[offState:], state)
	if router {
		r[offFlags] = 1
	}
	return r
}

func TestParseAndAttach(t *testing.T) {
	mac := []byte{0x00, 0x11, 0x32, 0xaa, 0xbb, 0xcc}
	b := make([]byte, 8)
	binary.LittleEndian.PutUint32(b, 4)
	b = append(b, row("fe80::211:32ff:feaa:bbcc", mac, 5, false)...)
	b = append(b, row("2a02:a03f:1:2::20", mac, 2, false)...)
	b = append(b, row("2a02:a03f:1:2::99", []byte{1, 2, 3, 4, 5, 6}, 1, false)...) // injoignable
	b = append(b, row("fe80::1", []byte{0, 0, 0, 0, 0, 0}, 5, true)...)            // sans MAC
	ns := parseTable2(b)
	if len(ns) != 3 || !ns[2].Router {
		t.Fatalf("%+v", ns)
	}
	m := Attach(ns)
	got := m["00:11:32:aa:bb:cc"]
	if len(m) != 1 || len(got) != 2 || got[0] != "2a02:a03f:1:2::20" {
		t.Fatalf("%v", m)
	}
	if Kind(netip.MustParseAddr("fe80::1")) != "link-local" || Kind(netip.MustParseAddr("fd00::1")) != "ula" || Kind(netip.MustParseAddr("2a02::1")) != "global" {
		t.Error("kind")
	}
}
