// Package ndp lit la table de voisins IPv6 du poste (NDP) — sans aucun
// paquet émis : pas de balayage IPv6, l'espace est trop grand — et rattache
// les adresses aux hôtes IPv4 par adresse MAC.
package ndp

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"sort"
	"strings"
)

// Neighbor est une entrée de la table de voisins IPv6.
type Neighbor struct {
	IP     netip.Addr
	MAC    net.HardwareAddr
	Router bool
}

// Kind : « lien-local », « globale » ou « ula ».
func Kind(a netip.Addr) string {
	switch {
	case a.IsLinkLocalUnicast():
		return "link-local"
	case a.IsPrivate():
		return "ula"
	}
	return "global"
}

// Table lit la table de voisins IPv6 (Windows : GetIpNetTable2 ; ailleurs :
// non disponible).
func Table() ([]Neighbor, error) { return table() }

// Attach renvoie, pour chaque MAC (format net.HardwareAddr.String), les
// adresses IPv6 voisines, globales d'abord.
func Attach(ns []Neighbor) map[string][]string {
	out := map[string][]string{}
	for _, n := range ns {
		if len(n.MAC) == 0 || bytes.Equal(n.MAC, make([]byte, len(n.MAC))) || !n.IP.Is6() || n.IP.IsMulticast() {
			continue
		}
		k := n.MAC.String()
		s := n.IP.WithZone("").String()
		dup := false
		for _, x := range out[k] {
			dup = dup || x == s
		}
		if !dup {
			out[k] = append(out[k], s)
		}
	}
	for k := range out {
		sort.SliceStable(out[k], func(i, j int) bool {
			return !strings.HasPrefix(out[k][i], "fe80") && strings.HasPrefix(out[k][j], "fe80")
		})
	}
	return out
}

// Layout de MIB_IPNET_ROW2 (identique en amd64 et arm64).
const (
	rowSize     = 88
	offMAC      = 40
	offMACLen   = 72
	offState    = 76
	offFlags    = 80
	afInet6     = 23
	stateUnreac = 1 // NlnsUnreachable
)

// parseTable2 décode un MIB_IPNET_TABLE2 (NumEntries, alignement 8, lignes).
func parseTable2(b []byte) []Neighbor {
	if len(b) < 8 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(b))
	var out []Neighbor
	for i := 0; i < n; i++ {
		r := b[8+i*rowSize:]
		if len(r) < rowSize {
			break
		}
		if binary.LittleEndian.Uint16(r) != afInet6 {
			continue
		}
		if binary.LittleEndian.Uint32(r[offState:]) <= stateUnreac {
			continue // injoignable ou incomplète
		}
		var a [16]byte
		copy(a[:], r[8:24])
		l := int(binary.LittleEndian.Uint32(r[offMACLen:]))
		if l > 32 {
			l = 32
		}
		out = append(out, Neighbor{IP: netip.AddrFrom16(a), MAC: net.HardwareAddr(append([]byte{}, r[offMAC:offMAC+l]...)), Router: r[offFlags]&1 != 0})
	}
	return out
}
