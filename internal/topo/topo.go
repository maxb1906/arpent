// Package topo inventorie les switches par SNMP v2c en lecture seule :
// identité, interfaces (IF-MIB), voisins LLDP (LLDP-MIB) et CDP
// (CISCO-CDP-MIB), table MAC (BRIDGE-MIB). Les parseurs sont purs
// (variables SNMP en entrée) ; la communauté n'est jamais conservée.
package topo

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/maxb1906/socle/v2/discovery"
)

// OIDs lus.
const (
	oidIfDescr   = "1.3.6.1.2.1.2.2.1.2"
	oidIfName    = "1.3.6.1.2.1.31.1.1.1.1"
	oidLLDPLoc   = "1.0.8802.1.1.2.1.3.7.1"   // lldpLocPortTable
	oidLLDPRem   = "1.0.8802.1.1.2.1.4.1.1"   // lldpRemTable
	oidLLDPAddr  = "1.0.8802.1.1.2.1.4.2.1.3" // lldpRemManAddrIfSubtype (adresse dans l'index)
	oidCDP       = "1.3.6.1.4.1.9.9.23.1.2.1.1"
	oidFDBPort   = "1.3.6.1.2.1.17.4.3.1.2" // dot1dTpFdbPort
	oidBaseIfIdx = "1.3.6.1.2.1.17.1.4.1.2" // dot1dBasePortIfIndex
)

// Neighbor est un voisin vu par un port du switch.
type Neighbor struct {
	Protocol   string `json:"protocol"` // lldp, cdp
	LocalPort  string `json:"local_port"`
	RemoteName string `json:"remote_name,omitempty"`
	RemotePort string `json:"remote_port,omitempty"`
	RemoteDesc string `json:"remote_desc,omitempty"` // sysDescr (LLDP) ou plateforme (CDP)
	RemoteID   string `json:"remote_id,omitempty"`   // châssis (MAC) ou Device-ID
	RemoteIP   string `json:"remote_ip,omitempty"`
}

// MACEntry : une adresse MAC apprise sur un port.
type MACEntry struct {
	MAC  string `json:"mac"`
	Port string `json:"port"`
}

// Switch est l'inventaire d'un équipement.
type Switch struct {
	IP         string            `json:"ip"`
	Sys        discovery.SysInfo `json:"sys"`
	Interfaces map[int]string    `json:"interfaces,omitempty"`
	Neighbors  []Neighbor        `json:"neighbors,omitempty"`
	MACs       []MACEntry        `json:"macs,omitempty"`
	Gaps       []string          `json:"gaps,omitempty"` // tables illisibles
	raw        map[string][]discovery.Var
}

// Walker est la partie du client SNMP utilisée (faux dans les tests).
type Walker interface {
	System() (discovery.SysInfo, error)
	Walk(root string) ([]discovery.Var, error)
}

// Options règle la collecte.
type Options struct {
	MACs bool // lire la table MAC (peut être longue)
	Port int  // port UDP (0 : 161) — tests
}

// Inventory lit un équipement. Un défaut de réponse sur le groupe system
// est une erreur ; une table absente est une lacune, pas une erreur.
func Inventory(ip string, w Walker, opt Options) (*Switch, error) {
	sys, err := w.System()
	if err != nil {
		return nil, err
	}
	s := &Switch{IP: ip, Sys: sys, raw: map[string][]discovery.Var{}}
	roots := []string{oidIfName, oidIfDescr, oidLLDPLoc, oidLLDPRem, oidLLDPAddr, oidCDP}
	if opt.MACs {
		roots = append(roots, oidFDBPort, oidBaseIfIdx)
	}
	for _, r := range roots {
		vs, err := w.Walk(r)
		if err != nil {
			s.Gaps = append(s.Gaps, r)
			continue
		}
		s.raw[r] = vs
	}
	s.parse()
	return s, nil
}

// Collect interroge un équipement réel (lecture seule, SNMP v2c).
func Collect(ctx context.Context, ip, community string, opt Options) (*Switch, error) {
	cfg := discovery.DefaultSNMP
	cfg.Community = community
	if opt.Port > 0 {
		cfg.Port = opt.Port
	}
	c, err := discovery.DialSNMP(ctx, ip, cfg)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	return Inventory(ip, c, opt)
}

// index renvoie les entiers de l'OID après root.col.
func index(oid, root string) (col int, idx []int, ok bool) {
	rest, found := strings.CutPrefix(oid, root+".")
	if !found {
		return 0, nil, false
	}
	parts := strings.Split(rest, ".")
	n := make([]int, len(parts))
	for i, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil {
			return 0, nil, false
		}
		n[i] = v
	}
	return n[0], n[1:], len(n) > 1
}

func (s *Switch) parse() {
	s.Interfaces = map[int]string{}
	for _, r := range []string{oidIfDescr, oidIfName} { // ifName prioritaire
		for _, v := range s.raw[r] {
			if i, err := strconv.Atoi(strings.TrimPrefix(v.OID, r+".")); err == nil && v.Str != "" {
				s.Interfaces[i] = v.Str
			}
		}
	}
	s.Neighbors = append(parseLLDP(s.raw[oidLLDPLoc], s.raw[oidLLDPRem], s.raw[oidLLDPAddr]), parseCDP(s.raw[oidCDP], s.Interfaces)...)
	s.MACs = parseFDB(s.raw[oidFDBPort], s.raw[oidBaseIfIdx], s.Interfaces)
	s.raw = nil
}

// parseLLDP lit lldpLocPortTable (noms des ports locaux), lldpRemTable
// (index timeMark.localPort.remIndex) et l'adresse de gestion.
func parseLLDP(loc, rem, addr []discovery.Var) []Neighbor {
	locPort := map[int]string{}
	for _, v := range loc {
		col, idx, ok := index(v.OID, oidLLDPLoc)
		if !ok {
			continue
		}
		// 3 : lldpLocPortId, 4 : lldpLocPortDesc (préféré s'il est renseigné)
		if col == 4 && v.Str != "" || col == 3 && locPort[idx[0]] == "" {
			locPort[idx[0]] = printable(v)
		}
	}
	type key struct{ port, idx int }
	nb := map[key]*Neighbor{}
	get := func(k key) *Neighbor {
		if nb[k] == nil {
			lp := locPort[k.port]
			if lp == "" {
				lp = strconv.Itoa(k.port)
			}
			nb[k] = &Neighbor{Protocol: "lldp", LocalPort: lp}
		}
		return nb[k]
	}
	for _, v := range rem {
		col, idx, ok := index(v.OID, oidLLDPRem)
		if !ok || len(idx) < 3 {
			continue
		}
		n := get(key{idx[1], idx[2]})
		switch col {
		case 5:
			n.RemoteID = printable(v)
		case 7:
			n.RemotePort = printable(v)
		case 8:
			if v.Str != "" {
				n.RemotePort = v.Str
			}
		case 9:
			n.RemoteName = v.Str
		case 10:
			n.RemoteDesc = firstLine(v.Str)
		}
	}
	for _, v := range addr {
		_, idx, ok := index(v.OID, strings.TrimSuffix(oidLLDPAddr, ".3"))
		// timeMark.localPort.remIndex.subtype(1=IPv4).len(4).a.b.c.d
		if !ok || len(idx) < 9 || idx[3] != 1 || idx[4] != 4 {
			continue
		}
		k := key{idx[1], idx[2]}
		if nb[k] != nil {
			nb[k].RemoteIP = fmt.Sprintf("%d.%d.%d.%d", idx[5], idx[6], idx[7], idx[8])
		}
	}
	out := make([]Neighbor, 0, len(nb))
	for _, n := range nb {
		out = append(out, *n)
	}
	sortNeighbors(out)
	return out
}

// parseCDP lit cdpCacheTable (index ifIndex.deviceIndex).
func parseCDP(vs []discovery.Var, ifs map[int]string) []Neighbor {
	type key struct{ ifIdx, dev int }
	nb := map[key]*Neighbor{}
	for _, v := range vs {
		col, idx, ok := index(v.OID, oidCDP)
		if !ok || len(idx) < 2 {
			continue
		}
		k := key{idx[0], idx[1]}
		if nb[k] == nil {
			lp := ifs[k.ifIdx]
			if lp == "" {
				lp = strconv.Itoa(k.ifIdx)
			}
			nb[k] = &Neighbor{Protocol: "cdp", LocalPort: lp}
		}
		n := nb[k]
		switch col {
		case 4: // cdpCacheAddress (IPv4 sur 4 octets)
			if len(v.Bytes) == 4 {
				n.RemoteIP = net.IP(v.Bytes).String()
			}
		case 6:
			n.RemoteName, n.RemoteID = v.Str, v.Str
		case 7:
			n.RemotePort = v.Str
		case 8:
			n.RemoteDesc = v.Str
		}
	}
	out := make([]Neighbor, 0, len(nb))
	for _, n := range nb {
		out = append(out, *n)
	}
	sortNeighbors(out)
	return out
}

// parseFDB lit dot1dTpFdbPort (index = 6 octets de la MAC) et la
// correspondance port de pont → ifIndex.
func parseFDB(fdb, base []discovery.Var, ifs map[int]string) []MACEntry {
	bridge := map[int64]int64{}
	for _, v := range base {
		if i, err := strconv.ParseInt(strings.TrimPrefix(v.OID, oidBaseIfIdx+"."), 10, 64); err == nil {
			bridge[i] = v.Int
		}
	}
	var out []MACEntry
	for _, v := range fdb {
		parts := strings.Split(strings.TrimPrefix(v.OID, oidFDBPort+"."), ".")
		if len(parts) != 6 || v.Int == 0 {
			continue
		}
		b := make([]string, 6)
		for i, p := range parts {
			n, err := strconv.Atoi(p)
			if err != nil || n > 255 {
				b = nil
				break
			}
			b[i] = fmt.Sprintf("%02x", n)
		}
		if b == nil {
			continue
		}
		port := strconv.FormatInt(v.Int, 10)
		if ifi, ok := bridge[v.Int]; ok {
			if name := ifs[int(ifi)]; name != "" {
				port = name
			}
		}
		out = append(out, MACEntry{MAC: strings.Join(b, ":"), Port: port})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MAC < out[j].MAC })
	return out
}

// printable : chaîne lisible, sinon MAC (6 octets) ou hexadécimal.
func printable(v discovery.Var) string {
	if len(v.Bytes) == 6 && !isText(v.Bytes) {
		return net.HardwareAddr(v.Bytes).String()
	}
	if len(v.Bytes) > 0 && !isText(v.Bytes) {
		return v.Hex()
	}
	return v.Str
}

func isText(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(s)
}

func sortNeighbors(n []Neighbor) {
	sort.Slice(n, func(i, j int) bool {
		if n[i].LocalPort != n[j].LocalPort {
			return n[i].LocalPort < n[j].LocalPort
		}
		return n[i].RemoteName < n[j].RemoteName
	})
}
