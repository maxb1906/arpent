package topo

import (
	"net/netip"
	"sort"
	"strings"

	"github.com/maxb1906/arpent/internal/drawio"
)

// Host est un appareil d'un audit (vu par Arpent).
type Host struct {
	IP   string
	MAC  string
	Name string
	Type string // fingerprint.Types
	IPv6 []string
}

// Graph construit le schéma : appareils groupés par sous-réseau /24,
// passerelles (routeur, pare-feu), switches interrogés, liens LLDP/CDP et
// liens déduits de la table MAC (ports ne portant qu'une seule adresse :
// ports d'accès, pas les liaisons montantes).
func Graph(title string, switches []*Switch, hosts []Host) drawio.Graph {
	g := drawio.Graph{Title: title}
	groups := map[string]bool{}
	group := func(ip string) string {
		a, err := netip.ParseAddr(ip)
		if err != nil || !a.Is4() {
			return ""
		}
		p, _ := a.Prefix(24)
		s := p.String()
		if !groups[s] {
			groups[s] = true
			g.Groups = append(g.Groups, drawio.Group{ID: s, Label: s})
		}
		return s
	}
	byIP, byMAC, byName := map[string]string{}, map[string]string{}, map[string]string{}
	nodes := map[string]bool{}
	for _, h := range hosts {
		id := "h:" + h.IP
		kind := drawio.Device
		switch h.Type {
		case "router", "firewall":
			kind = drawio.Gateway
		case "switch":
			kind = drawio.Switch
		}
		label := h.IP
		if h.Name != "" {
			label = h.Name + "\n" + h.IP
		}
		for _, v6 := range h.IPv6 {
			if !strings.HasPrefix(v6, "fe80") {
				label += "\n" + v6
				break
			}
		}
		g.Nodes = append(g.Nodes, drawio.Node{ID: id, Label: label, Kind: kind, Group: group(h.IP)})
		nodes[id] = true
		byIP[h.IP] = id
		if h.MAC != "" {
			byMAC[strings.ToLower(h.MAC)] = id
		}
		if h.Name != "" {
			byName[strings.ToLower(shortName(h.Name))] = id
		}
	}
	find := func(n Neighbor) string {
		if id := byIP[n.RemoteIP]; id != "" {
			return id
		}
		if id := byMAC[strings.ToLower(n.RemoteID)]; id != "" {
			return id
		}
		return byName[strings.ToLower(shortName(n.RemoteName))]
	}
	for _, s := range switches {
		sid := byIP[s.IP]
		if sid == "" {
			sid = "h:" + s.IP
			byIP[s.IP] = sid
			g.Nodes = append(g.Nodes, drawio.Node{ID: sid, Label: s.Sys.Name + "\n" + s.IP, Kind: drawio.Switch, Group: group(s.IP)})
			nodes[sid] = true
		} else {
			for i := range g.Nodes {
				if g.Nodes[i].ID == sid {
					g.Nodes[i].Kind = drawio.Switch
				}
			}
		}
		if s.Sys.Name != "" {
			byName[strings.ToLower(shortName(s.Sys.Name))] = sid
		}
	}
	seen := map[string]bool{}
	link := func(a, b, label string) {
		k := a + "|" + b
		if a > b {
			k = b + "|" + a
		}
		if a == b || seen[k] {
			return
		}
		seen[k] = true
		g.Edges = append(g.Edges, drawio.Edge{From: a, To: b, Label: label})
	}
	for _, s := range switches {
		sid := byIP[s.IP]
		linked := map[string]bool{}
		for _, n := range s.Neighbors {
			id := find(n)
			if id == "" {
				id = "n:" + n.Protocol + ":" + n.RemoteID + ":" + n.RemoteName
				if !nodes[id] {
					label := n.RemoteName
					if label == "" {
						label = n.RemoteID
					}
					if n.RemoteIP != "" {
						label += "\n" + n.RemoteIP
					}
					g.Nodes = append(g.Nodes, drawio.Node{ID: id, Label: label, Kind: drawio.Device, Group: group(n.RemoteIP)})
					nodes[id] = true
				}
			}
			linked[n.LocalPort] = true
			link(sid, id, n.LocalPort)
		}
		perPort := map[string][]string{}
		for _, m := range s.MACs {
			perPort[m.Port] = append(perPort[m.Port], m.MAC)
		}
		ports := make([]string, 0, len(perPort))
		for p := range perPort {
			ports = append(ports, p)
		}
		sort.Strings(ports)
		for _, p := range ports {
			if len(perPort[p]) != 1 || linked[p] {
				continue
			}
			if id := byMAC[strings.ToLower(perPort[p][0])]; id != "" {
				link(sid, id, p)
			}
		}
	}
	sort.Slice(g.Groups, func(i, j int) bool { return g.Groups[i].ID < g.Groups[j].ID })
	return g
}

// shortName : « sw-core.lan.local » → « sw-core ».
func shortName(n string) string {
	n, _, _ = strings.Cut(strings.TrimSpace(n), ".")
	return n
}
