package topo

import (
	"context"
	"errors"
	"testing"

	"github.com/maxb1906/socle/v2/discovery"
	"github.com/maxb1906/socle/v2/testbench"
)

type fake struct {
	sys  discovery.SysInfo
	err  error
	data map[string][]discovery.Var
}

func (f fake) System() (discovery.SysInfo, error) { return f.sys, f.err }
func (f fake) Walk(root string) ([]discovery.Var, error) {
	if v, ok := f.data[root]; ok {
		return v, nil
	}
	return nil, errors.New("noSuchObject")
}

func s(oid, v string) discovery.Var {
	return discovery.Var{OID: oid, Type: "OctetString", Str: v, Bytes: []byte(v)}
}
func b(oid string, v []byte) discovery.Var {
	return discovery.Var{OID: oid, Type: "OctetString", Str: string(v), Bytes: v}
}
func i(oid string, v int64) discovery.Var { return discovery.Var{OID: oid, Type: "Integer", Int: v} }

func TestInventory(t *testing.T) {
	f := fake{sys: discovery.SysInfo{Name: "sw-core", Descr: "HPE OfficeConnect 1920S"}, data: map[string][]discovery.Var{
		oidIfName:  {s(oidIfName+".1", "Gi1/0/1"), s(oidIfName+".24", "Gi1/0/24")},
		oidLLDPLoc: {s(oidLLDPLoc+".3.1", "1"), s(oidLLDPLoc+".4.24", "Gi1/0/24")},
		oidLLDPRem: {
			b(oidLLDPRem+".5.0.24.1", []byte{0x00, 0x11, 0x32, 0xaa, 0xbb, 0xcc}),
			s(oidLLDPRem+".7.0.24.1", "eth0"),
			s(oidLLDPRem+".9.0.24.1", "nas-01"),
			s(oidLLDPRem+".10.0.24.1", "Synology DSM 7.2\nmore"),
		},
		oidLLDPAddr: {i(oidLLDPAddr+".0.24.1.1.4.192.168.1.20", 2)},
		oidCDP: {
			b(oidCDP+".4.1.7", []byte{192, 168, 1, 2}),
			s(oidCDP+".6.1.7", "ap-salle"),
			s(oidCDP+".7.1.7", "GigabitEthernet0"),
			s(oidCDP+".8.1.7", "cisco AIR-AP2802I"),
		},
		oidFDBPort:   {i(oidFDBPort+".0.17.50.170.187.204", 24), i(oidFDBPort+".0.0.0.0.0.1", 0)},
		oidBaseIfIdx: {i(oidBaseIfIdx+".24", 24)},
	}}
	sw, err := Inventory("192.168.1.1", f, Options{MACs: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(sw.Neighbors) != 2 {
		t.Fatalf("%+v", sw.Neighbors)
	}
	var lldp, cdp Neighbor
	for _, n := range sw.Neighbors {
		if n.Protocol == "lldp" {
			lldp = n
		} else {
			cdp = n
		}
	}
	if lldp.LocalPort != "Gi1/0/24" || lldp.RemoteName != "nas-01" || lldp.RemoteID != "00:11:32:aa:bb:cc" || lldp.RemoteIP != "192.168.1.20" || lldp.RemoteDesc != "Synology DSM 7.2" || lldp.RemotePort != "eth0" {
		t.Errorf("lldp %+v", lldp)
	}
	if cdp.LocalPort != "Gi1/0/1" || cdp.RemoteIP != "192.168.1.2" || cdp.RemoteName != "ap-salle" || cdp.RemoteDesc != "cisco AIR-AP2802I" {
		t.Errorf("cdp %+v", cdp)
	}
	if len(sw.MACs) != 1 || sw.MACs[0].MAC != "00:11:32:aa:bb:cc" || sw.MACs[0].Port != "Gi1/0/24" {
		t.Errorf("macs %+v", sw.MACs)
	}
	if len(sw.Gaps) != 1 || sw.Gaps[0] != oidIfDescr {
		t.Errorf("gaps %v", sw.Gaps)
	}
	if _, err := Inventory("x", fake{err: errors.New("timeout")}, Options{}); err == nil {
		t.Error("pas de réponse : erreur")
	}
}

func TestGraph(t *testing.T) {
	sw := &Switch{IP: "192.168.1.2", Sys: discovery.SysInfo{Name: "sw-core"},
		Neighbors: []Neighbor{{Protocol: "lldp", LocalPort: "Gi1/0/24", RemoteName: "nas-01.lan", RemoteIP: "192.168.1.20"}, {Protocol: "cdp", LocalPort: "Gi1/0/1", RemoteName: "ap-salle", RemoteIP: "10.0.0.5"}},
		MACs:      []MACEntry{{MAC: "aa:aa:aa:aa:aa:01", Port: "Gi1/0/5"}, {MAC: "aa:aa:aa:aa:aa:02", Port: "Gi1/0/48"}, {MAC: "aa:aa:aa:aa:aa:03", Port: "Gi1/0/48"}}}
	hosts := []Host{{IP: "192.168.1.1", Type: "router", Name: "box"}, {IP: "192.168.1.20", Name: "nas-01"}, {IP: "192.168.1.30", MAC: "AA:AA:AA:AA:AA:01", IPv6: []string{"fe80::1", "2a02::30"}}, {IP: "192.168.1.31", MAC: "aa:aa:aa:aa:aa:02"}}
	g := Graph("Site", []*Switch{sw}, hosts)
	if len(g.Nodes) != 6 || len(g.Groups) != 2 {
		t.Fatalf("%+v", g)
	}
	want := map[string]string{"h:192.168.1.20": "Gi1/0/24", "h:192.168.1.30": "Gi1/0/5"}
	for _, e := range g.Edges {
		if e.From != "h:192.168.1.2" {
			t.Errorf("%+v", e)
		}
		if w, ok := want[e.To]; ok && w != e.Label {
			t.Errorf("%+v", e)
		}
		if e.To == "h:192.168.1.31" {
			t.Error("port montant (2 MAC) : pas de lien")
		}
	}
	if len(g.Edges) != 3 {
		t.Fatalf("%+v", g.Edges)
	}
}

func TestCollectAgent(t *testing.T) {
	recs, err := testbench.LoadSNMPRec("testdata/switch.snmprec")
	if err != nil {
		t.Fatal(err)
	}
	a, err := testbench.StartSNMPAgent("127.0.0.1:0", recs, "lecture")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	sw, err := Collect(context.Background(), "127.0.0.1", "lecture", Options{Port: a.Port()})
	if err != nil {
		t.Fatal(err)
	}
	if sw.Sys.Name != "sw-core" || len(sw.Neighbors) != 1 || sw.Neighbors[0].RemoteIP != "192.168.1.20" || sw.Neighbors[0].LocalPort != "24" {
		t.Fatalf("%+v", sw)
	}
	if _, err := Collect(context.Background(), "127.0.0.1", "mauvaise", Options{Port: a.Port()}); err == nil {
		t.Error("mauvaise communauté : pas de réponse")
	}
}
