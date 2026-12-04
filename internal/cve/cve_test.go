package cve

import "testing"

func TestMatch(t *testing.T) {
	es := []Entry{
		{CVE: "CVE-2024-6387", CVSS: 8.1, Ranges: []Range{{CPE: "openbsd:openssh", StartIncluding: "8.5", EndExcluding: "9.8"}}},
		{CVE: "CVE-2023-38408", CVSS: 9.8, Ranges: []Range{{CPE: "openbsd:openssh", EndExcluding: "9.3"}, {CPE: "openbsd:openssh", Version: "9.3"}}},
		{CVE: "CVE-2021-41773", CVSS: 7.5, KEV: true, Ranges: []Range{{CPE: "apache:http_server", Version: "2.4.49"}}},
		{CVE: "CVE-2000-0001", CVSS: 10, Ranges: []Range{{CPE: "f5:nginx"}}},
	}
	if got := match(es, "OpenSSH", "8.9p1"); len(got) != 2 || got[0].CVE != "CVE-2023-38408" {
		t.Fatalf("8.9p1: %+v", got)
	}
	if got := match(es, "OpenSSH", "9.8p1"); len(got) != 0 {
		t.Fatalf("9.8p1: %+v", got)
	}
	if got := match(es, "openssh", "9.3"); len(got) != 2 {
		t.Fatalf("9.3: %+v", got)
	}
	if got := match(es, "Apache", "2.4.49"); len(got) != 1 || !got[0].KEV {
		t.Fatalf("apache: %+v", got)
	}
	if got := match(es, "nginx", "1.18.0"); len(got) != 0 {
		t.Fatal("plage sans borne : pas de conclusion")
	}
	if got := match(es, "Apache", ""); got != nil {
		t.Fatal("sans version")
	}
	if got := match(es, "IIS", "10.0"); got != nil {
		t.Fatal("produit non suivi")
	}
}

func TestEmbedded(t *testing.T) {
	if GeneratedAt() == "" {
		t.Fatal("base vide")
	}
	found := false
	for _, e := range Match("Apache", "2.4.49") {
		found = found || e.CVE == "CVE-2021-41773"
	}
	if !found {
		t.Errorf("Apache 2.4.49 : %+v", Match("Apache", "2.4.49"))
	}
	if m := Match("Apache", "2.4.999"); len(m) != 0 {
		t.Errorf("version future : %+v", m)
	}
}
