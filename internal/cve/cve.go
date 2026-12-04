// Package cve embarque une petite base datée de vulnérabilités des logiciels
// réseau dont Arpent lit la version dans les bannières (OpenSSH, Apache,
// nginx, lighttpd, vsFTPd, ProFTPD, Dropbear). Générée au build
// (tools/cvegen, réseau au build seulement) : aucun accès réseau à
// l'exécution. Une correspondance reste « possible » : les distributions
// rétroportent les correctifs sans changer le numéro annoncé.
//
// TODO socle : même mécanisme que Relevé (internal/vuln) — voir
// docs/DEMANDES_SOCLE.md (socle/vulndb).
package cve

//go:generate go run ../../tools/cvegen -o data.json

import (
	_ "embed"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"sync"
)

//go:embed data.json
var raw []byte

// Product relie un produit annoncé par une bannière à son CPE NVD.
type Product struct {
	Banner string   // nom annoncé (insensible à la casse)
	CPEs   []string // vendeur:produit
}

// Products : produits suivis.
var Products = []Product{
	{"OpenSSH", []string{"openbsd:openssh"}},
	{"Apache", []string{"apache:http_server"}},
	{"nginx", []string{"f5:nginx", "nginx:nginx"}},
	{"lighttpd", []string{"lighttpd:lighttpd"}},
	{"vsFTPd", []string{"beasts:vsftpd"}},
	{"ProFTPD", []string{"proftpd:proftpd"}},
	{"dropbear", []string{"dropbear_ssh_project:dropbear_ssh"}},
}

// Range est une plage de versions vulnérables.
type Range struct {
	CPE            string `json:"cpe"`
	Version        string `json:"version,omitempty"`
	StartIncluding string `json:"start_including,omitempty"`
	StartExcluding string `json:"start_excluding,omitempty"`
	EndIncluding   string `json:"end_including,omitempty"`
	EndExcluding   string `json:"end_excluding,omitempty"`
}

// Entry est une vulnérabilité.
type Entry struct {
	CVE    string  `json:"cve"`
	CVSS   float64 `json:"cvss"`
	KEV    bool    `json:"kev,omitempty"`
	Ranges []Range `json:"ranges"`
}

type db struct {
	GeneratedAt string  `json:"generated_at"`
	Source      string  `json:"source"`
	Entries     []Entry `json:"entries"`
}

var (
	once sync.Once
	base db
)

func load() { once.Do(func() { _ = json.Unmarshal(raw, &base) }) }

// GeneratedAt renvoie la date de la base.
func GeneratedAt() string { load(); return base.GeneratedAt }

var numRe = regexp.MustCompile(`\d+`)

// compare compare deux versions par leurs nombres successifs
// (« 8.9p1 » → 8, 9, 1).
func compare(a, b string) int {
	x, y := numRe.FindAllString(a, -1), numRe.FindAllString(b, -1)
	for i := 0; i < len(x) || i < len(y); i++ {
		var p, q int
		if i < len(x) {
			p = atoi(x[i])
		}
		if i < len(y) {
			q = atoi(y[i])
		}
		if p != q {
			if p < q {
				return -1
			}
			return 1
		}
	}
	return 0
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
		if n > 1<<30 {
			return 1 << 30
		}
	}
	return n
}

// In reports whether v is in the range. A range without bounds or exact
// version (« all versions ») never matches: too vague to conclude.
func (r Range) In(v string) bool {
	if r.Version != "" {
		return compare(v, r.Version) == 0
	}
	if r.StartIncluding == "" && r.StartExcluding == "" && r.EndIncluding == "" && r.EndExcluding == "" {
		return false
	}
	switch {
	case r.StartIncluding != "" && compare(v, r.StartIncluding) < 0,
		r.StartExcluding != "" && compare(v, r.StartExcluding) <= 0,
		r.EndIncluding != "" && compare(v, r.EndIncluding) > 0,
		r.EndExcluding != "" && compare(v, r.EndExcluding) >= 0:
		return false
	}
	return true
}

// Match renvoie les vulnérabilités d'un produit annoncé (nom de bannière,
// version), les plus graves d'abord.
func Match(product, version string) []Entry {
	load()
	return match(base.Entries, product, version)
}

func match(entries []Entry, product, version string) []Entry {
	if version == "" || !numRe.MatchString(version) {
		return nil
	}
	want := map[string]bool{}
	for _, p := range Products {
		if strings.EqualFold(p.Banner, product) {
			for _, c := range p.CPEs {
				want[c] = true
			}
		}
	}
	if len(want) == 0 {
		return nil
	}
	var out []Entry
	for _, e := range entries {
		for _, r := range e.Ranges {
			if want[r.CPE] && r.In(version) {
				out = append(out, e)
				break
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].KEV != out[j].KEV {
			return out[i].KEV
		}
		if out[i].CVSS != out[j].CVSS {
			return out[i].CVSS > out[j].CVSS
		}
		return out[i].CVE > out[j].CVE
	})
	return out
}
