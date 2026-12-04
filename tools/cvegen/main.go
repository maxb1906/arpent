// Commande cvegen : régénère internal/cve/data.json depuis la NVD (API 2.0,
// vulnérabilités CVSS v3 critiques des produits suivis) et le catalogue KEV
// de la CISA (toutes gravités). Exécutée AU BUILD uniquement (go generate) :
// le binaire Arpent n'accède jamais à ces services.
//
//	go run ./tools/cvegen -o internal/cve/data.json   (NVD_API_KEY facultative)
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/maxb1906/arpent/internal/cve"
)

const (
	nvdURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	kevURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

type nvdPage struct {
	Total int `json:"totalResults"`
	Vulns []struct {
		CVE struct {
			ID      string `json:"id"`
			Metrics struct {
				V31 []struct {
					Data struct {
						Score float64 `json:"baseScore"`
					} `json:"cvssData"`
				} `json:"cvssMetricV31"`
			} `json:"metrics"`
			Configurations []struct {
				Nodes []struct {
					Match []struct {
						Vulnerable     bool   `json:"vulnerable"`
						Criteria       string `json:"criteria"`
						StartIncluding string `json:"versionStartIncluding"`
						StartExcluding string `json:"versionStartExcluding"`
						EndIncluding   string `json:"versionEndIncluding"`
						EndExcluding   string `json:"versionEndExcluding"`
					} `json:"cpeMatch"`
				} `json:"nodes"`
			} `json:"configurations"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

func get(c *http.Client, u string, v any) error {
	for try := 0; try < 6; try++ {
		req, _ := http.NewRequest("GET", u, nil)
		if k := os.Getenv("NVD_API_KEY"); k != "" && strings.HasPrefix(u, nvdURL) {
			req.Header.Set("apiKey", k)
		}
		resp, err := c.Do(req)
		if err == nil && resp.StatusCode == 200 {
			err = json.NewDecoder(resp.Body).Decode(v)
			_ = resp.Body.Close()
			return err
		}
		if resp != nil {
			_ = resp.Body.Close()
		}
		time.Sleep(time.Duration(10*(try+1)) * time.Second)
	}
	return fmt.Errorf("%s : échec", u)
}

func main() {
	out := flag.String("o", "internal/cve/data.json", "fichier de sortie")
	flag.Parse()
	c := &http.Client{Timeout: 90 * time.Second}
	var kev struct {
		Vulnerabilities []struct {
			CVE string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := get(c, kevURL, &kev); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	inKEV := map[string]bool{}
	for _, v := range kev.Vulnerabilities {
		inKEV[v.CVE] = true
	}
	tracked := map[string]bool{}
	for _, p := range cve.Products {
		for _, x := range p.CPEs {
			tracked[x] = true
		}
	}
	byID := map[string]*cve.Entry{}
	keys := make([]string, 0, len(tracked))
	for k := range tracked {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		for start := 0; ; {
			q := url.Values{"virtualMatchString": {"cpe:2.3:a:" + key}, "startIndex": {fmt.Sprint(start)}, "resultsPerPage": {"2000"}}
			var page nvdPage
			time.Sleep(7 * time.Second)
			if err := get(c, nvdURL+"?"+q.Encode(), &page); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			for _, v := range page.Vulns {
				score := 0.0
				if m := v.CVE.Metrics.V31; len(m) > 0 {
					score = m[0].Data.Score
				}
				if score < 9 && !inKEV[v.CVE.ID] {
					continue
				}
				e := byID[v.CVE.ID]
				if e == nil {
					e = &cve.Entry{CVE: v.CVE.ID, CVSS: score, KEV: inKEV[v.CVE.ID]}
				}
				for _, cfg := range v.CVE.Configurations {
					for _, n := range cfg.Nodes {
						for _, m := range n.Match {
							f := strings.Split(m.Criteria, ":")
							if !m.Vulnerable || len(f) < 6 || f[3]+":"+f[4] != key {
								continue
							}
							r := cve.Range{CPE: key, StartIncluding: m.StartIncluding, StartExcluding: m.StartExcluding, EndIncluding: m.EndIncluding, EndExcluding: m.EndExcluding}
							if f[5] != "*" && f[5] != "-" {
								r.Version = f[5]
								if len(f) > 6 && f[6] != "*" && f[6] != "-" {
									r.Version += f[6] // OpenSSH : 8.9 + p1
								}
							}
							e.Ranges = append(e.Ranges, r)
						}
					}
				}
				if len(e.Ranges) > 0 {
					byID[v.CVE.ID] = e
				}
			}
			fmt.Fprintf(os.Stderr, "%s : %d/%d\n", key, start+len(page.Vulns), page.Total)
			start += len(page.Vulns)
			if len(page.Vulns) == 0 || start >= page.Total {
				break
			}
		}
	}
	entries := make([]cve.Entry, 0, len(byID))
	for _, e := range byID {
		entries = append(entries, *e)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].CVE < entries[j].CVE })
	d := map[string]any{"generated_at": time.Now().UTC().Format("2006-01-02"),
		"source": "NVD API 2.0 (CVSS v3 >= 9) + CISA KEV", "entries": entries}
	b, _ := json.MarshalIndent(d, "", " ")
	if err := os.WriteFile(*out, append(b, '\n'), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("écrit", *out, len(entries), "vulnérabilités")
}
