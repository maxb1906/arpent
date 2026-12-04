package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/maxb1906/arpent/internal/drawio"
	"github.com/maxb1906/arpent/internal/topo"
)

// maxSwitches borne le nombre d'équipements interrogés en une fois.
const maxSwitches = 32

// cmdTopo : inventaire SNMP v2c (lecture seule) des switches désignés,
// voisins LLDP/CDP, schéma .drawio (avec les appareils du dernier audit
// d'un site si --site est donné). La communauté n'est jamais écrite.
func cmdTopo(e *env, args []string) int {
	fs := e.newFlags("topo")
	sw := fs.String("switch", "", "")
	community := fs.String("community", "", "")
	macs := fs.Bool("macs", false, "")
	site := fs.String("site", "", "")
	out := fs.String("drawio", "", "")
	jsonOut := fs.String("json", "", "")
	if code, ok := e.parse(fs, args); !ok {
		return code
	}
	var ips []string
	for _, s := range strings.Split(*sw, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		if _, err := netip.ParseAddr(s); err != nil {
			fmt.Fprintln(e.stderr, e.T("cli.error", "error", err.Error()))
			return 7
		}
		ips = append(ips, s)
	}
	if *community == "" {
		*community = os.Getenv("ARPENT_SNMP_COMMUNITY")
	}
	if (len(ips) == 0 && *site == "") || len(ips) > maxSwitches || (len(ips) > 0 && *community == "") {
		e.commandHelp(fs, e.stderr)
		return 7
	}
	var switches []*topo.Switch
	failed := 0
	for _, ip := range ips {
		s, err := topo.Collect(e.ctx, ip, *community, topo.Options{MACs: *macs})
		if err != nil {
			if e.ctx.Err() != nil {
				return 4
			}
			failed++
			fmt.Fprintln(e.stderr, e.T("topo.no_answer", "ip", ip))
			continue
		}
		switches = append(switches, s)
	}
	tw := tabwriter.NewWriter(e.stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, e.T("col.switch")+"\t"+e.T("col.local_port")+"\t"+e.T("col.neighbor")+"\t"+e.T("col.remote_port")+"\t"+e.T("col.ip"))
	for _, s := range switches {
		for _, n := range s.Neighbors {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", dash(s.Sys.Name)+" ("+s.IP+")", n.LocalPort, dash(n.RemoteName)+" ["+strings.ToUpper(n.Protocol)+"]", dash(n.RemotePort), dash(n.RemoteIP))
		}
	}
	tw.Flush()
	for _, s := range switches {
		fmt.Fprintln(e.stdout, e.T("topo.summary", "name", dash(s.Sys.Name), "ip", s.IP, "interfaces", fmt.Sprint(len(s.Interfaces)), "neighbors", fmt.Sprint(len(s.Neighbors)), "macs", fmt.Sprint(len(s.MACs))))
		if len(s.Gaps) > 0 {
			fmt.Fprintln(e.stdout, "  "+e.T("topo.gaps", "tables", strings.Join(s.Gaps, ", ")))
		}
	}
	var hosts []topo.Host
	title := "Arpent"
	if *site != "" {
		st, err := e.openSite(*site)
		if err != nil {
			return e.fail(err)
		}
		defer st.Close()
		title = st.Slug
		if info, err := st.Info(); err == nil && info.Name != "" {
			title = info.Name
		}
		if id, err := st.LatestAudit(); err == nil && id > 0 {
			obs, err := st.Observations(id)
			if err != nil {
				return e.fail(err)
			}
			for _, o := range obs {
				hosts = append(hosts, topo.Host{IP: o.IP, MAC: o.MAC, Name: o.DisplayName(), Type: o.DeviceType, IPv6: o.Extra.IPv6})
			}
		}
	}
	if *jsonOut != "" {
		b, _ := json.MarshalIndent(switches, "", " ")
		if err := os.WriteFile(*jsonOut, b, 0o644); err != nil {
			return e.fail(err)
		}
		fmt.Fprintln(e.stdout, e.T("topo.written", "path", *jsonOut))
	}
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			return e.fail(err)
		}
		err = drawio.Write(f, topo.Graph(title, switches, hosts))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return e.fail(err)
		}
		fmt.Fprintln(e.stdout, e.T("topo.written", "path", *out))
	}
	if failed > 0 && len(switches) == 0 && len(ips) > 0 {
		return 3
	}
	return 0
}
