package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/maxb1906/socle/v2/suite"

	"github.com/maxb1906/arpent/internal/audit"
	"github.com/maxb1906/arpent/internal/engine"
	"github.com/maxb1906/arpent/internal/i18n"
	"github.com/maxb1906/arpent/internal/portscan"
	"github.com/maxb1906/arpent/internal/report"
	"github.com/maxb1906/arpent/internal/store"
)

// suiteTool implémente « arpent suite » : le contrat de la console Géomètre
// (contrat v2, github.com/maxb1906/socle/v2/suite). Aucune interface ni question : la
// confirmation d'autorisation est donnée par l'écran de confirmation de la
// console (référence d'intervention), consignée dans l'audit du site.
type suiteTool struct{ bundle *i18n.Bundle }

// both traduit une clé en français, néerlandais et anglais (textes
// pré-rendus du contrat v2).
func (t suiteTool) both(key string, pairs ...string) suite.Text {
	return suite.T3(t.bundle.Translator("fr").T(key, pairs...), t.bundle.Translator("nl").T(key, pairs...), t.bundle.Translator("en").T(key, pairs...))
}

func (t suiteTool) Manifest() suite.Manifest {
	return suite.Manifest{
		Tool: "arpent", Version: version, Domain: "reseau", Scope: suite.ScopeNetwork,
		Profiles: []suite.Profile{{
			ID:        "rapide",
			Label:     t.both("suite.label"),
			Admin:     suite.AdminNo,
			Remote:    true,
			DurationS: 300,
			// range : plages (vide : sous-réseau de la machine) ; ports : quick | standard ;
			// site : base de site dans le dossier de données (historique, comparaison).
			Params:    map[string]any{"range": "", "ports": "quick", "site": "geometre", "technician": "", "udp": true},
			Footprint: t.both("suite.footprint"),
		}},
		Outputs: []string{"html", "json", "csv"},
	}
}

func suiteSeverity(level string) suite.Severity {
	switch level {
	case "critical":
		return suite.SevCritical
	case "warning":
		return suite.SevMedium
	}
	return suite.SevInfo
}

func (t suiteTool) Run(ctx context.Context, req *suite.Request, em *suite.Emitter) (*suite.Result, error) {
	e := &env{ctx: ctx, bundle: t.bundle, stdin: os.Stdin, stdout: io.Discard, stderr: os.Stderr, data: req.Data}
	e.tr = t.bundle.Translator(req.Lang)
	rng := req.Param("range", "")
	targets, err := targetsOrDefault(rng)
	if err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("no subnet to scan (range empty and no suitable interface)")
	}
	profile, err := portscan.ParseProfile(req.Param("ports", "quick"))
	if err != nil {
		return nil, err
	}
	if profile == portscan.Full {
		return nil, fmt.Errorf("the full port profile is not allowed in suite mode")
	}
	tech := req.Param("technician", "")
	if tech == "" {
		tech = e.config().Technician
	}
	s, err := store.CreateSite(req.Data, req.Param("site", "geometre"))
	if err != nil {
		return nil, err
	}
	defer s.Close()
	meta := store.AuditMeta{Technician: tech, Ranges: rangeLabel(rng, targets), Profile: string(profile), Targets: len(targets),
		AuthorizedAt: time.Now(), AuthorizedBy: firstNonEmpty(tech, "geometre")}
	id, err := engine.Begin(s, meta)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	phases := map[string]int{"discovery": 0, "enrich": 1, "passive": 1, "ports": 2, "probes": 3, "save": 4}
	cur := ""
	opt := audit.Options{Targets: targets, Profile: profile, NoUDP: !req.ParamBool("udp", true),
		Progress: func(phase string, done, total int) {
			mu.Lock()
			defer mu.Unlock()
			if phase != cur {
				cur = phase
				em.Phase(phase, t.both("phase."+phase))
			}
			if total > 0 {
				em.Progress((phases[phase]*100 + 100*done/total) * 90 / 500)
			}
		}}
	em.Info(fmt.Sprintf("%d address(es), profile %s", len(targets), profile))
	res, err := engine.Run(ctx, s, id, opt)
	if err != nil && ctx.Err() == nil {
		return nil, err
	}
	if res == nil {
		return &suite.Result{Summary: t.both("suite.interrupted")}, nil
	}
	d, err := report.Build(s, id, "Arpent "+version)
	if err != nil {
		return nil, err
	}
	applyIssuer(e, d)
	d.Kind = report.KindFull
	tr := t.bundle.Translator(req.ReportLang)
	base := "arpent-" + s.Slug + "-" + res.Started.Local().Format("20060102-1504")
	for _, f := range []string{"html", "json", "csv"} {
		if err := report.WriteFile(filepath.Join(req.Out, base+"."+f), f, d, tr); err != nil {
			return nil, err
		}
	}
	out := &suite.Result{}
	fs, err := s.Findings(id)
	if err != nil {
		return nil, err
	}
	fr, nl, en := t.bundle.Translator("fr"), t.bundle.Translator("nl"), t.bundle.Translator("en")
	text := func(tr *i18n.Translator, f store.Finding, part string) string {
		pairs := make([]string, 0, 2*len(f.Params))
		for k, v := range f.Params {
			pairs = append(pairs, k, v)
		}
		return tr.T("rule."+f.Rule+"."+part, pairs...)
	}
	for _, f := range fs {
		where := f.IP
		if f.Port != 0 {
			where += fmt.Sprintf(" %d/%s", f.Port, f.Proto)
		}
		sf := suite.Finding{ID: fmt.Sprintf("ARP-%s-%d", strings.ToUpper(strings.ReplaceAll(f.Rule, "_", "-")), f.ID), Severity: suiteSeverity(f.Level),
			TitleKey: "rule." + f.Rule + ".title", Params: f.Params,
			Title: suite.T3(where+" — "+text(fr, f, "title"), where+" — "+text(nl, f, "title"), where+" — "+text(en, f, "title")),
			Hint:  suite.T3(text(fr, f, "fix"), text(nl, f, "fix"), text(en, f, "fix")), Ref: base + ".html"}
		out.Counts.Add(sf.Severity)
		out.Findings = append(out.Findings, sf)
		em.Finding(sf)
	}
	c := store.FindingCounts(fs)
	open := 0
	for _, h := range res.Hosts {
		open += len(h.Ports)
	}
	out.Summary = t.both("suite.summary", "ranges", meta.Ranges, "devices", fmt.Sprint(len(res.Hosts)), "open", fmt.Sprint(open),
		"critical", fmt.Sprint(c["critical"]), "warning", fmt.Sprint(c["warning"]), "info", fmt.Sprint(c["info"]))
	return out, nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
