package main

import (
	"testing"

	"github.com/maxb1906/socle/v2/suite/conformance"
)

// TestSuiteConformance vérifie « arpent suite » avec le kit de la suite, sur
// 127.0.0.1 uniquement (jamais le réseau de la machine de développement).
func TestSuiteConformance(t *testing.T) {
	if testing.Short() {
		t.Skip("compile l'exe")
	}
	exe := conformance.Build(t, ".", "")
	r := conformance.Test(t, conformance.Options{Command: []string{exe}, Tool: "arpent",
		Params: map[string]any{"range": "127.0.0.1", "udp": false, "site": "CI"}})
	if len(r.Results) != 1 || len(r.Results[0].Artifacts) != 3 {
		t.Fatalf("résultat : %+v", r.Results)
	}
}
