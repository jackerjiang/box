package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Regression (mcp27): diagnose_domain used to literal-match only
// DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD/MATCH and claim RULE-SET
// internals could not be reproduced, so on device it reported only
// MATCH while match_rule (same domain) locally evaluated the mrs
// RULE-SET and gave a definite hit. diagnose_domain now reuses
// match_rule's evaluation; both must agree field for field.
func TestDiagnoseDomainConsistentWithMatchRuleMrs(t *testing.T) {
	srv, cfgDir := setupRuleSetServer(t)
	data := mrsFixture(t, "domain.mrs")
	if err := os.MkdirAll(filepath.Join(cfgDir, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "rules", "mrs-domain.mrs"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.yaml")
	cfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfgText := strings.Replace(string(cfg), "rules:\n  - MATCH,DIRECT\n", "", 1) + `  mrs-domain-set:
    type: http
    behavior: domain
    format: mrs
    path: ./rules/mrs-domain.mrs
rules:
  - MATCH,DIRECT
`
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o644); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/rules", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"rules":[
			{"type":"RuleSet","payload":"mrs-domain-set","proxy":"国外代理"},
			{"type":"Match","payload":"","proxy":"漏网之鱼"}
		]}`)
	})
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"proxies":{"国外代理":{"name":"国外代理","type":"Selector","now":"节点A","all":["节点A"]},"节点A":{"name":"节点A","type":"Shadowsocks","alive":true,"history":[{"delay":42}]}}}`)
	})
	mux.HandleFunc("/connections", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"downloadTotal":0,"uploadTotal":0,"connections":[
			{"id":"1","upload":10,"download":20,"start":"2026-12-29T12:00:00Z",
			 "chains":["节点A","国外代理"],"rule":"RuleSet",
			 "metadata":{"network":"tcp","type":"Tun","host":"www.suffix.example.org","destinationIP":"93.184.216.34","sourceIP":"172.18.0.1"}}
		]}`)
	})
	mux.HandleFunc("/dns/query", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"Status":0,"Answer":[{"name":"www.suffix.example.org","type":1,"TTL":60,"data":"93.184.216.34"}]}`)
	})
	controller := httptest.NewServer(mux)
	t.Cleanup(controller.Close)
	srv.paths.ControllerURL = controller.URL

	parse := func(name, args string) map[string]any {
		t.Helper()
		var out map[string]any
		if err := json.Unmarshal([]byte(toolText(toolCall(t, srv, name, args))), &out); err != nil {
			t.Fatalf("%s output not JSON: %v", name, err)
		}
		return out
	}
	args := `{"domain":"www.suffix.example.org"}`
	match := parse("match_rule", args)
	diag := parse("diagnose_domain", args)

	// The mrs RULE-SET hit itself: definite, not the MATCH fallback.
	matched, _ := diag["matched"].(map[string]any)
	if matched["type"] != "RuleSet" || matched["payload"] != "mrs-domain-set" || matched["proxy"] != "国外代理" {
		t.Errorf("diagnose_domain matched = %v, want RuleSet mrs-domain-set -> 国外代理", matched)
	}
	if diag["definite"] != true {
		t.Errorf("diagnose_domain definite = %v, want true", diag["definite"])
	}
	// Field-for-field agreement with match_rule.
	for _, k := range []string{
		"input", "assumptions", "total_rules", "matched",
		"matched_detail", "definite", "definite_note",
		"skipped_unevaluable_count", "skipped_unevaluable",
		"policy_chain",
	} {
		if !reflect.DeepEqual(diag[k], match[k]) {
			t.Errorf("diagnose_domain[%q] = %v, match_rule = %v", k, diag[k], match[k])
		}
	}
	if !reflect.DeepEqual(diag["match_rule"], match) {
		t.Errorf("diagnose_domain.match_rule != match_rule output:\n%v\n%v", diag["match_rule"], match)
	}
	// assume_defaults + DNS auto-resolve are in assumptions.
	assumptions := fmt.Sprint(diag["assumptions"])
	for _, want := range []string{"port=443", "network=tcp", "93.184.216.34"} {
		if !strings.Contains(assumptions, want) {
			t.Errorf("diagnose_domain assumptions missing %q: %s", want, assumptions)
		}
	}
	// Original diagnose sections retained.
	if conns, _ := diag["active_connections"].([]any); len(conns) != 1 {
		t.Errorf("diagnose_domain active_connections = %v, want 1 entry", diag["active_connections"])
	}
	if now, _ := diag["policy_groups_now"].(map[string]any); now["国外代理"] != "节点A" {
		t.Errorf("diagnose_domain policy_groups_now = %v", diag["policy_groups_now"])
	}
	if _, ok := diag["possible_rule_matches"]; ok {
		t.Errorf("diagnose_domain should no longer emit possible_rule_matches")
	}
	if note, _ := diag["note"].(string); strings.Contains(note, "无法通过 controller API 复现") {
		t.Errorf("diagnose_domain note still claims RULE-SET cannot be reproduced: %s", note)
	}

	// assume_defaults=false passes through identically too.
	args = `{"domain":"www.suffix.example.org","assume_defaults":false}`
	match = parse("match_rule", args)
	diag = parse("diagnose_domain", args)
	if !reflect.DeepEqual(diag["matched"], match["matched"]) ||
		!reflect.DeepEqual(diag["assumptions"], match["assumptions"]) ||
		diag["definite"] != match["definite"] {
		t.Errorf("assume_defaults=false mismatch: diag=%v match=%v", diag["matched"], match["matched"])
	}
}
