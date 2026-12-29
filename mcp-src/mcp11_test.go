package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Regression (mcp11): mihomo controller /rules reports API-form rule
// types (DomainSuffix, RuleSet, IPCIDR, DstPort, Match, ...), not
// config forms (DOMAIN-SUFFIX, RULE-SET, ...). Device testing mcp10
// showed match_rule skipping all 34 RULE-SET rules as unevaluable
// because eval only recognized config forms and mocks used config
// forms too. These tests use the real API forms end to end.
func TestNormalizeRuleType(t *testing.T) {
	for in, want := range map[string]string{
		"Domain": "DOMAIN", "DomainSuffix": "DOMAIN-SUFFIX",
		"DomainKeyword": "DOMAIN-KEYWORD", "DomainRegex": "DOMAIN-REGEX",
		"DomainWildcard": "DOMAIN-WILDCARD", "GeoSite": "GEOSITE",
		"GeoIP": "GEOIP", "SrcGeoIP": "SRC-GEOIP",
		"IPASN": "IP-ASN", "SrcIPASN": "SRC-IP-ASN",
		"IPCIDR": "IP-CIDR", "SrcIPCIDR": "SRC-IP-CIDR",
		"IPSuffix": "IP-SUFFIX", "SrcIPSuffix": "SRC-IP-SUFFIX",
		"SrcPort": "SRC-PORT", "DstPort": "DST-PORT",
		"InPort": "IN-PORT", "DSCP": "DSCP", "InUser": "IN-USER",
		"InName": "IN-NAME", "InType": "IN-TYPE",
		"ProcessName": "PROCESS-NAME", "ProcessPath": "PROCESS-PATH",
		"ProcessNameRegex":    "PROCESS-NAME-REGEX",
		"ProcessPathWildcard": "PROCESS-PATH-WILDCARD",
		"RematchName":         "REMATCH-NAME",
		"RuleSet":             "RULE-SET", "Network": "NETWORK",
		"Uid": "UID", "SubRules": "SUB-RULE", "Match": "MATCH",
		"AND": "AND", "OR": "OR", "NOT": "NOT",
		// Config forms and sing-box snake_case keep working.
		"DOMAIN-SUFFIX": "DOMAIN-SUFFIX", "RULE-SET": "RULE-SET",
		"domain_suffix": "DOMAIN-SUFFIX", "ip_cidr": "IP-CIDR",
		"rule_set": "RULE-SET", "final": "MATCH",
	} {
		if got := normalizeRuleType(in); got != want {
			t.Errorf("normalizeRuleType(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMatchRuleAPIFormTypes(t *testing.T) {
	srv, cfgDir := setupRuleSetServer(t)
	// Real mrs cache file for the mrs-domain-set provider.
	data, err := mrsFixture(t, "domain.mrs"), error(nil)
	if err != nil {
		t.Fatal(err)
	}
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
	// Mock controller with API-form types exactly as mihomo /rules
	// returns them on device.
	mux := http.NewServeMux()
	mux.HandleFunc("/rules", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"rules":[
			{"type":"Domain","payload":"exact.example.com","proxy":"DIRECT"},
			{"type":"RuleSet","payload":"mrs-domain-set","proxy":"国外代理"},
			{"type":"DomainSuffix","payload":"example.com","proxy":"国外代理"},
			{"type":"IPCIDR","payload":"10.0.0.0/8","proxy":"DIRECT"},
			{"type":"DstPort","payload":"443","proxy":"国外代理"},
			{"type":"ProcessName","payload":"com.tencent.mm","proxy":"DIRECT"},
			{"type":"GeoIP","payload":"CN","proxy":"DIRECT"},
			{"type":"Match","payload":"","proxy":"漏网之鱼"}
		]}`)
	})
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"proxies":{"国外代理":{"name":"国外代理","type":"Selector","now":"节点A","all":["节点A"]},"节点A":{"name":"节点A","type":"Shadowsocks","alive":true,"history":[{"delay":42}]}}}`)
	})
	controller := httptest.NewServer(mux)
	t.Cleanup(controller.Close)
	srv.paths.ControllerURL = controller.URL

	// mrs RULE-SET hit via API-form RuleSet, nothing skipped before.
	result := toolCall(t, srv, "match_rule", `{"domain":"www.suffix.example.org"}`)
	text := toolText(result)
	for _, want := range []string{`"definite": true`, `"type": "RuleSet"`, "mrs-domain-set", `"skipped_unevaluable_count": 0`} {
		if !strings.Contains(text, want) {
			t.Errorf("match_rule mrs hit missing %q: %s", want, text)
		}
	}
	// DomainSuffix API form.
	result = toolCall(t, srv, "match_rule", `{"domain":"www.example.com"}`)
	text = toolText(result)
	if !strings.Contains(text, `"type": "DomainSuffix"`) || !strings.Contains(text, `"definite": true`) {
		t.Errorf("match_rule DomainSuffix: %s", text)
	}
	// IPCIDR / DstPort / ProcessName API forms.
	for args, want := range map[string]string{
		`{"ip":"10.1.2.3"}`:                     `"type": "IPCIDR"`,
		`{"domain":"unrelated.org","port":443}`: `"type": "DstPort"`,
		// mcp12: port defaults to 443, so pin a non-443 port to reach ProcessName.
		`{"domain":"unrelated.org","port":8443,"process":"com.tencent.mm"}`: `"type": "ProcessName"`,
	} {
		text = toolText(toolCall(t, srv, "match_rule", args))
		if !strings.Contains(text, want) {
			t.Errorf("match_rule %s missing %q: %s", args, want, text)
		}
	}
	// GeoIP still unevaluable, Match fallback, definite=false.
	text = toolText(toolCall(t, srv, "match_rule", `{"domain":"unrelated.org","ip":"8.8.8.8","port":22,"process":"other"}`))
	if !strings.Contains(text, `"type": "Match"`) || !strings.Contains(text, `"definite": false`) {
		t.Errorf("match_rule Match fallback: %s", text)
	}
	// get_rules keeps API type as-is (no output break).
	text = toolText(toolCall(t, srv, "get_rules", `{}`))
	if !strings.Contains(text, `"type": "RuleSet"`) {
		t.Errorf("get_rules should keep API type: %s", text)
	}
	// diagnose_domain reuses match_rule evaluation (mcp27).
	text = toolText(toolCall(t, srv, "diagnose_domain", `{"domain":"www.example.com"}`))
	if !strings.Contains(text, "DomainSuffix") || !strings.Contains(text, `"definite": true`) {
		t.Errorf("diagnose_domain should match DomainSuffix definitely: %s", text)
	}
}

// Provider relative paths (./rules/*.mrs, as on Jiang's device)
// resolve against the config directory, which is also the core
// home dir (box.service -d/-D ${box_dir}/${bin_name}).
func TestProviderPathRelativeToConfigDir(t *testing.T) {
	srv, cfgDir := setupRuleSetServer(t)
	st, err := srv.settings()
	if err != nil {
		t.Fatal(err)
	}
	resolver := srv.newRuleSetResolver(st)
	got, err := resolver.resolveProviderPath(&ruleProviderDef{name: "x", path: "./rules/x.mrs"})
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(cfgDir, "rules", "x.mrs"); got != want {
		t.Errorf("resolveProviderPath = %s, want %s", got, want)
	}
	got, err = resolver.resolveProviderPath(&ruleProviderDef{name: "cn"})
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(cfgDir, "rules", "cn"); got != want {
		t.Errorf("default provider path = %s, want %s", got, want)
	}
}
