package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// --- maintenance tools ---

func appendSettings(t *testing.T, srv *Server, extra string) {
	t.Helper()
	path := filepath.Join(srv.paths.BoxDir, "settings.ini")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, []byte(extra)...), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestMaintenanceTools(t *testing.T) {
	srv, _ := setupTestServer(t, true)
	appendSettings(t, srv, "update_subscription=\"true\"\nupdate_geo=\"true\"\nauto_modify_config=\"true\"\nbypass_cn_ip=\"true\"\n")
	var calls []string
	srv.runner = func(_ context.Context, path string, args ...string) (string, error) {
		calls = append(calls, filepath.Base(path)+" "+strings.Join(args, " "))
		return "\x1b[1;34m2026-12-29 [Info]: 开始下载: https://sub.example.com/secretpath?token=LEAK123456\x1b[0m\n更新完成", nil
	}
	for _, tc := range []struct{ tool, wantCall string }{
		{"update_subscription", "box.tool subs"},
		{"update_geo", "box.tool geox"},
		{"update_cnip", "box.tool upcnip"},
	} {
		result := toolCall(t, srv, tc.tool, `{}`)
		text := toolText(result)
		if result["isError"] == true {
			t.Fatalf("%s errored: %s", tc.tool, text)
		}
		if strings.Contains(text, "LEAK123456") || strings.Contains(text, "secretpath") {
			t.Fatalf("%s leaked subscription URL: %s", tc.tool, text)
		}
		if !strings.Contains(text, "https://sub.example.com/***") {
			t.Fatalf("%s output not masked to scheme://host: %s", tc.tool, text)
		}
	}
	if strings.Join(calls, ";") != "box.tool subs;box.tool geox;box.tool upcnip" {
		t.Fatalf("runner calls = %v", calls)
	}
}

func TestMaintenancePrechecksAndFailureMarkers(t *testing.T) {
	srv, _ := setupTestServer(t, true)
	called := false
	srv.runner = func(_ context.Context, path string, args ...string) (string, error) {
		called = true
		return "", nil
	}
	// update_subscription/update_geo absent (=false): refuse, no exec.
	for _, tool := range []string{"update_subscription", "update_geo"} {
		result := toolCall(t, srv, tool, `{}`)
		if result["isError"] != true || !strings.Contains(toolText(result), "未执行任何命令") {
			t.Fatalf("%s should refuse when disabled: %s", tool, toolText(result))
		}
	}
	if called {
		t.Fatal("runner must not be called when precheck refuses")
	}
	// geox exit 0 but failure marker in output (reload masking).
	appendSettings(t, srv, "update_geo=\"true\"\n")
	srv.runner = func(_ context.Context, path string, args ...string) (string, error) {
		return "[Error]: 使用 curl 下载失败 (退出码: 7)\n[Info]: mihomo 配置重载成功", nil
	}
	result := toolCall(t, srv, "update_geo", `{}`)
	if result["isError"] != true || !strings.Contains(toolText(result), "失败标记") {
		t.Fatalf("update_geo should surface masked failure: %s", toolText(result))
	}
	// Non-zero exit surfaces tail.
	srv.runner = func(_ context.Context, path string, args ...string) (string, error) {
		return "boom https://x.example.com/abc?token=LEAK999", fmt.Errorf("command failed: exit status 1")
	}
	result = toolCall(t, srv, "update_cnip", `{}`)
	text := toolText(result)
	if result["isError"] != true || strings.Contains(text, "LEAK999") {
		t.Fatalf("update_cnip failure handling wrong: %s", text)
	}
}

func TestMaintenanceWriteGate(t *testing.T) {
	srv, _ := setupTestServer(t, false)
	called := false
	srv.runner = func(_ context.Context, path string, args ...string) (string, error) {
		called = true
		return "", nil
	}
	for _, tool := range []string{"update_subscription", "update_geo", "update_cnip"} {
		result := toolCall(t, srv, tool, `{}`)
		if result["isError"] != true {
			t.Fatalf("%s should be write-gated: %s", tool, toolText(result))
		}
	}
	if called {
		t.Fatal("write-gated maintenance tools must not execute")
	}
	// config_write=false keeps operational maintenance tools usable.
	srv2, _ := setupTestServer(t, true)
	appendSettings(t, srv2, "update_geo=\"true\"\n")
	srv2.cfg.AllowConfigWrite = false
	srv2.runner = func(_ context.Context, path string, args ...string) (string, error) {
		return "ok", nil
	}
	if result := toolCall(t, srv2, "update_geo", `{}`); result["isError"] == true {
		t.Fatalf("update_geo should work with config_write=false: %s", toolText(result))
	}
}

// --- RULE-SET / logic evaluation ---

func setupRuleSetServer(t *testing.T) (*Server, string) {
	t.Helper()
	srv, _ := setupTestServer(t, false)
	cfgDir := filepath.Join(srv.paths.BoxDir, "mihomo")
	rulesDir := filepath.Join(cfgDir, "ruleset")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"classical.yaml": "payload:\n  - DOMAIN-SUFFIX,classical.example.com\n  - IP-CIDR,10.0.0.0/8,no-resolve\n  - GEOIP,CN\n",
		"domain.txt":     "# comment\n+.domain.example.com\nexact.example.org\n*.wild.example.net\n.subonly.example.io\n",
		"ipcidr.yaml":    "payload:\n  - 192.168.0.0/16\n  - 2001:db8::/32\n",
		"binary.mrs":     "MRS\x01binary",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(rulesDir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := `mixed-port: 1080
rule-providers:
  classical-set:
    type: http
    behavior: classical
    format: yaml
    path: ./ruleset/classical.yaml
    url: "https://example.com/classical.yaml?token=LEAK"
  domain-set:
    type: file
    behavior: domain
    format: text
    path: ./ruleset/domain.txt
  ipcidr-set:
    type: http
    behavior: ipcidr
    format: yaml
    path: ./ruleset/ipcidr.yaml
  mrs-set:
    type: http
    behavior: domain
    format: mrs
    path: ./ruleset/binary.mrs
  missing-set:
    type: http
    behavior: domain
    format: text
    path: ./ruleset/nope.txt
  escape-set:
    type: file
    behavior: domain
    format: text
    path: ../../etc/passwd
  inline-set:
    type: inline
    behavior: classical
    payload:
      - DOMAIN,inline.example.com
rules:
  - MATCH,DIRECT
`
	if err := os.WriteFile(filepath.Join(cfgDir, "config.yaml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	return srv, cfgDir
}

func TestRuleSetEvaluation(t *testing.T) {
	srv, _ := setupRuleSetServer(t)
	st, err := srv.settings()
	if err != nil {
		t.Fatal(err)
	}
	resolver := srv.newRuleSetResolver(st)
	cases := []struct {
		name string
		in   matchInput
		want string
	}{
		{"classical-set", matchInput{domain: "www.classical.example.com"}, "match"},
		{"classical-set", matchInput{ip: net.ParseIP("10.1.2.3")}, "match"},
		// GEOIP entry inside classical set: unevaluable, not nomatch.
		{"classical-set", matchInput{domain: "other.org", ip: net.ParseIP("8.8.8.8")}, "unevaluable"},
		{"domain-set", matchInput{domain: "a.domain.example.com"}, "match"},
		{"domain-set", matchInput{domain: "domain.example.com"}, "match"},
		{"domain-set", matchInput{domain: "exact.example.org"}, "match"},
		{"domain-set", matchInput{domain: "sub.exact.example.org"}, "nomatch"},
		{"domain-set", matchInput{domain: "a.wild.example.net"}, "match"},
		{"domain-set", matchInput{domain: "a.b.wild.example.net"}, "nomatch"},
		{"domain-set", matchInput{domain: "x.subonly.example.io"}, "match"},
		{"domain-set", matchInput{domain: "subonly.example.io"}, "nomatch"},
		{"ipcidr-set", matchInput{ip: net.ParseIP("192.168.1.1")}, "match"},
		{"ipcidr-set", matchInput{ip: net.ParseIP("8.8.8.8")}, "nomatch"},
		{"ipcidr-set", matchInput{domain: "a.com"}, "unevaluable"},
		{"mrs-set", matchInput{domain: "a.com"}, "unevaluable"},
		{"missing-set", matchInput{domain: "a.com"}, "unevaluable"},
		{"escape-set", matchInput{domain: "a.com"}, "unevaluable"},
		{"inline-set", matchInput{domain: "inline.example.com"}, "match"},
		{"not-configured", matchInput{domain: "a.com"}, "unevaluable"},
	}
	for _, tc := range cases {
		got, reason := resolver.evalRuleSet(tc.name, tc.in, 0)
		if got != tc.want {
			t.Errorf("evalRuleSet(%s, %+v) = %s (%s), want %s", tc.name, tc.in, got, reason, tc.want)
		}
		if tc.name == "escape-set" && !strings.Contains(reason, "不在 box 目录") {
			t.Errorf("escape-set reason should mention box dir confinement: %s", reason)
		}
		if tc.name == "mrs-set" && !strings.Contains(reason, "mrs") {
			t.Errorf("mrs-set reason should mention format=mrs: %s", reason)
		}
	}
}

func TestLogicRuleEvaluation(t *testing.T) {
	srv, _ := setupRuleSetServer(t)
	st, _ := srv.settings()
	resolver := srv.newRuleSetResolver(st)
	cases := []struct {
		rule ruleEntry
		in   matchInput
		want string
	}{
		{ruleEntry{"AND", "((DOMAIN-SUFFIX,example.com),(DST-PORT,443))", "P"},
			matchInput{domain: "www.example.com", port: 443}, "match"},
		{ruleEntry{"AND", "((DOMAIN-SUFFIX,example.com),(DST-PORT,443))", "P"},
			matchInput{domain: "www.example.com", port: 80}, "nomatch"},
		// AND with a false sub-rule is false even if another is unevaluable.
		{ruleEntry{"AND", "((DOMAIN,other.com),(GEOIP,CN))", "P"},
			matchInput{domain: "www.example.com"}, "nomatch"},
		{ruleEntry{"AND", "((DOMAIN,www.example.com),(GEOIP,CN))", "P"},
			matchInput{domain: "www.example.com"}, "unevaluable"},
		// OR with a true sub-rule is true even if another is unevaluable.
		{ruleEntry{"OR", "((DOMAIN,www.example.com),(GEOIP,CN))", "P"},
			matchInput{domain: "www.example.com"}, "match"},
		{ruleEntry{"OR", "((DOMAIN,other.com),(GEOIP,CN))", "P"},
			matchInput{domain: "www.example.com"}, "unevaluable"},
		{ruleEntry{"NOT", "((DOMAIN-SUFFIX,example.com))", "P"},
			matchInput{domain: "other.org"}, "match"},
		{ruleEntry{"NOT", "((GEOIP,CN))", "P"},
			matchInput{domain: "other.org"}, "unevaluable"},
		// Nested logic.
		{ruleEntry{"AND", "((OR,((DOMAIN,a.com),(DOMAIN,b.com))),(DST-PORT,443))", "P"},
			matchInput{domain: "b.com", port: 443}, "match"},
		// RULE-SET sub-condition (not valid mihomo, but evaluated if present).
		{ruleEntry{"AND", "((RULE-SET,domain-set),(DST-PORT,443))", "P"},
			matchInput{domain: "a.domain.example.com", port: 443}, "match"},
		{ruleEntry{"AND", "not-parens", "P"},
			matchInput{domain: "a.com"}, "unevaluable"},
	}
	for _, tc := range cases {
		got, reason := evalRuleWith(tc.rule, tc.in, resolver, 0)
		if got != tc.want {
			t.Errorf("evalRuleWith(%s %s) = %s (%s), want %s", tc.rule.Type, tc.rule.Payload, got, reason, tc.want)
		}
	}
}

func TestSingboxSourceRuleSet(t *testing.T) {
	entries, err := parseSingboxSourceRuleSet([]byte(`{"version":1,"rules":[{"domain_suffix":["example.com"],"ip_cidr":["10.0.0.0/8"],"port":[443]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(entries, ";")
	for _, want := range []string{"DOMAIN-SUFFIX,example.com", "IP-CIDR,10.0.0.0/8", "DST-PORT,443"} {
		if !strings.Contains(joined, want) {
			t.Errorf("sing-box source entries %q missing %q", joined, want)
		}
	}
}
