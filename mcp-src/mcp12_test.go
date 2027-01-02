package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// mcp12: match_rule fills missing port/network/IP with stated
// assumptions (device mcp11: skipped 11-12 were all missing-input
// rules). Explicit args win; assume_defaults=false = mcp11 behaviour.
func setupMatchDefaultsServer(t *testing.T) *Server {
	t.Helper()
	srv, _ := setupTestServer(t, false)
	mux := http.NewServeMux()
	mux.HandleFunc("/rules", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"rules":[
			{"type":"Network","payload":"udp","proxy":"UDP组"},
			{"type":"InType","payload":"TUN","proxy":"TUN组"},
			{"type":"IPCIDR","payload":"10.0.0.0/8","proxy":"内网"},
			{"type":"DstPort","payload":"443","proxy":"HTTPS组"},
			{"type":"Match","payload":"","proxy":"漏网之鱼"}
		]}`)
	})
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"proxies":{}}`)
	})
	mux.HandleFunc("/dns/query", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("name") {
		case "multi.example.com":
			fmt.Fprint(w, `{"Status":0,"Answer":[{"name":"multi.example.com.","type":1,"TTL":60,"data":"1.2.3.4"},{"name":"multi.example.com.","type":1,"TTL":60,"data":"10.1.2.3"}]}`)
		case "fake.example.com":
			fmt.Fprint(w, `{"Status":0,"Answer":[{"name":"fake.example.com.","type":1,"TTL":60,"data":"198.18.1.5"}]}`)
		case "v6.example.com":
			if r.URL.Query().Get("type") == "AAAA" {
				fmt.Fprint(w, `{"Status":0,"Answer":[{"name":"v6.example.com.","type":28,"TTL":60,"data":"2001:db8::1"}]}`)
			} else {
				fmt.Fprint(w, `{"Status":0,"Answer":[]}`)
			}
		default:
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, `{"message":"boom"}`)
		}
	})
	controller := httptest.NewServer(mux)
	t.Cleanup(controller.Close)
	srv.paths.ControllerURL = controller.URL
	return srv
}

func TestMatchRuleAssumeDefaults(t *testing.T) {
	srv := setupMatchDefaultsServer(t)

	// Multi-IP resolve: any candidate in range matches IPCIDR, before
	// DstPort; Network udp nomatch (tcp assumed), InType skipped.
	text := toolText(toolCall(t, srv, "match_rule", `{"domain":"multi.example.com"}`))
	for _, want := range []string{`"type": "IPCIDR"`, "port=443", "network=tcp",
		"1.2.3.4, 10.1.2.3", `"definite": false`, "in_type"} {
		if !strings.Contains(text, want) {
			t.Errorf("multi-IP missing %q: %s", want, text)
		}
	}
	// With in_type given and explicit port/network, no assumptions
	// except resolved IP; definite=true carries definite_note.
	text = toolText(toolCall(t, srv, "match_rule",
		`{"domain":"multi.example.com","port":8443,"network":"tcp","in_type":"REDIR"}`))
	for _, want := range []string{`"definite": true`, "definite_note", `"type": "IPCIDR"`} {
		if !strings.Contains(text, want) {
			t.Errorf("explicit+resolved missing %q: %s", want, text)
		}
	}
	if strings.Contains(text, "port=443") || strings.Contains(text, "network=tcp (默认") {
		t.Errorf("explicit args must not be assumed over: %s", text)
	}
	// Fully explicit: zero assumptions, definite without note.
	text = toolText(toolCall(t, srv, "match_rule",
		`{"domain":"multi.example.com","ip":"10.9.9.9","port":8443,"network":"tcp","in_type":"REDIR"}`))
	if !strings.Contains(text, `"assumptions": []`) || strings.Contains(text, "definite_note") {
		t.Errorf("fully explicit should have no assumptions: %s", text)
	}
	// NETWORK udp explicit matches first rule.
	text = toolText(toolCall(t, srv, "match_rule", `{"domain":"multi.example.com","network":"udp"}`))
	if !strings.Contains(text, `"type": "Network"`) {
		t.Errorf("network=udp should match Network rule: %s", text)
	}
	// Fake-IP answer discarded: IPCIDR unevaluable with reason, falls
	// to DstPort 443 default.
	text = toolText(toolCall(t, srv, "match_rule", `{"domain":"fake.example.com"}`))
	for _, want := range []string{"fake-ip", "不采用", `"type": "DstPort"`} {
		if !strings.Contains(text, want) {
			t.Errorf("fake-ip missing %q: %s", want, text)
		}
	}
	// Resolve failure: noted, not an error.
	text = toolText(toolCall(t, srv, "match_rule", `{"domain":"fail.example.com"}`))
	if !strings.Contains(text, "自动解析") || !strings.Contains(text, `"type": "DstPort"`) {
		t.Errorf("resolve failure should note and continue: %s", text)
	}
	// AAAA fallback.
	text = toolText(toolCall(t, srv, "match_rule", `{"domain":"v6.example.com"}`))
	if !strings.Contains(text, "2001:db8::1") {
		t.Errorf("AAAA fallback missing: %s", text)
	}
	// assume_defaults=false: mcp11 behaviour, no assumptions, IPCIDR
	// and DstPort both skipped, Match with definite=false.
	text = toolText(toolCall(t, srv, "match_rule",
		`{"domain":"multi.example.com","assume_defaults":false}`))
	for _, want := range []string{`"assumptions": []`, `"type": "Match"`, `"definite": false`} {
		if !strings.Contains(text, want) {
			t.Errorf("assume_defaults=false missing %q: %s", want, text)
		}
	}
	// Bad network rejected.
	text = toolText(toolCall(t, srv, "match_rule", `{"domain":"x.com","network":"sctp"}`))
	if !strings.Contains(text, "network") {
		t.Errorf("bad network should error: %s", text)
	}
}

func TestMatchRuleUnsupportedCore(t *testing.T) {
	srv := setupMatchDefaultsServer(t)
	settingsPath := filepath.Join(srv.paths.MihomoDir, "settings.ini")
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsPath,
		[]byte(strings.Replace(string(data), `bin_name="mihomo"`, `bin_name="other-core"`, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	result := toolCall(t, srv, "match_rule", `{"domain":"multi.example.com"}`)
	text := toolText(result)
	if result["isError"] != true || !strings.Contains(text, "other-core") ||
		!strings.Contains(text, "只支持 mihomo") {
		t.Errorf("unsupported core match_rule should error clearly: %s", text)
	}
}

func TestEvalNetworkInTypeIPSuffix(t *testing.T) {
	cases := []struct {
		rule ruleEntry
		in   matchInput
		want string
	}{
		{ruleEntry{"Network", "tcp", "P"}, matchInput{network: "tcp"}, "match"},
		{ruleEntry{"Network", "udp", "P"}, matchInput{network: "tcp"}, "nomatch"},
		{ruleEntry{"NETWORK", "tcp", "P"}, matchInput{}, "unevaluable"},
		{ruleEntry{"InType", "TUN", "P"}, matchInput{inType: "tun"}, "match"},
		{ruleEntry{"IN-TYPE", "TUN", "P"}, matchInput{}, "unevaluable"},
		{ruleEntry{"IPSuffix", "8.8.8.8/24", "P"}, matchInput{ip: net.ParseIP("1.2.8.8")}, "nomatch"},
		{ruleEntry{"IP-SUFFIX", "8.8.8.8/16", "P"}, matchInput{ip: net.ParseIP("1.2.8.8")}, "match"},
		{ruleEntry{"ProcessNameRegex", "^com\\.tencent\\.", "P"}, matchInput{process: "com.tencent.mm"}, "match"},
		{ruleEntry{"ProcessNameWildcard", "com.tencent.*", "P"}, matchInput{process: "com.tencent.mm"}, "match"},
		{ruleEntry{"PROCESS-NAME", "x", "P"}, matchInput{}, "unevaluable"},
	}
	for _, tc := range cases {
		if got, _ := evalRule(tc.rule, tc.in); got != tc.want {
			t.Errorf("evalRule(%+v, %+v) = %s, want %s", tc.rule, tc.in, got, tc.want)
		}
	}
}
