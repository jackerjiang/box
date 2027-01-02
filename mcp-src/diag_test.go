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

// setupDiagServer extends the shared test server with a richer mock
// controller plus a core config / core log on disk.
func setupDiagServer(t *testing.T, allowWrite bool) (*Server, *[]string) {
	t.Helper()
	srv, _ := setupTestServer(t, allowWrite)
	var calls []string
	mux := http.NewServeMux()
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"version":"v1.19.0","meta":true}`)
	})
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"proxies":{
			"国外代理":{"name":"国外代理","type":"Selector","now":"节点A","all":["节点A","节点B"]},
			"节点A":{"name":"节点A","type":"Shadowsocks","alive":true,"udp":true,"history":[{"time":"2026-12-28T23:00:00+08:00","delay":42}]},
			"节点B":{"name":"节点B","type":"Vmess","alive":false,"udp":false,"provider-name":"机场订阅","history":[{"time":"2026-12-28T23:00:00+08:00","delay":0}]},
			"DIRECT":{"name":"DIRECT","type":"Direct","history":[]}
		}}`)
	})
	mux.HandleFunc("/proxies/", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/proxies/")
		switch name {
		case "节点A":
			fmt.Fprint(w, `{"name":"节点A","type":"Shadowsocks","alive":true,"udp":true,"history":[{"time":"2026-12-28T23:00:00+08:00","delay":42},{"time":"2026-12-28T23:05:00+08:00","delay":55}]}`)
		case "节点B":
			fmt.Fprint(w, `{"name":"节点B","type":"Vmess","alive":false,"udp":false,"provider-name":"机场订阅","history":[]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"message":"proxy not found"}`)
		}
	})
	mux.HandleFunc("/rules", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"rules":[
			{"type":"DOMAIN","payload":"exact.example.com","proxy":"DIRECT"},
			{"type":"GEOSITE","payload":"cn","proxy":"DIRECT"},
			{"type":"DOMAIN-SUFFIX","payload":"example.com","proxy":"国外代理"},
			{"type":"DOMAIN-KEYWORD","payload":"tracker","proxy":"REJECT"},
			{"type":"IP-CIDR","payload":"10.0.0.0/8","proxy":"DIRECT"},
			{"type":"DST-PORT","payload":"80/443","proxy":"国外代理"},
			{"type":"PROCESS-NAME","payload":"com.tencent.mm","proxy":"DIRECT"},
			{"type":"MATCH","payload":"","proxy":"漏网之鱼"}
		]}`)
	})
	mux.HandleFunc("/dns/query", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("name") != "example.com" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, `{"Status":0,"Question":[{"name":"example.com.","type":1}],"Answer":[{"name":"example.com.","type":1,"TTL":300,"data":"93.184.216.34"}]}`)
	})
	mux.HandleFunc("/providers/proxies", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"providers":{"机场订阅":{"name":"机场订阅","type":"Proxy","vehicleType":"HTTP","updatedAt":"2026-12-28T22:00:00+08:00","proxies":[{"alive":true},{"alive":false}],"healthCheck":{"enable":true}}}}`)
	})
	mux.HandleFunc("/providers/rules", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"providers":{"cn规则":{"name":"cn规则","type":"Rule","vehicleType":"HTTP","behavior":"domain","format":"mrs","ruleCount":12345,"updatedAt":"2026-12-28T21:00:00+08:00"}}}`)
	})
	mux.HandleFunc("/providers/", func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/memory", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"inuse":33554432,"oslimit":0}`)
	})
	mux.HandleFunc("/connections", func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		fmt.Fprint(w, `{"downloadTotal":1000,"uploadTotal":500,"connections":[
			{"id":"c1","upload":10,"download":20,"start":"2026-12-28T23:00:00Z","chains":["节点A"],"rule":"DOMAIN-SUFFIX","metadata":{"network":"tcp","type":"Tun","host":"www.example.com","destinationIP":"1.2.3.4","sourceIP":"172.18.0.1"}},
			{"id":"c2","upload":1,"download":2,"start":"2026-12-28T23:01:00Z","chains":["DIRECT"],"rule":"MATCH","metadata":{"network":"tcp","type":"Tun","host":"other.org","destinationIP":"5.6.7.8","sourceIP":"172.18.0.1"}}
		]}`)
	})
	mux.HandleFunc("/connections/", func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		w.WriteHeader(http.StatusNoContent)
	})
	controller := httptest.NewServer(mux)
	t.Cleanup(controller.Close)
	srv.paths.ControllerURL = controller.URL

	// Core config with dns section + a static proxy entry with secrets.
	cfgDir := filepath.Join(srv.paths.BoxDir, "mihomo")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := `mixed-port: 1080
dns:
  enable: true
  listen: 0.0.0.0:1053
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - "*.lan"
    - "controlplane.tailscale.com"
  nameserver:
    - https://dns.example.com/dns-query?token=DOHSECRET123
    - 223.5.5.5
  nameserver-policy:
    "+.ts.net": 100.100.100.100
proxies:
  - name: 节点A
    type: ss
    server: node-a.example.net
    port: 8388
    cipher: aes-128-gcm
    password: NODEPASSWORD123
  - name: 其他节点
    type: vmess
    server: other.example.net
    uuid: 11111111-2222-3333-4444-555555555555
proxy-groups:
  - name: 国外代理
    type: select
    proxies: [节点A]
`
	if err := os.WriteFile(filepath.Join(cfgDir, "config.yaml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	// Core log (logrus format) incl. a secret-bearing line.
	coreLog := "time=\"2026-12-28T23:00:01+08:00\" level=info msg=\"[TCP] 172.18.0.1:1234 --> www.example.com:443 match DomainSuffix(example.com) using 国外代理[节点A]\"\n" +
		"time=\"2026-12-28T23:00:02+08:00\" level=warning msg=\"dial failed token=LOGSECRET123\"\n" +
		"time=\"2026-12-28T23:00:03+08:00\" level=error msg=\"something broke\"\n"
	if err := os.WriteFile(filepath.Join(srv.paths.runDir(), "mihomo.log"), []byte(coreLog), 0o644); err != nil {
		t.Fatal(err)
	}
	// box.pid pointing at this test process for RSS, with a fake
	// /proc cmdline matching the core binary (mcp35 validation;
	// lists every core name so bin_name switches still match).
	srv.procRoot = t.TempDir()
	procPid := filepath.Join(srv.procRoot, fmt.Sprint(os.Getpid()))
	if err := os.MkdirAll(procPid, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(procPid, "cmdline"),
		[]byte("/data/adb/box/bin/mihomo\x00sing-box\x00xray\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(procPid, "status"),
		[]byte("Name:\tmihomo\nVmRSS:\t  20480 kB\nVmHWM:\t  30720 kB\nVmSize:\t 102400 kB\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srv.paths.runDir(), "box.pid"),
		[]byte(fmt.Sprintf("%d\n", os.Getpid())), 0o644); err != nil {
		t.Fatal(err)
	}
	return srv, &calls
}

func TestDiagReadTools(t *testing.T) {
	srv, _ := setupDiagServer(t, false)
	for _, tc := range []struct{ name, args, want string }{
		{"get_request_logs", `{"limit":10}`, "www.example.com:443"},
		{"get_request_logs", `{"level":"error"}`, "something broke"},
		{"match_rule", `{"domain":"www.example.com"}`, "DOMAIN-SUFFIX"},
		{"query_dns", `{"name":"example.com"}`, "93.184.216.34"},
		{"get_dns_status", `{}`, "fake-ip"},
		{"get_node_detail", `{"name":"节点A"}`, "node-a.example.net"},
		{"get_node_detail", `{"name":"节点B"}`, "机场订阅"},
		{"list_providers", `{}`, "cn规则"},
		{"get_core_memory", `{}`, "rss_bytes"},
		{"get_tailscale_peers", `{}`, "iphone"},
	} {
		result := toolCall(t, srv, tc.name, tc.args)
		if result["isError"] == true {
			t.Fatalf("%s %s errored: %s", tc.name, tc.args, toolText(result))
		}
		text := toolText(result)
		if !strings.Contains(text, tc.want) {
			t.Fatalf("%s output missing %q: %s", tc.name, tc.want, text)
		}
		for _, leak := range []string{"LOGSECRET123", "NODEPASSWORD123", "DOHSECRET123",
			"11111111-2222-3333-4444-555555555555", "LEAKME1234567890"} {
			if strings.Contains(text, leak) {
				t.Fatalf("%s leaked %q: %s", tc.name, leak, text)
			}
		}
	}
	// level filter excludes other levels
	result := toolCall(t, srv, "get_request_logs", `{"level":"error"}`)
	if strings.Contains(toolText(result), "www.example.com:443") {
		t.Fatalf("level filter failed: %s", toolText(result))
	}
	// dns status: nameserver host kept, token gone (checked above), policy key present
	result = toolCall(t, srv, "get_dns_status", `{}`)
	if !strings.Contains(toolText(result), "dns.example.com") ||
		!strings.Contains(toolText(result), "+.ts.net") ||
		!strings.Contains(toolText(result), `"fake_ip_filter_count": 2`) {
		t.Fatalf("dns status incomplete: %s", toolText(result))
	}
	// node detail: placeholder present, provider node has no config entry
	result = toolCall(t, srv, "get_node_detail", `{"name":"节点A"}`)
	if !strings.Contains(toolText(result), "__BOX_REDACTED_") {
		t.Fatalf("node config entry not redacted with placeholder: %s", toolText(result))
	}
	result = toolCall(t, srv, "get_node_detail", `{"name":"节点B"}`)
	if !strings.Contains(toolText(result), `"config_entry_found": false`) {
		t.Fatalf("provider node should have no config entry: %s", toolText(result))
	}
	// unknown node errors
	if r := toolCall(t, srv, "get_node_detail", `{"name":"不存在"}`); r["isError"] != true {
		t.Fatalf("unknown node should error: %v", r)
	}
}

func TestMatchRuleEvaluation(t *testing.T) {
	srv, _ := setupDiagServer(t, false)

	// www.example.com: DOMAIN exact misses, GEOSITE unevaluable,
	// DOMAIN-SUFFIX hits -> matched with 1 skipped, not definite.
	result := toolCall(t, srv, "match_rule", `{"domain":"www.example.com"}`)
	text := toolText(result)
	if result["isError"] == true {
		t.Fatalf("match_rule errored: %s", text)
	}
	for _, want := range []string{`"index": 2`, "GEOSITE", `"skipped_unevaluable_count": 1`,
		`"definite": false`, "节点A"} { // policy chain resolves 国外代理 -> 节点A
		if !strings.Contains(text, want) {
			t.Fatalf("match_rule www.example.com missing %q: %s", want, text)
		}
	}
	// exact domain hits first rule, definite.
	result = toolCall(t, srv, "match_rule", `{"domain":"exact.example.com"}`)
	if !strings.Contains(toolText(result), `"index": 0`) ||
		!strings.Contains(toolText(result), `"definite": true`) {
		t.Fatalf("exact match wrong: %s", toolText(result))
	}
	// IP in 10/8 with no domain: domain rules miss, GEOSITE skipped,
	// IP-CIDR hits.
	result = toolCall(t, srv, "match_rule", `{"ip":"10.1.2.3"}`)
	if !strings.Contains(toolText(result), `"type": "IP-CIDR"`) {
		t.Fatalf("ip match wrong: %s", toolText(result))
	}
	// Keyword + port + process paths.
	result = toolCall(t, srv, "match_rule", `{"domain":"x-tracker-y.org"}`)
	if !strings.Contains(toolText(result), "DOMAIN-KEYWORD") {
		t.Fatalf("keyword match wrong: %s", toolText(result))
	}
	result = toolCall(t, srv, "match_rule", `{"domain":"unrelated.org","port":443}`)
	if !strings.Contains(toolText(result), "DST-PORT") {
		t.Fatalf("port match wrong: %s", toolText(result))
	}
	result = toolCall(t, srv, "match_rule", `{"domain":"unrelated.org","process":"com.tencent.mm"}`)
	if !strings.Contains(toolText(result), "PROCESS-NAME") {
		t.Fatalf("process match wrong: %s", toolText(result))
	}
	// Falls through to MATCH.
	result = toolCall(t, srv, "match_rule", `{"domain":"unrelated.org","ip":"8.8.8.8","port":22,"process":"other"}`)
	if !strings.Contains(toolText(result), `"type": "MATCH"`) {
		t.Fatalf("MATCH fallback wrong: %s", toolText(result))
	}
	// Validation.
	if r := toolCall(t, srv, "match_rule", `{}`); r["isError"] != true {
		t.Fatalf("match_rule without domain/ip should error: %v", r)
	}
	if r := toolCall(t, srv, "match_rule", `{"ip":"not-an-ip"}`); r["isError"] != true {
		t.Fatalf("match_rule bad ip should error: %v", r)
	}
}

func TestDiagWriteToolsGateAndRun(t *testing.T) {
	// Denied when allow_write=false.
	srv, calls := setupDiagServer(t, false)
	for _, tc := range []struct{ name, args string }{
		{"update_provider", `{"name":"机场订阅"}`},
		{"close_connections", `{"all":true}`},
	} {
		result := toolCall(t, srv, tc.name, tc.args)
		if result["isError"] != true || !strings.Contains(toolText(result), "mcp_allow_write") {
			t.Fatalf("%s should be denied: %v", tc.name, result)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("denied writes must not reach controller: %v", *calls)
	}

	// Allowed: provider update (proxy + rule), close by domain/id/all.
	srv, calls = setupDiagServer(t, true)
	result := toolCall(t, srv, "update_provider", `{"name":"机场订阅"}`)
	if result["isError"] == true {
		t.Fatalf("update_provider errored: %s", toolText(result))
	}
	result = toolCall(t, srv, "update_provider", `{"name":"cn规则","kind":"rule"}`)
	if result["isError"] == true {
		t.Fatalf("update_provider rule errored: %s", toolText(result))
	}
	if r := toolCall(t, srv, "update_provider", `{"name":"x","kind":"bogus"}`); r["isError"] != true {
		t.Fatalf("bad kind should error: %v", r)
	}
	result = toolCall(t, srv, "close_connections", `{"domain":"example.com"}`)
	if result["isError"] == true || !strings.Contains(toolText(result), `"closed": 1`) {
		t.Fatalf("close by domain wrong: %s", toolText(result))
	}
	result = toolCall(t, srv, "close_connections", `{"id":"c2"}`)
	if result["isError"] == true {
		t.Fatalf("close by id errored: %s", toolText(result))
	}
	result = toolCall(t, srv, "close_connections", `{"all":true}`)
	if result["isError"] == true || !strings.Contains(toolText(result), `"closed": 2`) {
		t.Fatalf("close all wrong: %s", toolText(result))
	}
	if r := toolCall(t, srv, "close_connections", `{}`); r["isError"] != true {
		t.Fatalf("close without filter should error: %v", r)
	}
	joined := strings.Join(*calls, ";")
	for _, want := range []string{"PUT /providers/proxies/", "PUT /providers/rules/",
		"DELETE /connections/c1", "DELETE /connections/c2", "DELETE /connections"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("controller calls missing %q: %s", want, joined)
		}
	}
	// Audit contains the write tools, no content.
	data, err := os.ReadFile(srv.paths.auditPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "tool=update_provider") ||
		!strings.Contains(string(data), "tool=close_connections") {
		t.Fatalf("audit incomplete: %s", data)
	}
}

func TestDiagUnsupportedCores(t *testing.T) {
	srv, _ := setupDiagServer(t, true)
	settingsPath := srv.paths.settingsPath()
	data, _ := os.ReadFile(settingsPath)

	// sing-box: query_dns unsupported with a clear note; others work.
	_ = os.WriteFile(settingsPath,
		[]byte(strings.Replace(string(data), `bin_name="mihomo"`, `bin_name="sing-box"`, 1)), 0o644)
	result := toolCall(t, srv, "query_dns", `{"name":"example.com"}`)
	if result["isError"] != true || !strings.Contains(toolText(result), "sing-box") {
		t.Fatalf("query_dns on sing-box should error clearly: %v", result)
	}

	// xray: controller tools unsupported; file-based tools still work.
	_ = os.WriteFile(settingsPath,
		[]byte(strings.Replace(string(data), `bin_name="mihomo"`, `bin_name="xray"`, 1)), 0o644)
	for _, tc := range []struct{ name, args string }{
		{"match_rule", `{"domain":"example.com"}`},
		{"query_dns", `{"name":"example.com"}`},
		{"get_dns_status", `{}`},
		{"get_node_detail", `{"name":"节点A"}`},
		{"list_providers", `{}`},
		{"update_provider", `{"name":"机场订阅"}`},
		{"close_connections", `{"all":true}`},
	} {
		result := toolCall(t, srv, tc.name, tc.args)
		if result["isError"] != true || !strings.Contains(toolText(result), "xray") {
			t.Fatalf("%s on xray should error clearly: %v", tc.name, result)
		}
	}
	// get_core_memory still reports RSS; get_request_logs reads file
	// (xray.log absent here -> clear error, not a crash).
	result = toolCall(t, srv, "get_core_memory", `{}`)
	if result["isError"] == true || !strings.Contains(toolText(result), "rss_bytes") {
		t.Fatalf("get_core_memory on xray should report RSS: %s", toolText(result))
	}
	result = toolCall(t, srv, "get_request_logs", `{}`)
	if result["isError"] != true || !strings.Contains(toolText(result), "xray.log") {
		t.Fatalf("get_request_logs missing file should error clearly: %v", result)
	}
}

func TestEvalRuleUnits(t *testing.T) {
	cases := []struct {
		rule ruleEntry
		in   matchInput
		want string
	}{
		{ruleEntry{"DOMAIN-REGEX", `^.*\.example\.com$`, "P"}, matchInput{domain: "a.example.com"}, "match"},
		{ruleEntry{"DOMAIN-REGEX", `[invalid`, "P"}, matchInput{domain: "a.example.com"}, "unevaluable"},
		{ruleEntry{"DOMAIN-WILDCARD", "*.example.com", "P"}, matchInput{domain: "a.example.com"}, "match"},
		{ruleEntry{"DOMAIN-WILDCARD", "+.example.com", "P"}, matchInput{domain: "example.com"}, "match"},
		{ruleEntry{"IP-CIDR6", "fd00::/8", "P"}, matchInput{domain: "a.com"}, "unevaluable"},
		{ruleEntry{"SRC-PORT", "1000-2000", "P"}, matchInput{domain: "a.com", srcPort: 1500}, "match"},
		{ruleEntry{"GEOIP", "CN", "P"}, matchInput{domain: "a.com"}, "unevaluable"},
		{ruleEntry{"RULE-SET", "cn", "P"}, matchInput{domain: "a.com"}, "unevaluable"},
		{ruleEntry{"MATCH", "", "P"}, matchInput{domain: "a.com"}, "match"},
	}
	for _, tc := range cases {
		got, _ := evalRule(tc.rule, tc.in)
		if got != tc.want {
			t.Fatalf("evalRule(%+v) = %s, want %s", tc.rule, got, tc.want)
		}
	}
	if !matchPortSpec("80/443,8000-9000", 8080) || matchPortSpec("80/443", 22) {
		t.Fatal("matchPortSpec wrong")
	}
	if got := maskNameserver("https://dns.example.com/dns-query?token=x"); got != "https://dns.example.com/***" {
		t.Fatalf("maskNameserver = %q", got)
	}
	if got := maskNameserver("223.5.5.5"); got != "223.5.5.5" {
		t.Fatalf("maskNameserver plain = %q", got)
	}
}
