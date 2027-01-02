package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSettings(t *testing.T) {
	s := parseSettings(`
# comment
bin_name="mihomo"
network_mode="tun"
subscription_url_mihomo=("https://example.com/sub?token=abc" "https://example.com/sub2")
githubtoken="ghp_secretvalue123456"
mcp_enable="true"
mcp_allow_write="false"
packages_list=("${prefixed_list[@]}")
`)
	if s.get("bin_name", "") != "mihomo" {
		t.Fatalf("bin_name = %q", s.get("bin_name", ""))
	}
	if s.ArrayCount["subscription_url_mihomo"] != 2 {
		t.Fatalf("subscription count = %d", s.ArrayCount["subscription_url_mihomo"])
	}
	if strings.Contains(s.Raw["subscription_url_mihomo"], "example.com") {
		t.Fatalf("subscription URL leaked into Raw: %q", s.Raw["subscription_url_mihomo"])
	}
	if !s.getBool("mcp_enable", false) || s.getBool("mcp_allow_write", true) {
		t.Fatalf("bool parsing wrong")
	}
}

func TestMCPConfigDefaultsAndBadCIDR(t *testing.T) {
	cfg, err := mcpConfigFromSettings(parseSettings(""))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Enable || cfg.AllowWrite || !cfg.LockdownController {
		t.Fatalf("defaults wrong: %+v", cfg)
	}
	if cfg.Listen != "0.0.0.0:9979" || len(cfg.AllowCIDRs) != 4 {
		t.Fatalf("listen/cidrs wrong: %+v", cfg)
	}
	if _, err := mcpConfigFromSettings(parseSettings(`mcp_allow_cidrs="not-a-cidr"`)); err == nil {
		t.Fatal("bad CIDR should error")
	}
	if _, err := mcpConfigFromSettings(parseSettings(`mcp_allow_cidrs=""`)); err == nil {
		// empty falls back to default via get(); ensure that is the case
		t.Log("empty cidrs fell back to default")
	}
}

func TestRedact(t *testing.T) {
	in := "url https://example.com/sub?token=supersecret123 auth Authorization: Bearer abcdefgh12345678 ghp_1234567890abcdefghij secret=hunter2hunter2"
	out := redactText(in, "supersecret123")
	for _, leak := range []string{"supersecret123", "abcdefgh12345678", "ghp_1234567890", "hunter2hunter2"} {
		if strings.Contains(out, leak) {
			t.Fatalf("redaction leaked %q in %q", leak, out)
		}
	}
}

func TestEnsureSecretFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcp.token")
	a, err := ensureSecretFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 43 {
		t.Fatalf("token length = %d, want 43", len(a))
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("token perms = %o, want 600", fi.Mode().Perm())
	}
	b, err := ensureSecretFile(path)
	if err != nil || a != b {
		t.Fatalf("token not stable: %q vs %q (%v)", a, b, err)
	}
}

// mock controller + temp mihomo dir
func setupTestServer(t *testing.T, allowWrite bool) (*Server, *httptest.Server) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"version":"v1.19.0","meta":true}`)
	})
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"proxies":{
			"国外代理":{"name":"国外代理","type":"Selector","now":"节点A","all":["节点A","节点B"]},
			"节点A":{"name":"节点A","type":"Shadowsocks","history":[{"delay":42}]},
			"节点B":{"name":"节点B","type":"Shadowsocks","history":[{"delay":99}]}
		}}`)
	})
	mux.HandleFunc("/proxies/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		fmt.Fprint(w, `{"delay":42}`)
	})
	mux.HandleFunc("/connections", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"downloadTotal":1000,"uploadTotal":500,"connections":[
			{"id":"1","upload":10,"download":20,"start":"2026-12-28T12:00:00Z",
			 "chains":["节点A","国外代理"],"rule":"DOMAIN-SUFFIX",
			 "metadata":{"network":"tcp","type":"Tun","host":"www.example.com","destinationIP":"1.2.3.4","sourceIP":"172.18.0.1"}}
		]}`)
	})
	mux.HandleFunc("/rules", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"rules":[
			{"type":"DOMAIN-SUFFIX","payload":"example.com","proxy":"国外代理"},
			{"type":"MATCH","payload":"","proxy":"漏网之鱼"}
		]}`)
	})
	mux.HandleFunc("/configs", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	controller := httptest.NewServer(mux)
	t.Cleanup(controller.Close)

	mihomoDir := t.TempDir()
	modDir := t.TempDir()
	settings := fmt.Sprintf(`
bin_name="mihomo"
network_mode="tun"
proxy_mode="core"
boot_auto_start="true"
subscription_url_mihomo=("https://example.com/sub?token=supersecret123")
githubtoken="ghp_secretvalue123456"
mcp_enable="true"
mcp_allow_write="%v"
tailscale_enable="true"
`, allowWrite)
	if err := os.WriteFile(filepath.Join(mihomoDir, "settings.ini"), []byte(settings), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(mihomoDir, "run"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mihomoDir, "run", "runs.log"),
		[]byte("line1\nfetch https://example.com/sub?token=supersecret123 ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "module.prop"),
		[]byte("id=mihomo_for_root\nname=Mihomo\nversion=1.2.8-mcp2\nversionCode=20261229\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	paths := Paths{MihomoDir: mihomoDir, ModuleDir: modDir,
		ScriptsDir: filepath.Join(mihomoDir, "scripts"), ControllerURL: controller.URL}
	cfg, err := mcpConfigFromSettings(parseSettings(settings))
	if err != nil {
		t.Fatal(err)
	}
	srv := newServer(paths, cfg, "test-token-1234567890")
	srv.runner = func(_ context.Context, path string, args ...string) (string, error) {
		if filepath.Base(path) == "tailscale" {
			return `{"BackendState":"Running","AuthURL":"","MagicDNSSuffix":"tail1234.ts.net",` +
				`"CurrentTailnet":{"Name":"example.com"},` +
				`"Self":{"HostName":"mihomo","DNSName":"mihomo.tail1234.ts.net.",` +
				`"TailscaleIPs":["100.101.102.103","fd7a:115c:a1e0::1"],"Online":true,` +
				`"PublicKey":"nodekey:tskey-auth-LEAKME1234567890"},` +
				`"Peer":{"nodekey:a":{"HostName":"iphone","Online":true,"ExitNode":false},` +
				`"nodekey:b":{"HostName":"exitbox","Online":false,"ExitNode":true}}}`, nil
		}
		return fmt.Sprintf("mock ran %s %s", filepath.Base(path), strings.Join(args, " ")), nil
	}
	return srv, controller
}

func rpcCall(t *testing.T, srv *Server, body string, headers map[string]string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.RemoteAddr = "100.100.1.2:12345"
	req.Header.Set("Authorization", "Bearer test-token-1234567890")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	srv.handler().ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestProtocolAndAuth(t *testing.T) {
	srv, _ := setupTestServer(t, false)

	// initialize negotiation: known version echoed, unknown falls back
	_, resp := rpcCall(t, srv, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`, nil)
	result := resp["result"].(map[string]any)
	if result["protocolVersion"] != "2025-03-26" {
		t.Fatalf("negotiated = %v", result["protocolVersion"])
	}
	_, resp = rpcCall(t, srv, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}`, nil)
	if resp["result"].(map[string]any)["protocolVersion"] != "2025-06-18" {
		t.Fatalf("fallback wrong: %v", resp)
	}
	// unknown method
	_, resp = rpcCall(t, srv, `{"jsonrpc":"2.0","id":2,"method":"nope"}`, nil)
	if resp["error"].(map[string]any)["code"].(float64) != -32601 {
		t.Fatalf("unknown method error wrong: %v", resp)
	}
	// bad token -> 401
	code, _ := rpcCall(t, srv, `{"jsonrpc":"2.0","id":1,"method":"ping"}`,
		map[string]string{"Authorization": "Bearer wrong"})
	if code != http.StatusUnauthorized {
		t.Fatalf("bad token code = %d", code)
	}
	// Origin header -> 403
	code, _ = rpcCall(t, srv, `{"jsonrpc":"2.0","id":1,"method":"ping"}`,
		map[string]string{"Origin": "https://evil.example"})
	if code != http.StatusForbidden {
		t.Fatalf("origin code = %d", code)
	}
	// LAN source -> 403
	req := httptest.NewRequest(http.MethodPost, "/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.RemoteAddr = "192.168.1.50:12345"
	req.Header.Set("Authorization", "Bearer test-token-1234567890")
	rec := httptest.NewRecorder()
	srv.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("LAN source code = %d", rec.Code)
	}
	// GET /mcp -> 405
	req = httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Authorization", "Bearer test-token-1234567890")
	rec = httptest.NewRecorder()
	srv.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /mcp code = %d", rec.Code)
	}
	// healthz requires auth
	req = httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	rec = httptest.NewRecorder()
	srv.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("healthz unauth code = %d", rec.Code)
	}
	// healthz with token reports the build-injected version
	req = httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Authorization", "Bearer "+srv.token)
	rec = httptest.NewRecorder()
	srv.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz code = %d", rec.Code)
	}
	var hz map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &hz); err != nil {
		t.Fatalf("healthz body: %v", err)
	}
	if hz["version"] != mcpVersion {
		t.Fatalf("healthz version = %v, want %v", hz["version"], mcpVersion)
	}
}

func toolCall(t *testing.T, srv *Server, name, args string) map[string]any {
	t.Helper()
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, name, args)
	_, resp := rpcCall(t, srv, body, nil)
	result, ok := resp["result"].(map[string]any)
	if !ok {
		t.Fatalf("tool %s: no result in %v", name, resp)
	}
	return result
}

func toolText(result map[string]any) string {
	content := result["content"].([]any)
	return content[0].(map[string]any)["text"].(string)
}

func TestToolsReadAndWriteGate(t *testing.T) {
	srv, _ := setupTestServer(t, false)

	// tools/list contains read + write tools
	_, resp := rpcCall(t, srv, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, nil)
	tools := resp["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 37 {
		t.Fatalf("tool count = %d, want 37", len(tools))
	}

	// read tools
	for _, tc := range []struct{ name, args, want string }{
		{"get_overview", `{}`, "1.2.8-mcp2"},
		{"get_settings", `{}`, "subscription_url_mihomo_count"},
		{"list_policies", `{}`, "国外代理"},
		{"get_connections", `{"domain":"example"}`, "www.example.com"},
		{"get_rules", `{"keyword":"example"}`, "DOMAIN-SUFFIX"},
		{"diagnose_domain", `{"domain":"www.example.com"}`, `"matched"`},
		{"get_traffic", `{"sample_seconds":0}`, "download_total"},
		{"get_logs", `{"file":"runs","lines":10}`, "line1"},
		{"check_config", `{}`, "mihomo.tool check"},
		{"get_tailscale_status", `{}`, "mihomo.tail1234.ts.net"},
	} {
		result := toolCall(t, srv, tc.name, tc.args)
		if result["isError"] == true {
			t.Fatalf("%s errored: %s", tc.name, toolText(result))
		}
		if !strings.Contains(toolText(result), tc.want) {
			t.Fatalf("%s output missing %q: %s", tc.name, tc.want, toolText(result))
		}
		if strings.Contains(toolText(result), "supersecret123") ||
			strings.Contains(toolText(result), "LEAKME1234567890") ||
			strings.Contains(toolText(result), "ghp_secretvalue") {
			t.Fatalf("%s leaked secret: %s", tc.name, toolText(result))
		}
	}

	// write denied when allow_write=false
	result := toolCall(t, srv, "select_policy", `{"group":"国外代理","node":"节点B"}`)
	if result["isError"] != true || !strings.Contains(toolText(result), "mcp_allow_write") {
		t.Fatalf("write should be denied: %v", result)
	}
	result = toolCall(t, srv, "stop_mihomo", `{}`)
	if result["isError"] != true {
		t.Fatalf("stop_mihomo should be denied: %v", result)
	}
	result = toolCall(t, srv, "restart_tailscale", `{}`)
	if result["isError"] != true || !strings.Contains(toolText(result), "mcp_allow_write") {
		t.Fatalf("restart_tailscale should be denied: %v", result)
	}
}

func TestWriteToolsAllowed(t *testing.T) {
	srv, _ := setupTestServer(t, true)
	for _, tc := range []struct{ name, args, want string }{
		{"select_policy", `{"group":"国外代理","node":"节点B"}`, "节点B"},
		{"set_mode", `{"mode":"global"}`, "global"},
		{"test_delay", `{"name":"节点A"}`, "42"},
		{"restart_core", `{}`, "mihomo.service restart"},
		{"start_mihomo", `{}`, "mihomo.iptables enable"},
		{"stop_mihomo", `{}`, "mihomo.service stop"},
		{"restart_tailscale", `{}`, "mihomo.tailscale restart"},
	} {
		result := toolCall(t, srv, tc.name, tc.args)
		if result["isError"] == true {
			t.Fatalf("%s errored: %s", tc.name, toolText(result))
		}
		if !strings.Contains(toolText(result), tc.want) {
			t.Fatalf("%s output missing %q: %s", tc.name, tc.want, toolText(result))
		}
	}
	// invalid inputs
	if r := toolCall(t, srv, "select_policy", `{"group":"不存在","node":"节点A"}`); r["isError"] != true {
		t.Fatalf("bad group should error: %v", r)
	}
	if r := toolCall(t, srv, "set_mode", `{"mode":"bogus"}`); r["isError"] != true {
		t.Fatalf("bad mode should error: %v", r)
	}
	// audit log written
	data, err := os.ReadFile(srv.paths.auditPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "tool=select_policy") ||
		!strings.Contains(string(data), "tool=restart_tailscale") ||
		!strings.Contains(string(data), "tool=stop_mihomo") {
		t.Fatalf("audit log incomplete: %s", data)
	}
}

func TestUnsupportedCore(t *testing.T) {
	srv, _ := setupTestServer(t, true)
	settingsPath := srv.paths.settingsPath()
	data, _ := os.ReadFile(settingsPath)
	_ = os.WriteFile(settingsPath,
		[]byte(strings.Replace(string(data), `bin_name="mihomo"`, `bin_name="other-core"`, 1)), 0o644)
	result := toolCall(t, srv, "list_policies", `{}`)
	if result["isError"] != true || !strings.Contains(toolText(result), "other-core") ||
		!strings.Contains(toolText(result), "只支持 mihomo") {
		t.Fatalf("unsupported core should error clearly: %v", result)
	}
	// Overview still works as a diagnostic, reporting the unsupported
	// core instead of probing a controller.
	result = toolCall(t, srv, "get_overview", `{}`)
	if result["isError"] == true || !strings.Contains(toolText(result), "只支持 mihomo") {
		t.Fatalf("overview should report unsupported core: %s", toolText(result))
	}
	// settings.ini stays readable so bin_name can be corrected.
	result = toolCall(t, srv, "get_config_file", `{"target":"settings"}`)
	if result["isError"] == true {
		t.Fatalf("settings read should stay available: %s", toolText(result))
	}
}
