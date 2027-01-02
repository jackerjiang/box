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
	"syscall"
	"testing"
	"time"
)

// --- graded write permission ---

func TestResolveConfigWriteCombos(t *testing.T) {
	for _, tc := range []struct {
		allowWrite bool
		setting    string // raw settings line value; "" = key absent
		resolved   bool
		normalized string
		warning    bool
	}{
		{false, "", false, "inherit", false},
		{false, "inherit", false, "inherit", false},
		{false, "false", false, "false", false},
		{false, "true", false, "true", true}, // master switch wins
		{true, "", true, "inherit", false},   // mcp6 behavior preserved
		{true, "inherit", true, "inherit", false},
		{true, "true", true, "true", false},
		{true, "false", false, "false", false},
		{true, "bogus", true, "inherit", true}, // invalid -> inherit + warn
		{false, "bogus", false, "inherit", true},
		{true, "FALSE", false, "false", false},
	} {
		settings := fmt.Sprintf("mcp_allow_write=\"%v\"\n", tc.allowWrite)
		if tc.setting != "" {
			settings += fmt.Sprintf("mcp_allow_config_write=\"%s\"\n", tc.setting)
		}
		cfg, err := mcpConfigFromSettings(parseSettings(settings))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.AllowConfigWrite != tc.resolved || cfg.ConfigWriteSetting != tc.normalized ||
			(cfg.ConfigWriteWarning != "") != tc.warning {
			t.Fatalf("allow=%v setting=%q: got resolved=%v normalized=%q warning=%q",
				tc.allowWrite, tc.setting, cfg.AllowConfigWrite, cfg.ConfigWriteSetting, cfg.ConfigWriteWarning)
		}
	}
	// Empty value equals inherit.
	cfg, err := mcpConfigFromSettings(parseSettings(
		"mcp_allow_write=\"true\"\nmcp_allow_config_write=\"\"\n"))
	if err != nil || !cfg.AllowConfigWrite || cfg.ConfigWriteSetting != "inherit" {
		t.Fatalf("empty should inherit: %+v %v", cfg, err)
	}
}

// directToolText extracts text from a callTool result that has not
// round-tripped through JSON (content is []map[string]any there).
func directToolText(result map[string]any) string {
	return result["content"].([]map[string]any)[0]["text"].(string)
}

func callToolRaw(t *testing.T, srv *Server, name, args string) map[string]any {
	t.Helper()
	result, rpcErr := srv.callTool(context.Background(),
		[]byte(fmt.Sprintf(`{"name":%q,"arguments":%s}`, name, args)))
	if rpcErr != nil {
		t.Fatal(rpcErr.Message)
	}
	return result.(map[string]any)
}

func TestConfigWriteFalseKeepsOperationalWrites(t *testing.T) {
	srv, _ := setupTestServer(t, true)
	appendSettings(t, srv, "mcp_allow_config_write=\"false\"\n")

	// Operational write still works.
	if r := callToolRaw(t, srv, "set_mode", `{"mode":"global"}`); r["isError"] == true {
		t.Fatalf("operational write should work with config=false: %v", r)
	}
	// Whole-config writes refused at the gate.
	for _, tc := range []struct{ name, args string }{
		{"update_config_file", `{"target":"core","content":"mode: rule\n"}`},
		{"update_config_file", `{"target":"core","content":"mode: rule\n","dry_run":true}`},
		{"restore_config_backup", `{"name":"core-20261229-010000"}`},
	} {
		r := callToolRaw(t, srv, tc.name, tc.args)
		if r["isError"] != true || !strings.Contains(directToolText(r), "mcp_allow_config_write") {
			t.Fatalf("%s should be config-gated: %v", tc.name, r)
		}
	}
	// tools/list marks config tools disabled, operational ones not.
	descs := map[string]string{}
	for _, tool := range srv.tools() {
		descs[tool.Name] = tool.Description
	}
	if !strings.Contains(descs["update_config_file"], "currently disabled") ||
		!strings.Contains(descs["restore_config_backup"], "currently disabled") ||
		!strings.Contains(descs["get_config_file"], "currently disabled") {
		t.Fatalf("config tools should be marked disabled: %q / %q / %q",
			descs["update_config_file"], descs["restore_config_backup"], descs["get_config_file"])
	}
	if strings.Contains(descs["set_mode"], "currently disabled") {
		t.Fatalf("operational write must not be marked disabled: %q", descs["set_mode"])
	}
}

func TestConfigFalseRawReadDeniedRedactedOK(t *testing.T) {
	srv := setupConfigServer(t, true)
	appendSettings(t, srv, "mcp_allow_config_write=\"false\"\n")
	if _, err := srv.toolGetConfigFile(context.Background(),
		map[string]any{"target": "core", "redact": false}); err == nil ||
		!strings.Contains(err.Error(), "mcp_allow_config_write") {
		t.Fatalf("raw read should be denied with config=false: %v", err)
	}
	got, err := srv.toolGetConfigFile(context.Background(),
		map[string]any{"target": "core", "redact": true})
	if err != nil {
		t.Fatalf("redacted read should work: %v", err)
	}
	if strings.Contains(got.(map[string]any)["content"].(string), "ctrl-secret-123") {
		t.Fatal("redacted read leaked secret")
	}
}

func TestOverviewAndHealthzExposeConfigWrite(t *testing.T) {
	srv, _ := setupTestServer(t, true)
	appendSettings(t, srv, "mcp_allow_config_write=\"bogus\"\n")
	ov, err := srv.toolGetOverview(context.Background(), map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	m := ov.(map[string]any)
	if m["mcp_allow_write"] != true || m["mcp_allow_config_write"] != true ||
		m["config_write_setting"] != "inherit" || m["config_write_warning"] == "" {
		t.Fatalf("overview fields wrong: %v", m)
	}
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Authorization", "Bearer "+srv.token)
	rec := httptest.NewRecorder()
	srv.handler().ServeHTTP(rec, req)
	var hz map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &hz); err != nil {
		t.Fatal(err)
	}
	if hz["allow_write"] != true || hz["allow_config_write"] != true ||
		hz["config_write_setting"] != "inherit" || hz["config_write_warning"] == "" {
		t.Fatalf("healthz fields wrong: %v", hz)
	}
}

// --- get_health ---

func healthStatuses(t *testing.T, srv *Server) (string, map[string]healthCheck) {
	t.Helper()
	out, err := srv.toolGetHealth(context.Background(), map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	statuses := map[string]healthCheck{}
	for _, c := range m["checks"].([]healthCheck) {
		statuses[c.Name] = c
	}
	return m["overall"].(string), statuses
}

func TestGetHealthPassWarnFail(t *testing.T) {
	srv, _ := setupTestServer(t, true) // tun + tailscale_enable=true
	// Core pid = this test process, with a fake /proc cmdline
	// matching the core binary (corePid validates cmdline, mcp35).
	srv.procRoot = t.TempDir()
	mustWrite(t, filepath.Join(srv.procRoot, fmt.Sprint(os.Getpid()), "cmdline"),
		"/data/adb/box/bin/mihomo\x00-d\x00/data/adb/box/mihomo\x00", 0o644)
	mustWrite(t, filepath.Join(srv.paths.runDir(), "box.pid"),
		fmt.Sprintf("%d\n", os.Getpid()), 0o644)
	// Oversize core log -> warn.
	mustWrite(t, filepath.Join(srv.paths.runDir(), "mihomo.log"),
		strings.Repeat("x", (8<<20)+1), 0o644)

	badRules := true
	srv.runner = func(_ context.Context, path string, args ...string) (string, error) {
		switch filepath.Base(path) {
		case "tailscale":
			return `{"BackendState":"Running"}`, nil
		case "ip":
			if strings.Join(args, " ") == "rule show pref 99" {
				return "99:\tfrom all fwmark 0x3000000/0x3000000 lookup 2025\n", nil
			}
			if strings.Join(args, " ") == "route show table 2025" {
				return "default dev meta scope link\n", nil
			}
			if badRules {
				return "0:\tfrom all lookup local\n5210:\tfrom all fwmark 0x80000/0xff0000 lookup main\n5270:\tfrom all lookup 52\n", nil
			}
			return "0:\tfrom all lookup local\n5200:\tfrom all fwmark 0x80000/0xff0000 goto 10000\n5210:\tfrom all fwmark 0x80000/0xff0000 lookup main\n5270:\tfrom all lookup 52\n", nil
		case "iptables", "ip6tables":
			joined := strings.Join(args, " ")
			switch {
			case strings.Contains(joined, "-S PREROUTING"):
				return "-P PREROUTING ACCEPT\n-A PREROUTING -j BOX_TUN_BYPASS_PRE\n", nil
			case strings.Contains(joined, "-S OUTPUT"):
				return "-P OUTPUT ACCEPT\n-A OUTPUT -j BOX_TUN_BYPASS_OUT\n", nil
			default:
				return "-N BOX_TUN_BYPASS_PRE\n-A BOX_TUN_BYPASS_PRE -d 100.64.0.0/10 -j RETURN\n", nil
			}
		}
		return "", fmt.Errorf("unexpected command %s %v", path, args)
	}

	overall, st := healthStatuses(t, srv)
	if overall != "fail" || st["ip_rules"].Status != "fail" {
		t.Fatalf("bad ip rules should fail overall: %s %+v", overall, st["ip_rules"])
	}
	if st["core_process"].Status != "pass" || st["controller"].Status != "pass" ||
		st["tailscale"].Status != "pass" || st["tun_bypass"].Status != "pass" ||
		st["write_permissions"].Status != "pass" {
		t.Fatalf("expected passes: %+v", st)
	}
	if st["tailscale_monitor"].Status != "warn" {
		t.Fatalf("missing monitor should warn: %+v", st["tailscale_monitor"])
	}
	if st["log_size_core"].Status != "warn" {
		t.Fatalf("oversize core log should warn: %+v", st["log_size_core"])
	}

	badRules = false
	overall, st = healthStatuses(t, srv)
	if st["ip_rules"].Status != "pass" || overall != "warn" {
		t.Fatalf("fixed rules: overall=%s ip=%+v (warn from monitor/log)", overall, st["ip_rules"])
	}
}

func TestGetHealthSkipsAndCommandFailure(t *testing.T) {
	srv, _ := setupTestServer(t, false)
	// xray + tproxy + tailscale off: controller/tailscale/ip/tun skip.
	settings := "bin_name=\"xray\"\nnetwork_mode=\"tproxy\"\nmcp_enable=\"true\"\ntailscale_enable=\"false\"\n"
	mustWrite(t, srv.paths.settingsPath(), settings, 0o644)
	_, st := healthStatuses(t, srv)
	for _, name := range []string{"controller", "tailscale", "tailscale_monitor", "ip_rules", "tun_bypass"} {
		if st[name].Status != "skip" {
			t.Fatalf("%s should skip: %+v", name, st[name])
		}
	}

	// Command unavailable -> warn, not fail/crash.
	srv2, _ := setupTestServer(t, true)
	mustWrite(t, filepath.Join(srv2.paths.runDir(), "box.pid"),
		fmt.Sprintf("%d\n", os.Getpid()), 0o644)
	srv2.runner = func(_ context.Context, path string, args ...string) (string, error) {
		if filepath.Base(path) == "tailscale" {
			return `{"BackendState":"Running"}`, nil
		}
		return "", fmt.Errorf("exec: %q: executable file not found", path)
	}
	_, st = healthStatuses(t, srv2)
	if st["ip_rules"].Status != "warn" || st["tun_bypass"].Status != "warn" {
		t.Fatalf("command failure should warn: ip=%+v tun=%+v", st["ip_rules"], st["tun_bypass"])
	}

	// Missing TUN chain -> fail.
	srv2.runner = func(_ context.Context, path string, args ...string) (string, error) {
		switch filepath.Base(path) {
		case "tailscale":
			return `{"BackendState":"Running"}`, nil
		case "ip":
			return "5200:\tfrom all fwmark 0x80000/0xff0000 goto 10000\n5270:\tfrom all lookup 52\n", nil
		default:
			return "iptables: No chain/target/match by that name.", fmt.Errorf("exit status 1")
		}
	}
	overall, st := healthStatuses(t, srv2)
	if st["tun_bypass"].Status != "fail" || overall != "fail" {
		t.Fatalf("missing TUN chain should fail: %s %+v", overall, st["tun_bypass"])
	}
}

// --- log rotation ---

func inodeOf(t *testing.T, path string) uint64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t).Ino
}

func TestLogRotationRenameAndCopyTruncate(t *testing.T) {
	dir := t.TempDir()
	big := strings.Repeat("a", logRotateMaxBytes+10)

	// Rename rotation (audit style): generations shift, keep=2.
	audit := filepath.Join(dir, "mcp-audit.log")
	mustWrite(t, audit, big, 0o600)
	mustWrite(t, audit+".1", "gen1", 0o600)
	mustWrite(t, audit+".2", "gen2-old", 0o600)
	if !rotateLogRename(audit) {
		t.Fatal("rename rotation should trigger at cap")
	}
	if _, err := os.Stat(audit); !os.IsNotExist(err) {
		t.Fatal("audit should be renamed away")
	}
	if data, _ := os.ReadFile(audit + ".1"); len(data) != len(big) {
		t.Fatal(".1 should hold rotated content")
	}
	if data, _ := os.ReadFile(audit + ".2"); string(data) != "gen1" {
		t.Fatalf(".2 should hold previous .1, got %q", data)
	}
	if fi, _ := os.Stat(audit + ".1"); fi.Mode().Perm() != 0o600 {
		t.Fatalf("rotated mode = %o, want 600", fi.Mode().Perm())
	}

	// Copytruncate (daemon style): inode and mode preserved,
	// content moved to .1, file truncated to 0.
	daemon := filepath.Join(dir, "mcp.log")
	mustWrite(t, daemon, big, 0o640)
	ino := inodeOf(t, daemon)
	if !rotateLogCopyTruncate(daemon) {
		t.Fatal("copytruncate should trigger at cap")
	}
	if inodeOf(t, daemon) != ino {
		t.Fatal("copytruncate must preserve inode for O_APPEND writers")
	}
	if fi, _ := os.Stat(daemon); fi.Size() != 0 || fi.Mode().Perm() != 0o640 {
		t.Fatalf("after copytruncate size=%d mode=%o", fi.Size(), fi.Mode().Perm())
	}
	if data, _ := os.ReadFile(daemon + ".1"); len(data) != len(big) {
		t.Fatal(".1 should hold copied content")
	}
	if fi, _ := os.Stat(daemon + ".1"); fi.Mode().Perm() != 0o640 {
		t.Fatalf(".1 mode = %o, want 640", fi.Mode().Perm())
	}

	// Below cap: no rotation either way.
	small := filepath.Join(dir, "small.log")
	mustWrite(t, small, "tiny\n", 0o644)
	if rotateLogRename(small) || rotateLogCopyTruncate(small) {
		t.Fatal("small log must not rotate")
	}
	if _, err := os.Stat(small + ".1"); !os.IsNotExist(err) {
		t.Fatal("small log gained a generation")
	}
}

func TestAuditLineRotates(t *testing.T) {
	srv := setupConfigServer(t, true)
	mustWrite(t, srv.paths.auditPath(), strings.Repeat("b", logRotateMaxBytes+1), 0o600)
	srv.auditLine("2099-01-01T00:00:00Z write tool=test")
	data, err := os.ReadFile(srv.paths.auditPath())
	if err != nil || !strings.Contains(string(data), "tool=test") || len(data) > 1024 {
		t.Fatalf("new audit log wrong: %v %q", err, data)
	}
	if fi, _ := os.Stat(srv.paths.auditPath() + ".1"); fi.Size() < logRotateMaxBytes {
		t.Fatal("rotated audit .1 missing/short")
	}
	if fi, _ := os.Stat(srv.paths.auditPath()); fi.Mode().Perm() != 0o600 {
		t.Fatalf("audit mode = %o, want 600", fi.Mode().Perm())
	}
}

// --- auth rate limiting ---

func authRequest(srv *Server, remoteAddr, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.RemoteAddr = remoteAddr
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	srv.handler().ServeHTTP(rec, req)
	return rec
}

func TestAuthRateLimit(t *testing.T) {
	srv, _ := setupTestServer(t, false)
	now := time.Now()
	srv.authLimiter.now = func() time.Time { return now }
	ip := "100.100.1.2:12345"

	// 20 bad-token failures: each 401, the 20th trips the limit.
	for i := 0; i < authFailLimit; i++ {
		if rec := authRequest(srv, ip, "wrong-token"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d code = %d, want 401", i+1, rec.Code)
		}
	}
	// Now even the correct token from this IP is 429 + Retry-After.
	rec := authRequest(srv, ip, srv.token)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("blocked code = %d retry-after=%q", rec.Code, rec.Header().Get("Retry-After"))
	}
	// A different IP is unaffected.
	if rec := authRequest(srv, "100.100.1.3:12345", srv.token); rec.Code != http.StatusOK {
		t.Fatalf("other IP code = %d, want 200", rec.Code)
	}
	// Audit bounded: 1 verbatim failure + 1 summary, no token leak.
	audit, _ := os.ReadFile(srv.paths.auditPath())
	if n := strings.Count(string(audit), "auth-failure"); n != 1 {
		t.Fatalf("auth-failure audit lines = %d, want 1:\n%s", n, audit)
	}
	if n := strings.Count(string(audit), "auth-rate-limit"); n != 1 {
		t.Fatalf("auth-rate-limit audit lines = %d, want 1:\n%s", n, audit)
	}
	if strings.Contains(string(audit), "wrong-token") || strings.Contains(string(audit), srv.token) {
		t.Fatalf("audit leaked token:\n%s", audit)
	}
	// After the block expires the correct token works again.
	now = now.Add(authBlockDuration + time.Second)
	if rec := authRequest(srv, ip, srv.token); rec.Code != http.StatusOK {
		t.Fatalf("after block code = %d, want 200", rec.Code)
	}
}

func TestAuthSuccessClearsAndAllowlistCounts(t *testing.T) {
	srv, _ := setupTestServer(t, false)
	ip := "100.100.9.9:12345"
	// 19 failures, success clears, 19 more failures: never blocked.
	for round := 0; round < 2; round++ {
		for i := 0; i < authFailLimit-1; i++ {
			authRequest(srv, ip, "wrong-token")
		}
		if rec := authRequest(srv, ip, srv.token); rec.Code != http.StatusOK {
			t.Fatalf("round %d success code = %d (counter not cleared?)", round, rec.Code)
		}
	}
	// Source outside allowlist also counts toward the limit.
	lan := "192.168.1.50:12345"
	for i := 0; i < authFailLimit; i++ {
		if rec := authRequest(srv, lan, srv.token); rec.Code != http.StatusForbidden {
			t.Fatalf("allowlist failure %d code = %d, want 403", i+1, rec.Code)
		}
	}
	if rec := authRequest(srv, lan, srv.token); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("allowlist spray should end in 429, got %d", rec.Code)
	}
}
