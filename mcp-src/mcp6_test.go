package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func configPath(srv *Server) string {
	return filepath.Join(srv.paths.BoxDir, "mihomo", "config.yaml")
}

func backupCount(t *testing.T, srv *Server) int {
	t.Helper()
	entries, err := os.ReadDir(srv.paths.configBackupDir())
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

func TestExpectedSHA256(t *testing.T) {
	srv := setupConfigServer(t, true)
	ctx := context.Background()
	current := sha256Hex([]byte(testMihomoConfig))
	edited := strings.Replace(testMihomoConfig, "mixed-port: 1080", "mixed-port: 1081", 1)

	// Format errors are rejected explicitly.
	for _, bad := range []string{"xyz", "abc123", strings.Repeat("g", 64)} {
		if _, err := srv.toolUpdateConfigFile(ctx, map[string]any{
			"target": "core", "content": edited, "expected_sha256": bad,
		}); err == nil || !strings.Contains(err.Error(), "格式错误") {
			t.Fatalf("bad expected_sha256 %q: err=%v", bad, err)
		}
	}
	if _, err := srv.toolUpdateConfigFile(ctx, map[string]any{
		"target": "core", "content": edited, "expected_sha256": 123,
	}); err == nil {
		t.Fatal("non-string expected_sha256 accepted")
	}

	// Mismatch: rejected before validation/backup/write, error
	// carries the current sha256.
	stale := sha256Hex([]byte("some older content"))
	_, err := srv.toolUpdateConfigFile(ctx, map[string]any{
		"target": "core", "content": edited, "expected_sha256": stale,
	})
	if err == nil || !strings.Contains(err.Error(), current) {
		t.Fatalf("mismatch err = %v, want current sha %s", err, current)
	}
	onDisk, _ := os.ReadFile(configPath(srv))
	if string(onDisk) != testMihomoConfig {
		t.Fatal("file changed on expected_sha256 mismatch")
	}
	if n := backupCount(t, srv); n != 0 {
		t.Fatalf("backups = %d after mismatch, want 0", n)
	}

	// Match (uppercase accepted): write proceeds.
	res, err := srv.toolUpdateConfigFile(ctx, map[string]any{
		"target": "core", "content": edited, "expected_sha256": strings.ToUpper(current),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.(map[string]any)["ok"] != true {
		t.Fatalf("match write not ok: %v", res)
	}
	onDisk, _ = os.ReadFile(configPath(srv))
	if string(onDisk) != edited {
		t.Fatal("matched write did not land")
	}
}

func TestDryRun(t *testing.T) {
	srv := setupConfigServer(t, true)
	ctx := context.Background()
	edited := strings.Replace(testMihomoConfig, "mixed-port: 1080", "mixed-port: 1081", 1)

	res, err := srv.toolUpdateConfigFile(ctx, map[string]any{
		"target": "core", "content": edited, "dry_run": true, "reload": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	r := res.(map[string]any)
	if r["dry_run"] != true || r["would_write"] != true {
		t.Fatalf("dry_run result: %v", r)
	}
	diff := r["diff"].(string)
	if !strings.Contains(diff, "mixed-port: 1081") || !strings.Contains(diff, "mixed-port: 1080") {
		t.Fatalf("diff missing port change:\n%s", diff)
	}
	// No secret from the config may appear in the diff.
	for _, line := range strings.Split(testMihomoConfig, "\n") {
		for _, key := range []string{"secret: ", "password: ", "uuid: "} {
			if strings.HasPrefix(strings.TrimSpace(line), key) {
				val := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), key))
				if len(val) >= 8 && strings.Contains(diff, val) {
					t.Fatalf("diff leaks %s value", key)
				}
			}
		}
	}
	if strings.Contains(diff, "TOKENPATH123") || strings.Contains(diff, "provider.example.com/link") {
		t.Fatalf("diff leaks subscription URL:\n%s", diff)
	}
	onDisk, _ := os.ReadFile(configPath(srv))
	if string(onDisk) != testMihomoConfig {
		t.Fatal("dry_run wrote the file")
	}
	if n := backupCount(t, srv); n != 0 {
		t.Fatalf("dry_run created %d backups", n)
	}
	reload := r["reload"].(map[string]any)
	if reload["performed"] != false {
		t.Fatalf("dry_run reload performed: %v", reload)
	}
	// Audit records hashes/result only, never diff content.
	audit, err := os.ReadFile(filepath.Join(srv.paths.runDir(), "mcp-audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(audit), "dry-run ok") {
		t.Fatalf("audit missing dry-run entry:\n%s", audit)
	}
	if strings.Contains(string(audit), "mixed-port") {
		t.Fatalf("audit leaks diff content:\n%s", audit)
	}
}

func TestDryRunValidationFailureAndSecretOnlyChange(t *testing.T) {
	srv := setupConfigServer(t, true)
	ctx := context.Background()

	broken := testMihomoConfig + "\nBROKEN: [unclosed\n"
	if _, err := srv.toolUpdateConfigFile(ctx, map[string]any{
		"target": "core", "content": broken, "dry_run": true,
	}); err == nil {
		t.Fatal("dry_run with broken config succeeded")
	} else if strings.Contains(err.Error(), "TOKENPATH123") {
		t.Fatalf("validation error leaks secret: %v", err)
	}
	onDisk, _ := os.ReadFile(configPath(srv))
	if string(onDisk) != testMihomoConfig || backupCount(t, srv) != 0 {
		t.Fatal("failed dry_run changed file or created backup")
	}

	// Secret-only change: diff must not show old or new secret.
	var secretLine string
	for _, line := range strings.Split(testMihomoConfig, "\n") {
		if strings.HasPrefix(line, "secret: ") {
			secretLine = line
		}
	}
	oldSecret := strings.TrimPrefix(secretLine, "secret: ")
	changed := strings.Replace(testMihomoConfig, secretLine, "secret: brand-new-secret-value-999", 1)
	res, err := srv.toolUpdateConfigFile(ctx, map[string]any{
		"target": "core", "content": changed, "dry_run": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	diff := res.(map[string]any)["diff"].(string)
	if strings.Contains(diff, oldSecret) || strings.Contains(diff, "brand-new-secret-value-999") {
		t.Fatalf("secret-only diff leaks:\n%s", diff)
	}
}

func reloadTestServer(t *testing.T, health func() (bool, string)) (*Server, *int) {
	t.Helper()
	srv := setupConfigServer(t, true)
	restarts := 0
	srv.runner = func(_ context.Context, path string, args ...string) (string, error) {
		if filepath.Base(path) == "box.service" {
			restarts++
			return "restarted", nil
		}
		return "ok", nil
	}
	srv.coreUpCheck = func() bool { return true }
	srv.controllerHealthCheck = func(context.Context) (bool, string) { return health() }
	return srv, &restarts
}

func TestReloadControllerHealthy(t *testing.T) {
	srv, restarts := reloadTestServer(t, func() (bool, string) { return true, "" })
	edited := strings.Replace(testMihomoConfig, "mixed-port: 1080", "mixed-port: 1082", 1)
	res, err := srv.toolUpdateConfigFile(context.Background(), map[string]any{
		"target": "core", "content": edited, "reload": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	r := res.(map[string]any)
	if r["ok"] != true || *restarts != 1 {
		t.Fatalf("healthy reload: ok=%v restarts=%d %v", r["ok"], *restarts, r)
	}
	reload := r["reload"].(map[string]any)
	if reload["controller_health_required"] != true ||
		reload["controller_health_before"] != "ok" ||
		reload["controller_health_after"] != "ok" {
		t.Fatalf("health fields: %v", reload)
	}
}

func TestReloadControllerUnhealthyRollsBack(t *testing.T) {
	calls := 0
	srv, restarts := reloadTestServer(t, func() (bool, string) {
		calls++
		if calls == 1 {
			return true, "" // healthy before write
		}
		return false, "connection refused" // dead after reload
	})
	oldTimeout := coreUpTimeout
	coreUpTimeout = 300 * time.Millisecond
	defer func() { coreUpTimeout = oldTimeout }()

	edited := strings.Replace(testMihomoConfig, "mixed-port: 1080", "mixed-port: 1082", 1)
	res, err := srv.toolUpdateConfigFile(context.Background(), map[string]any{
		"target": "core", "content": edited, "reload": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	r := res.(map[string]any)
	if r["ok"] != false || r["rolled_back"] != true {
		t.Fatalf("expected rollback: %v", r)
	}
	if reason, _ := r["rollback_reason"].(string); !strings.Contains(reason, "controller") {
		t.Fatalf("rollback_reason = %q", reason)
	}
	onDisk, _ := os.ReadFile(configPath(srv))
	if string(onDisk) != testMihomoConfig {
		t.Fatal("rollback did not restore original")
	}
	if *restarts != 2 {
		t.Fatalf("restarts = %d, want 2", *restarts)
	}
}

func TestReloadPreBrokenControllerDoesNotRollBack(t *testing.T) {
	srv, restarts := reloadTestServer(t, func() (bool, string) {
		return false, "connection refused" // broken before and after
	})
	edited := strings.Replace(testMihomoConfig, "mixed-port: 1080", "mixed-port: 1082", 1)
	res, err := srv.toolUpdateConfigFile(context.Background(), map[string]any{
		"target": "core", "content": edited, "reload": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	r := res.(map[string]any)
	if r["ok"] != true || r["rolled_back"] == true {
		t.Fatalf("pre-broken controller forced rollback: %v", r)
	}
	if *restarts != 1 {
		t.Fatalf("restarts = %d, want 1", *restarts)
	}
	reload := r["reload"].(map[string]any)
	if reload["controller_health_required"] != false ||
		reload["controller_health_before"] != "unhealthy" ||
		reload["controller_health_after"] != "unhealthy" {
		t.Fatalf("health fields: %v", reload)
	}
	onDisk, _ := os.ReadFile(configPath(srv))
	if string(onDisk) != edited {
		t.Fatal("new config not kept")
	}
}

// cacheReloadServer wires a mock controller recording cache/reload
// calls, with a core config on disk.
func cacheReloadServer(t *testing.T, allowWrite bool, dnsStatus int) (*Server, *[]string, *[]string) {
	t.Helper()
	srv, _ := setupTestServer(t, allowWrite)
	var calls []string
	var bodies []string
	mux := http.NewServeMux()
	mux.HandleFunc("/cache/dns/flush", func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		w.WriteHeader(dnsStatus)
	})
	mux.HandleFunc("/cache/fakeip/flush", func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/configs", func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.RequestURI())
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies = append(bodies, fmt.Sprint(body["path"]))
		w.WriteHeader(http.StatusNoContent)
	})
	controller := httptest.NewServer(mux)
	t.Cleanup(controller.Close)
	srv.paths.ControllerURL = controller.URL
	cfgDir := filepath.Join(srv.paths.BoxDir, "mihomo")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.yaml"),
		[]byte("mixed-port: 1080\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return srv, &calls, &bodies
}

func setBinName(t *testing.T, srv *Server, bin string) {
	t.Helper()
	path := filepath.Join(srv.paths.BoxDir, "settings.ini")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	updated := regexp.MustCompile(`bin_name="[^"]*"`).ReplaceAllString(string(data), `bin_name="`+bin+`"`)
	if err := os.WriteFile(path, []byte(updated), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestClearDNSCacheAndReloadConfig(t *testing.T) {
	srv, calls, bodies := cacheReloadServer(t, true, http.StatusNoContent)
	ctx := context.Background()

	res, err := srv.toolClearDNSCache(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.(map[string]any)["ok"] != true {
		t.Fatalf("clear_dns_cache: %v", res)
	}
	joined := strings.Join(*calls, ",")
	if !strings.Contains(joined, "POST /cache/dns/flush") ||
		!strings.Contains(joined, "POST /cache/fakeip/flush") {
		t.Fatalf("cache calls: %v", *calls)
	}

	res, err = srv.toolReloadConfig(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := res.(map[string]any)
	if r["ok"] != true || r["restarted"] != false {
		t.Fatalf("reload_config: %v", r)
	}
	joined = strings.Join(*calls, ",")
	if !strings.Contains(joined, "PUT /configs?force=true") {
		t.Fatalf("reload call missing: %v", *calls)
	}
	wantPath := filepath.Join(srv.paths.BoxDir, "mihomo", "config.yaml")
	if len(*bodies) != 1 || (*bodies)[0] != wantPath {
		t.Fatalf("reload path body = %v, want %s", *bodies, wantPath)
	}
}

func TestClearDNSCachePartialFailureAndUnsupported(t *testing.T) {
	// sing-box with old clash API: dns flush 404, fakeip ok.
	srv, _, _ := cacheReloadServer(t, true, http.StatusNotFound)
	setBinName(t, srv, "sing-box")
	res, err := srv.toolClearDNSCache(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	r := res.(map[string]any)
	if r["ok"] != false {
		t.Fatalf("partial failure reported ok: %v", r)
	}
	caches := r["caches"].([]any)
	dns := caches[0].(map[string]any)
	fakeip := caches[1].(map[string]any)
	if dns["ok"] != false || dns["error"] == nil || fakeip["ok"] != true {
		t.Fatalf("per-cache results: %v", caches)
	}

	// sing-box reload_config: explicit unsupported, no fake success.
	if _, err := srv.toolReloadConfig(context.Background(), nil); err == nil ||
		!strings.Contains(err.Error(), "no-op") {
		t.Fatalf("sing-box reload_config err = %v", err)
	}

	// xray: both unsupported.
	setBinName(t, srv, "xray")
	if _, err := srv.toolClearDNSCache(context.Background(), nil); err == nil ||
		!strings.Contains(err.Error(), "不支持") {
		t.Fatalf("xray clear_dns_cache err = %v", err)
	}
	if _, err := srv.toolReloadConfig(context.Background(), nil); err == nil ||
		!strings.Contains(err.Error(), "不支持") {
		t.Fatalf("xray reload_config err = %v", err)
	}
}

func TestNewWriteToolsGated(t *testing.T) {
	srv, calls, _ := cacheReloadServer(t, false, http.StatusNoContent)
	for _, name := range []string{"clear_dns_cache", "reload_config"} {
		result := toolCall(t, srv, name, `{}`)
		if result["isError"] != true {
			t.Fatalf("%s not gated when allow_write=false: %v", name, result)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("gated tools reached controller: %v", *calls)
	}
}
