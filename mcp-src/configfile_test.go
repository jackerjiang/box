package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testMihomoConfig = `mixed-port: 1080
external-controller: 127.0.0.1:19090
secret: "ctrl-secret-123"
mode: rule
proxy-providers:
  sub1:
    type: http
    url: "https://provider.example.com/link/TOKENPATH123?token=querysecret456"
    path: ./providers/sub1.yaml
    health-check:
      url: https://www.gstatic.com/generate_204
proxies:
  - name: node1
    type: vmess
    server: example.com
    uuid: 11111111-2222-3333-4444-555555555555
    password: "p@ss w0rd!"
  - name: node2
    type: ss
    password: plainpassword789
rules:
  - MATCH,DIRECT
`

// setupConfigServer builds a Server over a temp mihomo dir with a mihomo
// config and a fake core binary acting as validator: it fails when the
// candidate file contains "BROKEN" and echoes the file content in its
// output (to prove validator output is scrubbed of secrets).
func setupConfigServer(t *testing.T, allowWrite bool) *Server {
	t.Helper()
	mihomoDir := t.TempDir()
	modDir := t.TempDir()
	settings := fmt.Sprintf(`
bin_name="mihomo"
bin_path="${mihomo_dir}/bin/mihomo"
name_mihomo_config="config.yaml"
mihomo_config="${mihomo_dir}/mihomo/${name_mihomo_config}"
subscription_url_mihomo=("https://sub.example.com/abc?token=subsecret111")
githubtoken="ghp_secretvalue123456"
mcp_enable="true"
mcp_allow_write="%v"
`, allowWrite)
	mustWrite(t, filepath.Join(mihomoDir, "settings.ini"), settings, 0o644)
	mustWrite(t, filepath.Join(mihomoDir, "mihomo", "config.yaml"), testMihomoConfig, 0o640)
	fakeCore := "#!/bin/sh\n" +
		"for a in \"$@\"; do last=\"$a\"; done\n" +
		"if grep -q BROKEN \"$last\"; then echo \"invalid config:\"; cat \"$last\"; exit 1; fi\n" +
		"echo \"configuration file test is successful\"\n"
	mustWrite(t, filepath.Join(mihomoDir, "bin", "mihomo"), fakeCore, 0o755)
	if err := os.MkdirAll(filepath.Join(mihomoDir, "run"), 0o755); err != nil {
		t.Fatal(err)
	}
	paths := Paths{MihomoDir: mihomoDir, ModuleDir: modDir,
		ScriptsDir: filepath.Join(mihomoDir, "scripts")}
	cfg, err := mcpConfigFromSettings(parseSettings(settings))
	if err != nil {
		t.Fatal(err)
	}
	srv := newServer(paths, cfg, "test-token-1234567890")
	srv.coreUpCheck = func() bool { return true }
	return srv
}

func mustWrite(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func TestRedactConfigRoundTrip(t *testing.T) {
	redacted, mapping := redactConfig(testMihomoConfig, "core")
	for _, leak := range []string{
		"ctrl-secret-123", "TOKENPATH123", "querysecret456",
		"11111111-2222-3333-4444-555555555555", "p@ss w0rd!", "plainpassword789",
	} {
		if strings.Contains(redacted, leak) {
			t.Fatalf("redaction leaked %q:\n%s", leak, redacted)
		}
	}
	// Host stays visible, health-check URL untouched.
	if !strings.Contains(redacted, "https://provider.example.com/__MIHOMO_REDACTED_") {
		t.Fatalf("provider host not visible:\n%s", redacted)
	}
	if !strings.Contains(redacted, "https://www.gstatic.com/generate_204") {
		t.Fatalf("health-check URL should not be masked:\n%s", redacted)
	}
	// Round trip restores the original exactly.
	restored, count, err := restorePlaceholders(redacted, mapping)
	if err != nil {
		t.Fatal(err)
	}
	if restored != testMihomoConfig {
		t.Fatalf("round trip mismatch (restored %d):\n%s", count, restored)
	}
	if count != len(mapping) || count == 0 {
		t.Fatalf("restored count = %d, mapping = %d", count, len(mapping))
	}
	// Deterministic: same input, same placeholders.
	again, _ := redactConfig(testMihomoConfig, "core")
	if again != redacted {
		t.Fatal("redaction not deterministic")
	}
	// Long token-like url path masked even without query.
	longPath := "url: https://sub.example.com/abcdefghijklmnopqrstuvwxyz0123456789\n"
	r2, m2 := redactConfig(longPath, "core")
	if strings.Contains(r2, "abcdefghijklmnopqrstuvwxyz") || len(m2) != 1 {
		t.Fatalf("long url path not masked: %s", r2)
	}
	// Unknown placeholder rejected.
	if _, _, err := restorePlaceholders("x __MIHOMO_REDACTED_99__ y", mapping); err == nil {
		t.Fatal("unknown placeholder should error")
	}
}

func TestRedactSettingsAndJSON(t *testing.T) {
	settings := "bin_name=\"mihomo\"\ngithubtoken=\"ghp_secretvalue123456\"\n" +
		"subscription_url_mihomo=(\"https://sub.example.com/abc?token=subsecret111\")\n" +
		"mcp_listen=\"0.0.0.0:9979\"\n"
	redacted, mapping := redactConfig(settings, "settings")
	for _, leak := range []string{"ghp_secretvalue123456", "subsecret111"} {
		if strings.Contains(redacted, leak) {
			t.Fatalf("settings redaction leaked %q:\n%s", leak, redacted)
		}
	}
	if !strings.Contains(redacted, `mcp_listen="0.0.0.0:9979"`) {
		t.Fatalf("non-sensitive setting masked:\n%s", redacted)
	}
	restored, _, err := restorePlaceholders(redacted, mapping)
	if err != nil || restored != settings {
		t.Fatalf("settings round trip failed: %v\n%s", err, restored)
	}

	// JSON-form mihomo config: secret/uuid/password keys redact too.
	jsonCfg := `{"external-controller":"127.0.0.1:9090","secret":"jsonsecret1",` +
		`"proxies":[{"type":"vless","uuid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","password":"jsonpass1"}]}`
	redacted, mapping = redactConfig(jsonCfg, "core")
	for _, leak := range []string{"jsonsecret1", "aaaaaaaa-bbbb", "jsonpass1"} {
		if strings.Contains(redacted, leak) {
			t.Fatalf("JSON redaction leaked %q:\n%s", leak, redacted)
		}
	}
	restored, _, err = restorePlaceholders(redacted, mapping)
	if err != nil || restored != jsonCfg {
		t.Fatalf("JSON round trip failed: %v\n%s", err, restored)
	}
}

func TestGetUpdateConfigFileFlow(t *testing.T) {
	srv := setupConfigServer(t, true)
	ctx := context.Background()

	got, err := srv.toolGetConfigFile(ctx, map[string]any{"target": "core"})
	if err != nil {
		t.Fatal(err)
	}
	out := got.(map[string]any)
	if out["redacted"] != true || out["redacted_count"].(int) == 0 {
		t.Fatalf("expected redacted output: %v", out)
	}
	if out["sha256"] != sha256Hex([]byte(testMihomoConfig)) {
		t.Fatalf("sha256 mismatch: %v", out["sha256"])
	}
	content := out["content"].(string)
	if strings.Contains(content, "ctrl-secret-123") {
		t.Fatal("secret leaked in get_config_file")
	}

	// Edit a harmless field, keep placeholders, write back.
	edited := strings.Replace(content, "mixed-port: 1080", "mixed-port: 1081", 1)
	res, err := srv.toolUpdateConfigFile(ctx, map[string]any{
		"target": "core", "content": edited})
	if err != nil {
		t.Fatal(err)
	}
	r := res.(map[string]any)
	if r["ok"] != true || r["validation"] != "passed" {
		t.Fatalf("update result: %v", r)
	}
	if r["placeholders_restored"].(int) == 0 {
		t.Fatalf("placeholders not restored: %v", r)
	}
	onDisk, _ := os.ReadFile(filepath.Join(srv.paths.MihomoDir, "mihomo", "config.yaml"))
	if !strings.Contains(string(onDisk), "mixed-port: 1081") ||
		!strings.Contains(string(onDisk), "ctrl-secret-123") ||
		!strings.Contains(string(onDisk), "TOKENPATH123") {
		t.Fatalf("on-disk config wrong:\n%s", onDisk)
	}
	// Mode preserved (was 0640).
	fi, _ := os.Stat(filepath.Join(srv.paths.MihomoDir, "mihomo", "config.yaml"))
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %o, want 640", fi.Mode().Perm())
	}
	// Backup created with pre-edit content, 0600.
	backupName := r["backup"].(string)
	if backupName == "" {
		t.Fatal("no backup name in result")
	}
	bdata, err := os.ReadFile(filepath.Join(srv.paths.configBackupDir(), backupName))
	if err != nil || string(bdata) != testMihomoConfig {
		t.Fatalf("backup content wrong: %v", err)
	}
	bfi, _ := os.Stat(filepath.Join(srv.paths.configBackupDir(), backupName))
	if bfi.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode = %o, want 600", bfi.Mode().Perm())
	}
	// Audit log has hashes, never content/secrets.
	audit, _ := os.ReadFile(srv.paths.auditPath())
	if !strings.Contains(string(audit), "config-write target=core") ||
		strings.Contains(string(audit), "ctrl-secret-123") {
		t.Fatalf("audit log wrong:\n%s", audit)
	}
}

func TestUpdateValidationFailureLeavesFileUntouched(t *testing.T) {
	srv := setupConfigServer(t, true)
	ctx := context.Background()
	got, _ := srv.toolGetConfigFile(ctx, map[string]any{"target": "core"})
	content := got.(map[string]any)["content"].(string)
	broken := content + "\nBROKEN: [unclosed\n"
	_, err := srv.toolUpdateConfigFile(ctx, map[string]any{
		"target": "core", "content": broken})
	if err == nil {
		t.Fatal("broken config should be rejected")
	}
	// Validator echoed the file; error must not leak restored secrets.
	if strings.Contains(err.Error(), "ctrl-secret-123") ||
		strings.Contains(err.Error(), "TOKENPATH123") {
		t.Fatalf("validator output leaked secret:\n%s", err)
	}
	onDisk, _ := os.ReadFile(filepath.Join(srv.paths.MihomoDir, "mihomo", "config.yaml"))
	if string(onDisk) != testMihomoConfig {
		t.Fatal("file modified despite validation failure")
	}
	// No backup taken for a rejected write, no temp files left.
	backups, _ := srv.listBackups("core")
	if len(backups) != 0 {
		t.Fatalf("backup created for rejected write: %v", backups)
	}
	entries, _ := os.ReadDir(filepath.Join(srv.paths.MihomoDir, "mihomo"))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".mcp-config-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
	// Unknown placeholder rejected before validation.
	if _, err := srv.toolUpdateConfigFile(ctx, map[string]any{
		"target": "core", "content": "secret: __MIHOMO_REDACTED_42__\n"}); err == nil {
		t.Fatal("unknown placeholder should be rejected")
	}
}

func TestConfigWriteGateAndRawReadAudit(t *testing.T) {
	srv := setupConfigServer(t, false) // allowWrite=false
	// Write tools denied at callTool level.
	result, rpcErr := srv.callTool(context.Background(), []byte(
		`{"name":"update_config_file","arguments":{"target":"core","content":"mode: rule\n"}}`))
	if rpcErr != nil {
		t.Fatal(rpcErr.Message)
	}
	if result.(map[string]any)["isError"] != true {
		t.Fatalf("write should be denied: %v", result)
	}
	// mcp7: raw (unredacted) read is a config-level permission.
	// With allowWrite=false it is refused; redacted read still works.
	if _, err := srv.toolGetConfigFile(context.Background(),
		map[string]any{"target": "core", "redact": false}); err == nil {
		t.Fatal("raw read should be denied when allow_write=false")
	}
	if _, err := srv.toolGetConfigFile(context.Background(),
		map[string]any{"target": "core", "redact": true}); err != nil {
		t.Fatalf("redacted read should work read-only: %v", err)
	}
	// With allowWrite=true + inherit (mcp6 behavior) raw read works
	// and is audited without content.
	srv = setupConfigServer(t, true)
	got, err := srv.toolGetConfigFile(context.Background(),
		map[string]any{"target": "core", "redact": false})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.(map[string]any)["content"].(string), "ctrl-secret-123") {
		t.Fatal("raw read should return original content")
	}
	audit, _ := os.ReadFile(srv.paths.auditPath())
	if !strings.Contains(string(audit), "config-raw-read target=core") ||
		strings.Contains(string(audit), "ctrl-secret-123") {
		t.Fatalf("raw-read audit wrong:\n%s", audit)
	}
}

func TestSettingsTargetAndSizeCap(t *testing.T) {
	srv := setupConfigServer(t, true)
	ctx := context.Background()
	got, err := srv.toolGetConfigFile(ctx, map[string]any{"target": "settings"})
	if err != nil {
		t.Fatal(err)
	}
	content := got.(map[string]any)["content"].(string)
	if strings.Contains(content, "ghp_secretvalue123456") ||
		strings.Contains(content, "subsecret111") {
		t.Fatalf("settings secrets leaked:\n%s", content)
	}
	edited := strings.Replace(content, `mcp_allow_write="true"`, `mcp_allow_write="false"`, 1)
	if _, err := srv.toolUpdateConfigFile(ctx, map[string]any{
		"target": "settings", "content": edited}); err != nil {
		t.Fatal(err)
	}
	onDisk, _ := os.ReadFile(srv.paths.settingsPath())
	if !strings.Contains(string(onDisk), `mcp_allow_write="false"`) ||
		!strings.Contains(string(onDisk), "ghp_secretvalue123456") {
		t.Fatalf("settings on disk wrong:\n%s", onDisk)
	}
	// Broken shell syntax rejected (settings is a sourced shell
	// script; non-assignment shell lines are fine, see mcp21 tests).
	if _, err := srv.toolUpdateConfigFile(ctx, map[string]any{
		"target": "settings", "content": "if then fi\n"}); err == nil {
		t.Fatal("broken shell settings should be rejected")
	}
	// Size cap on write.
	big := strings.Repeat("a", configMaxBytes+1)
	if _, err := srv.toolUpdateConfigFile(ctx, map[string]any{
		"target": "core", "content": big}); err == nil {
		t.Fatal("oversize content should be rejected")
	}
	// Size cap on read.
	mustWrite(t, filepath.Join(srv.paths.MihomoDir, "mihomo", "config.yaml"),
		strings.Repeat("#\n", configMaxBytes), 0o644)
	if _, err := srv.toolGetConfigFile(ctx, map[string]any{"target": "core"}); err == nil {
		t.Fatal("oversize file read should be rejected")
	}
}

func TestBackupPruneAndRestore(t *testing.T) {
	srv := setupConfigServer(t, true)
	ctx := context.Background()
	// Create more backups than the keep count via repeated updates.
	for i := 0; i < configBackupsKeep+3; i++ {
		content := strings.Replace(testMihomoConfig, "mixed-port: 1080",
			fmt.Sprintf("mixed-port: %d", 2000+i), 1)
		if _, err := srv.toolUpdateConfigFile(ctx, map[string]any{
			"target": "core", "content": content}); err != nil {
			t.Fatal(err)
		}
	}
	backups, err := srv.listBackups("core")
	if err != nil {
		t.Fatal(err)
	}
	if len(backups) != configBackupsKeep {
		t.Fatalf("backups = %d, want %d", len(backups), configBackupsKeep)
	}
	// Restore the newest backup (content before last update: port 2011).
	newest := backups[0]["name"].(string)
	res, err := srv.toolRestoreConfigBackup(ctx, map[string]any{"name": newest})
	if err != nil {
		t.Fatal(err)
	}
	if res.(map[string]any)["restored_from"] != newest {
		t.Fatalf("restore result: %v", res)
	}
	onDisk, _ := os.ReadFile(filepath.Join(srv.paths.MihomoDir, "mihomo", "config.yaml"))
	if !strings.Contains(string(onDisk), "mixed-port: 2011") {
		t.Fatalf("restored content wrong:\n%s", onDisk)
	}
	// Path traversal / bogus names rejected.
	for _, name := range []string{"../settings.ini", "core-../../etc", "nope", "settings-20261228-120000/../x"} {
		if _, err := srv.toolRestoreConfigBackup(ctx, map[string]any{"name": name}); err == nil {
			t.Fatalf("backup name %q should be rejected", name)
		}
	}
}

func TestReloadRollback(t *testing.T) {
	srv := setupConfigServer(t, true)
	ctx := context.Background()
	restarts := 0
	srv.runner = func(_ context.Context, path string, args ...string) (string, error) {
		if filepath.Base(path) == "mihomo.service" {
			restarts++
			return "restarted", nil
		}
		// validator: reuse fake-core behavior via shell is overkill;
		// accept everything here.
		return "ok", nil
	}
	// Core never comes up after reload -> rollback to backup.
	srv.coreUpCheck = func() bool { return false }
	oldTimeout := coreUpTimeout
	coreUpTimeout = 100 * time.Millisecond
	defer func() { coreUpTimeout = oldTimeout }()
	edited := strings.Replace(testMihomoConfig, "mixed-port: 1080", "mixed-port: 1082", 1)
	res, err := srv.toolUpdateConfigFile(ctx, map[string]any{
		"target": "core", "content": edited, "reload": true})
	if err != nil {
		t.Fatal(err)
	}
	r := res.(map[string]any)
	if r["ok"] != false || r["rolled_back"] != true {
		t.Fatalf("expected rollback: %v", r)
	}
	onDisk, _ := os.ReadFile(filepath.Join(srv.paths.MihomoDir, "mihomo", "config.yaml"))
	if string(onDisk) != testMihomoConfig {
		t.Fatalf("rollback did not restore original:\n%s", onDisk)
	}
	if restarts != 2 {
		t.Fatalf("restarts = %d, want 2 (reload + rollback)", restarts)
	}
}
