package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// mcp22: settings.ini permission switches hot-reload on the next
// request; no MCP restart. Regression for the device report where
// hand-editing mcp_allow_config_write=false still showed inherit
// in get_health and config writes stayed allowed.

func healthzFields(t *testing.T, srv *Server) map[string]any {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Authorization", "Bearer "+srv.token)
	rec := httptest.NewRecorder()
	srv.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz code = %d body=%s", rec.Code, rec.Body.String())
	}
	var hz map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &hz); err != nil {
		t.Fatal(err)
	}
	return hz
}

func TestHotReloadConfigWriteFalse(t *testing.T) {
	srv, _ := setupTestServer(t, true) // allow_write=true, config inherit

	// Baseline: inherit, config write allowed.
	if hz := healthzFields(t, srv); hz["allow_config_write"] != true ||
		hz["config_write_setting"] != "inherit" {
		t.Fatalf("baseline healthz wrong: %v", hz)
	}

	// Hand-edit settings.ini; no restart.
	appendSettings(t, srv, "mcp_allow_config_write=\"false\"\n")

	// healthz / overview / get_health reflect the new value.
	if hz := healthzFields(t, srv); hz["allow_write"] != true ||
		hz["allow_config_write"] != false || hz["config_write_setting"] != "false" {
		t.Fatalf("healthz did not hot-reload: %v", hz)
	}
	ov, err := srv.toolGetOverview(context.Background(), map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if m := ov.(map[string]any); m["mcp_allow_config_write"] != false ||
		m["config_write_setting"] != "false" {
		t.Fatalf("overview did not hot-reload: %v", m)
	}
	_, st := healthStatuses(t, srv)
	if !strings.Contains(st["write_permissions"].Detail, "mcp_allow_config_write=false") ||
		!strings.Contains(st["write_permissions"].Detail, "解析后配置写=false") {
		t.Fatalf("get_health did not hot-reload: %+v", st["write_permissions"])
	}

	// Config write now gated, operational write still works,
	// tools/list marks config tools disabled.
	if r := callToolRaw(t, srv, "update_config_file",
		`{"target":"core","content":"mode: rule\n"}`); r["isError"] != true ||
		!strings.Contains(directToolText(r), "mcp_allow_config_write") {
		t.Fatalf("config write should be gated after hot reload: %v", r)
	}
	if r := callToolRaw(t, srv, "set_mode", `{"mode":"global"}`); r["isError"] == true {
		t.Fatalf("operational write should still work: %v", r)
	}
	for _, tool := range srv.tools() {
		if tool.Name == "update_config_file" &&
			!strings.Contains(tool.Description, "currently disabled") {
			t.Fatalf("tools/list should mark config write disabled: %q", tool.Description)
		}
		if tool.Name == "set_mode" &&
			strings.Contains(tool.Description, "currently disabled") {
			t.Fatalf("set_mode must not be marked disabled: %q", tool.Description)
		}
	}

	// Flip back to inherit: config write allowed again, no restart.
	appendSettings(t, srv, "mcp_allow_config_write=\"inherit\"\n")
	if hz := healthzFields(t, srv); hz["allow_config_write"] != true ||
		hz["config_write_setting"] != "inherit" {
		t.Fatalf("flip back did not hot-reload: %v", hz)
	}
}

func TestHotReloadAllowWriteOffAndBadFileKeepsOld(t *testing.T) {
	srv, _ := setupTestServer(t, true)

	// Invalid value: keep old permission, surface warning.
	appendSettings(t, srv, "mcp_allow_write=\"bogus\"\n")
	hz := healthzFields(t, srv)
	if hz["allow_write"] != true {
		t.Fatalf("invalid mcp_allow_write must keep old value: %v", hz)
	}
	if w, _ := hz["settings_reload_warning"].(string); !strings.Contains(w, "mcp_allow_write") {
		t.Fatalf("reload warning missing: %v", hz)
	}
	_, st := healthStatuses(t, srv)
	if st["write_permissions"].Status != "warn" {
		t.Fatalf("get_health should warn on reload failure: %+v", st["write_permissions"])
	}

	// Unreadable/missing file: still keep old values.
	if err := os.Remove(srv.paths.settingsPath()); err != nil {
		t.Fatal(err)
	}
	hz = healthzFields(t, srv)
	if hz["allow_write"] != true || hz["allow_config_write"] != true {
		t.Fatalf("missing settings.ini must keep old values: %v", hz)
	}
	if w, _ := hz["settings_reload_warning"].(string); !strings.Contains(w, "重读失败") {
		t.Fatalf("missing-file warning missing: %v", hz)
	}

	// Valid file again with allow_write=false: applies, warning
	// clears, write tools gated without restart.
	mustWrite(t, srv.paths.settingsPath(),
		"bin_name=\"mihomo\"\nmcp_enable=\"true\"\nmcp_allow_write=\"false\"\n", 0o644)
	hz = healthzFields(t, srv)
	if hz["allow_write"] != false || hz["allow_config_write"] != false {
		t.Fatalf("allow_write=false did not hot-reload: %v", hz)
	}
	if _, ok := hz["settings_reload_warning"]; ok {
		t.Fatalf("warning should clear after valid reload: %v", hz)
	}
	if r := callToolRaw(t, srv, "set_mode", `{"mode":"global"}`); r["isError"] != true ||
		!strings.Contains(directToolText(r), "mcp_allow_write") {
		t.Fatalf("write tool should be gated after hot reload off: %v", r)
	}
}

func TestHotReloadAllowCIDRs(t *testing.T) {
	srv, _ := setupTestServer(t, false)
	// Tailnet source allowed by default CIDRs.
	if rec := authRequest(srv, "100.100.1.2:12345", srv.token); rec.Code != http.StatusOK {
		t.Fatalf("tailnet source code = %d, want 200", rec.Code)
	}
	// Restrict to loopback only: tailnet source now 403, no restart.
	appendSettings(t, srv, "mcp_allow_cidrs=\"127.0.0.0/8\"\n")
	if rec := authRequest(srv, "100.100.1.2:12345", srv.token); rec.Code != http.StatusForbidden {
		t.Fatalf("restricted CIDR code = %d, want 403", rec.Code)
	}
	if rec := authRequest(srv, "127.0.0.1:12345", srv.token); rec.Code != http.StatusOK {
		t.Fatalf("loopback code = %d, want 200", rec.Code)
	}
	// Invalid CIDR keeps the previous allowlist.
	appendSettings(t, srv, "mcp_allow_cidrs=\"not-a-cidr\"\n")
	if rec := authRequest(srv, "100.100.1.2:12345", srv.token); rec.Code != http.StatusForbidden {
		t.Fatalf("invalid CIDR must keep old allowlist, code = %d", rec.Code)
	}
	if hz := healthzFields(t, srv); hz["settings_reload_warning"] == nil {
		t.Fatalf("invalid CIDR should warn: %v", hz)
	}
}
