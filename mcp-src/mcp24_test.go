package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// mcp24: with allow_write=true, config_write=false,
// update_config_file may restore the permission itself:
// target=settings with a diff limited to the
// mcp_allow_config_write line. Anything more (other keys, core
// target) stays refused; dry_run follows the same rule.

func readSettings(t *testing.T, srv *Server) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(srv.paths.MihomoDir, "settings.ini"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestPermissionRestoreOnlyKey(t *testing.T) {
	srv := setupConfigServer(t, true)
	appendSettings(t, srv, "mcp_allow_config_write=\"false\"\n")
	if srv.cfgSnapshot().AllowConfigWrite {
		t.Fatal("precondition: config write should be disabled")
	}

	// dry_run of a key-only change is allowed and writes nothing.
	current := readSettings(t, srv)
	restored := strings.Replace(current,
		`mcp_allow_config_write="false"`, `mcp_allow_config_write="inherit"`, 1)
	res, err := srv.toolUpdateConfigFile(context.Background(), map[string]any{
		"target": "settings", "content": restored, "dry_run": true})
	if err != nil {
		t.Fatalf("dry_run key-only restore refused: %v", err)
	}
	if res.(map[string]any)["permission_restore"] != true {
		t.Fatalf("dry_run should flag permission_restore: %v", res)
	}
	if readSettings(t, srv) != current {
		t.Fatal("dry_run must not write")
	}

	// Real write of the same key-only change goes through and the
	// hot reload immediately re-enables config write.
	res, err = srv.toolUpdateConfigFile(context.Background(), map[string]any{
		"target": "settings", "content": restored})
	if err != nil {
		t.Fatalf("key-only restore refused: %v", err)
	}
	if res.(map[string]any)["permission_restore"] != true {
		t.Fatalf("write should flag permission_restore: %v", res)
	}
	if !srv.cfgSnapshot().AllowConfigWrite {
		t.Fatal("config write should be restored after inherit write")
	}

	// Removing the line entirely is also a key-only diff.
	appendSettings(t, srv, "mcp_allow_config_write=\"false\"\n")
	current = readSettings(t, srv)
	removed := strings.Replace(current, "mcp_allow_config_write=\"false\"\n", "", 1)
	// The earlier inherit line remains; drop it too so only key
	// lines differ from current.
	removed = strings.Replace(removed, "mcp_allow_config_write=\"inherit\"\n", "", 1)
	if _, err := srv.toolUpdateConfigFile(context.Background(), map[string]any{
		"target": "settings", "content": removed}); err != nil {
		t.Fatalf("key-line removal refused: %v", err)
	}
	if !srv.cfgSnapshot().AllowConfigWrite {
		t.Fatal("config write should be back to inherit after line removal")
	}
}

func TestPermissionRestoreRejectsOtherDiffs(t *testing.T) {
	srv := setupConfigServer(t, true)
	appendSettings(t, srv, "mcp_allow_config_write=\"false\"\n")
	current := readSettings(t, srv)

	// Key change smuggled with another key change: refused,
	// file untouched. Same for dry_run.
	smuggled := strings.Replace(current,
		`mcp_allow_config_write="false"`, `mcp_allow_config_write="inherit"`, 1)
	smuggled = strings.Replace(smuggled,
		`bin_name="mihomo"`, `bin_name="other-core"`, 1)
	for _, dry := range []bool{false, true} {
		if _, err := srv.toolUpdateConfigFile(context.Background(), map[string]any{
			"target": "settings", "content": smuggled, "dry_run": dry}); err == nil ||
			!strings.Contains(err.Error(), "mcp_allow_config_write") {
			t.Fatalf("smuggled diff (dry=%v) should be refused, err=%v", dry, err)
		}
	}
	if readSettings(t, srv) != current {
		t.Fatal("refused write must not touch settings.ini")
	}

	// Shell command hiding on the exempted line: refused.
	evil := strings.Replace(current,
		`mcp_allow_config_write="false"`,
		`mcp_allow_config_write="inherit"; rm -rf /data/adb/mihomo`, 1)
	if _, err := srv.toolUpdateConfigFile(context.Background(), map[string]any{
		"target": "settings", "content": evil}); err == nil {
		t.Fatal("shell smuggling on key line should be refused")
	}
	if readSettings(t, srv) != current {
		t.Fatal("refused write must not touch settings.ini")
	}

	// Core target stays refused even via callTool (gate exemption
	// must not leak), and restore_config_backup stays gated.
	r := callToolRaw(t, srv, "update_config_file",
		`{"target":"core","content":"mode: rule\n"}`)
	if r["isError"] != true || !strings.Contains(directToolText(r), "mcp_allow_config_write") {
		t.Fatalf("core write should stay refused: %v", r)
	}
	r = callToolRaw(t, srv, "restore_config_backup",
		`{"name":"settings-20261229-010000"}`)
	if r["isError"] != true || !strings.Contains(directToolText(r), "mcp_allow_config_write") {
		t.Fatalf("restore should stay gated: %v", r)
	}

	// But the key-only restore works through callTool too.
	restored := strings.Replace(current,
		`mcp_allow_config_write="false"`, `mcp_allow_config_write="true"`, 1)
	args := map[string]any{"target": "settings", "content": restored}
	if _, err := srv.toolUpdateConfigFile(context.Background(), args); err != nil {
		t.Fatalf("key-only restore via tool refused: %v", err)
	}
	if !srv.cfgSnapshot().AllowConfigWrite {
		t.Fatal("config write should be restored")
	}
}

func TestOnlyConfigWriteKeyDiff(t *testing.T) {
	base := "bin_name=\"mihomo\"\nmcp_allow_write=\"true\"\n"
	cases := []struct {
		old, new string
		want     bool
	}{
		{base, base, true},
		{base, base + "mcp_allow_config_write=\"false\"\n", true},
		{base + "mcp_allow_config_write=\"false\"\n", base, true},
		{base + "mcp_allow_config_write=\"false\"\n",
			base + "mcp_allow_config_write='inherit' # restore\n", true},
		{base, base + "mcp_allow_write=\"false\"\n", false},
		{base, strings.Replace(base, "mihomo", "other-core", 1), false},
		{base + "mcp_allow_config_write=\"false\"\n",
			base + "mcp_allow_config_write=\"inherit\"; evil\n", false},
		{base, base + "\n", false},
	}
	for i, tc := range cases {
		if got := onlyConfigWriteKeyDiff(tc.old, tc.new); got != tc.want {
			t.Fatalf("case %d: got %v want %v", i, got, tc.want)
		}
	}
}
