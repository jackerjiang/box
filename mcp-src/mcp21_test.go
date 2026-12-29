package main

import (
	"context"
	"os"
	"strings"
	"testing"
)

// mcp21: settings.ini is a sourced shell script mixing assignments
// with shell segments (busybox PATH probe, mkdir, arrays). The old
// per-line key=value validation rejected the real file at its first
// `if` line; validation is now `sh -n` syntax check.
const testSettingsWithShell = `#!/system/bin/sh

if ! command -v busybox &> /dev/null; then
  export PATH="/data/adb/magisk:/data/adb/ksu/bin:$PATH:/system/bin"
fi

box_dir="/data/adb/box"
mkdir -p "${box_dir}/run" >/dev/null 2>&1 || true
bin_name="mihomo"
bin_list=("mihomo" "sing-box" "xray")
mcp_enable="true"
mcp_allow_write="true"
`

func TestSettingsWithShellSegmentsWritable(t *testing.T) {
	srv := setupConfigServer(t, true)
	ctx := context.Background()
	if _, err := srv.toolUpdateConfigFile(ctx, map[string]any{
		"target": "settings", "content": testSettingsWithShell}); err != nil {
		t.Fatalf("settings with if segment should be writable: %v", err)
	}
	onDisk, _ := os.ReadFile(srv.paths.settingsPath())
	if string(onDisk) != testSettingsWithShell {
		t.Fatalf("settings on disk wrong:\n%s", onDisk)
	}
}

func TestSettingsBrokenShellRejected(t *testing.T) {
	srv := setupConfigServer(t, true)
	ctx := context.Background()
	before, _ := os.ReadFile(srv.paths.settingsPath())
	for _, broken := range []string{
		"bin_name=\"mihomo\"\nif ! command -v busybox; then\n", // unclosed if
		"bin_name=\"mihomo\n",    // unbalanced quote
		"bin_list=(\"mihomo\"\n", // unclosed array
		"fi\n",                   // stray fi
	} {
		if _, err := srv.toolUpdateConfigFile(ctx, map[string]any{
			"target": "settings", "content": broken}); err == nil {
			t.Fatalf("broken shell settings should be rejected: %q", broken)
		}
	}
	after, _ := os.ReadFile(srv.paths.settingsPath())
	if string(after) != string(before) {
		t.Fatal("rejected settings write must not change the file")
	}
	if strings.Contains(string(after), "fi") && !strings.Contains(string(before), "fi") {
		t.Fatal("broken content leaked to disk")
	}
}
