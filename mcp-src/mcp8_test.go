package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// mcp8: ip_rules health check follows the 5200 goto shadow scheme.
// 5210/5230/5250 existing is normal when shadowed; missing goto is
// the failure. (Device diagnosis: tailscaled re-adds its rules
// within a minute of deletion, so deleting them never persisted.)

const (
	gotoRule    = "5200:\tfrom all fwmark 0x80000/0xff0000 goto 10000\n"
	tsRules     = "5210:\tfrom all fwmark 0x80000/0xff0000 lookup main\n5230:\tfrom all fwmark 0x80000/0xff0000 lookup default\n5250:\tfrom all fwmark 0x80000/0xff0000 unreachable\n5270:\tfrom all lookup 52\n"
	notRule5270 = "5270:\tfrom all not fwmark 0x80000/0xff0000 lookup 52\n"
)

func ipRulesServer(t *testing.T, v4, v6 string, v6Err bool) *Server {
	t.Helper()
	srv, _ := setupTestServer(t, true) // tailscale_enable=true
	srv.runner = func(_ context.Context, path string, args ...string) (string, error) {
		if filepath.Base(path) != "ip" {
			return "", fmt.Errorf("unexpected command %s %v", path, args)
		}
		if len(args) > 0 && args[0] == "-6" {
			if v6Err {
				return "RTNETLINK answers: Operation not supported", fmt.Errorf("exit status 2")
			}
			return v6, nil
		}
		return v4, nil
	}
	return srv
}

func TestCheckIPRulesGotoShadow(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name       string
		v4, v6     string
		v6Err      bool
		state      string
		want       string
		detailPart string
	}{
		{"goto shadows tailscaled rules", gotoRule + tsRules, gotoRule + tsRules, false, "Running", "pass", "被影子覆盖"},
		{"goto only", gotoRule, gotoRule, false, "Running", "pass", "5200 goto 10000"},
		{"missing goto with 5210", tsRules, gotoRule + tsRules, false, "Running", "fail", "缺少 5200"},
		{"v6 missing goto", gotoRule + tsRules, tsRules, false, "Running", "fail", "ipv6 缺少 5200"},
		{"missing goto while Running no ts rules", "0:\tfrom all lookup local\n", gotoRule, false, "Running", "fail", "Running"},
		{"missing goto before login warns", "0:\tfrom all lookup local\n", "0:\tfrom all lookup local\n", false, "NeedsLogin", "warn", "未 Running"},
		{"v6 command failure warns", gotoRule + tsRules, "", true, "Running", "warn", "ipv6 ip rule 命令失败"},
		{"dual 5270 warns", gotoRule + tsRules + notRule5270, gotoRule + tsRules, false, "Running", "warn", "5270 双形式"},
		{"legacy not-fwmark 5270 only passes", gotoRule + notRule5270, gotoRule + notRule5270, false, "Running", "pass", "旧版 not-fwmark"},
		{"wrong 5200 content is not goto", "5200:\tfrom all lookup main\n" + tsRules, gotoRule, false, "Running", "fail", "缺少 5200"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := ipRulesServer(t, tc.v4, tc.v6, tc.v6Err)
			status, detail := srv.checkIPRules(ctx, tc.state)
			if status != tc.want {
				t.Fatalf("status=%s want %s detail=%s", status, tc.want, detail)
			}
			if !strings.Contains(detail, tc.detailPart) {
				t.Fatalf("detail %q missing %q", detail, tc.detailPart)
			}
		})
	}
}
