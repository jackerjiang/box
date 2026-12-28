package main

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Maintenance write tools (mcp9) wrapping box.tool fixed commands.
// Verified box.tool behaviour (box/scripts/box.tool):
//   - subs: upsubs + reload when the core is running. mihomo downloads
//     provider files and, with auto_modify_config=true, rewrites the
//     proxy-providers section of the core config; renew=true replaces
//     the whole mihomo config with the first subscription and restarts
//     the core. sing-box replaces the whole sing-box config and
//     restarts. xray/v2fly/hysteria are unsupported (exit 1).
//     update_subscription=false makes upsubs refuse (exit 1).
//   - geox: upgeox + reload when running. Downloads GeoIP/GeoSite data
//     for the current core. update_geo=false makes upgeox return 1,
//     but the script still runs reload afterwards, so the script exit
//     code can be 0 even when the geo update did nothing/failed.
//     geosub is subs+geox+reload combined; not wrapped separately.
//   - upcnip: downloads CN IP lists (only the families enabled in
//     settings) and rewrites the cnip/cnip6 ipsets when the core is
//     running with bypass_cn_ip. No core reload/restart. Nothing
//     enabled is a successful no-op (exit 0).
// upfile has no download timeout of its own, so these tools impose
// one; a timeout kill can leave a .bak next to the target file.

var (
	ansiRe        = regexp.MustCompile("\x1b\\[[0-9;]*m")
	maintainURLRe = regexp.MustCompile(`(?i)(https?://[^\s/@:"']+)(?::\d+)?(?:/[^\s"']*)?`)
)

// sanitizeMaintainOutput strips ANSI colours, masks every URL to
// scheme://host, and applies the generic secret redaction.
func (s *Server) sanitizeMaintainOutput(out string) string {
	out = ansiRe.ReplaceAllString(out, "")
	out = maintainURLRe.ReplaceAllString(out, "$1/***")
	out = redactText(out, s.token, s.currentControllerSecret())
	return strings.TrimSpace(out)
}

func outputTail(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return "... [truncated]\n" + s[len(s)-max:]
}

// maintainFailureMarkers are log fragments that mean the underlying
// update failed even when box.tool's exit code was masked by the
// trailing reload (geox/subs). Matching is deliberately narrow.
var maintainFailureMarkers = []string{
	"下载失败",
	"更新失败",
	"更新订阅失败",
	"部分订阅链接更新失败",
	"格式无法识别",
	"proxies 字段为空",
	"提取 proxies 失败",
	"列表更新失败",
	"列表更新异常",
	"ipset 重写入失败",
	"重写入失败",
}

func (s *Server) runMaintenance(ctx context.Context, tool, cmd string, timeout time.Duration, note string) (any, error) {
	start := time.Now()
	out, err := s.runScript(ctx, timeout, "box.tool", cmd)
	clean := s.sanitizeMaintainOutput(out)
	dur := time.Since(start)
	if err != nil {
		return nil, fmt.Errorf("%s (box.tool %s) 失败: %v; 输出尾部: %s",
			tool, cmd, err, outputTail(clean, 800))
	}
	for _, marker := range maintainFailureMarkers {
		if strings.Contains(clean, marker) {
			return nil, fmt.Errorf("%s (box.tool %s) 退出码为 0 但输出含失败标记 %q (box.tool 的 reload 可能掩盖了更新失败); 输出尾部: %s",
				tool, cmd, marker, outputTail(clean, 800))
		}
	}
	return map[string]any{
		"ok":          true,
		"tool":        tool,
		"command":     "box.tool " + cmd,
		"duration_ms": dur.Milliseconds(),
		"output_tail": outputTail(clean, 4000),
		"note":        note,
	}, nil
}

func (s *Server) toolUpdateSubscription(ctx context.Context, _ map[string]any) (any, error) {
	st, err := s.settings()
	if err != nil {
		return nil, fmt.Errorf("read settings.ini: %w", err)
	}
	bin := st.get("bin_name", "mihomo")
	if bin != "mihomo" && bin != "sing-box" {
		return nil, fmt.Errorf("当前内核 %s 不支持 box.tool 订阅更新 (仅 mihomo/sing-box); 未执行任何命令", bin)
	}
	if !st.getBool("update_subscription", false) {
		return nil, fmt.Errorf("settings.ini update_subscription=false, box.tool subs 会拒绝更新; 未执行任何命令。如需启用先改 settings.ini 该项")
	}
	note := "box.tool subs: 下载订阅并在核心运行时 reload。"
	switch {
	case bin == "sing-box":
		note += " sing-box 会整份替换 sing-box 配置文件并重启核心。"
	case st.getBool("renew", false):
		note += " 注意 renew=true: 会用第一个订阅整份替换 mihomo 配置文件并重启核心。"
	case st.getBool("auto_modify_config", false):
		note += " mihomo 下载 provider 文件, 且 auto_modify_config=true 会重写核心配置的 proxy-providers 段。"
	default:
		note += " mihomo 只下载 provider 文件 (auto_modify_config=false, 不改核心配置)。"
	}
	return s.runMaintenance(ctx, "update_subscription", "subs", 180*time.Second, note)
}

func (s *Server) toolUpdateGeo(ctx context.Context, _ map[string]any) (any, error) {
	st, err := s.settings()
	if err != nil {
		return nil, fmt.Errorf("read settings.ini: %w", err)
	}
	if !st.getBool("update_geo", false) {
		return nil, fmt.Errorf("settings.ini update_geo=false, box.tool geox 不会下载 Geo 数据 (且其退出码会被随后的 reload 掩盖); 未执行任何命令。如需启用先改 settings.ini 该项")
	}
	bin := st.get("bin_name", "mihomo")
	note := fmt.Sprintf("box.tool geox: 下载当前内核 %s 的 GeoIP/GeoSite 数据文件, 核心运行时随后 reload (不重启)。geosub 是 subs+geox 合并命令, 本工具不含订阅更新。", bin)
	return s.runMaintenance(ctx, "update_geo", "geox", 180*time.Second, note)
}

func (s *Server) toolUpdateCNIP(ctx context.Context, _ map[string]any) (any, error) {
	st, err := s.settings()
	if err != nil {
		return nil, fmt.Errorf("read settings.ini: %w", err)
	}
	note := "box.tool upcnip: 按 settings 启用的族下载 CN IP 列表, 核心运行且 bypass_cn_ip=true 时重写入 cnip/cnip6 ipset; 不 reload/重启核心。"
	if !st.getBool("bypass_cn_ip", false) {
		note += " 当前 bypass_cn_ip=false, 本次为无操作 (不下载)。"
	}
	return s.runMaintenance(ctx, "update_cnip", "upcnip", 120*time.Second, note)
}
