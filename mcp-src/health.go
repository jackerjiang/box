package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// get_health (mcp7): one structured pass/warn/fail/skip checklist
// so an AI client does not have to stitch six tools together to
// guess where a fault is. Every check is read-only, fixed argv
// (through the injectable runner), individually time-bounded, and
// isolated: a failing or panicking check degrades to warn/fail for
// that item only. Details are redacted and truncated; no token,
// secret, auth key or subscription URL is ever included.

type healthCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // pass|warn|fail|skip
	Detail string `json:"detail"`
}

func (s *Server) toolGetHealth(ctx context.Context, _ map[string]any) (any, error) {
	st, err := s.settings()
	if err != nil {
		return nil, fmt.Errorf("read settings.ini: %w", err)
	}
	bin := st.get("bin_name", "mihomo")
	tsEnabled := st.getBool("tailscale_enable", false)
	tsState := ""

	checks := []healthCheck{}
	add := func(name string, fn func() (string, string)) {
		status, detail := func() (status, detail string) {
			defer func() {
				if r := recover(); r != nil {
					status, detail = "warn", fmt.Sprintf("检查内部错误: %v", r)
				}
			}()
			return fn()
		}()
		checks = append(checks, healthCheck{
			Name:   name,
			Status: status,
			Detail: truncateOutput(redactText(detail, s.token, s.currentControllerSecret()), 1024),
		})
	}

	add("core_process", func() (string, string) {
		pidData, err := os.ReadFile(filepath.Join(s.paths.runDir(), "mihomo.pid"))
		if err != nil {
			return "fail", fmt.Sprintf("核心 %s 未运行: 无 pid 文件 (run/mihomo.pid)", bin)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(pidData)))
		if err != nil || pid <= 0 {
			return "fail", fmt.Sprintf("核心 %s pid 文件内容不合法", bin)
		}
		if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err != nil {
			return "fail", fmt.Sprintf("核心 %s 进程不存在 (pid %d 已退出, pid 文件残留)", bin, pid)
		}
		return "pass", fmt.Sprintf("核心 %s 运行中 (pid %d)", bin, pid)
	})

	add("controller", func() (string, string) {
		if bin != "mihomo" {
			return "fail", unsupportedCoreError(bin).Error()
		}
		// Reuses the regular controller client: per-call derivation,
		// no environment proxy, WithoutCancel, loopback-first.
		ok, detail := s.controllerHealthCheck(ctx)
		target := s.controller.target()
		if ok {
			return "pass", fmt.Sprintf("controller %s (%s) /version 正常", target.displayAddr(), target.source)
		}
		return "fail", fmt.Sprintf("controller %s (%s) 不健康: %s", target.displayAddr(), target.source, detail)
	})

	add("write_permissions", func() (string, string) {
		cfg := s.cfgSnapshot()
		detail := fmt.Sprintf("mcp_allow_write=%v, mcp_allow_config_write=%s (解析后配置写=%v)",
			cfg.AllowWrite, cfg.ConfigWriteSetting, cfg.AllowConfigWrite)
		if cfg.ReloadWarning != "" {
			return "warn", detail + "; " + cfg.ReloadWarning
		}
		if cfg.ConfigWriteWarning != "" {
			return "warn", detail + "; " + cfg.ConfigWriteWarning
		}
		if cfg.AllowWrite && cfg.ConfigWriteSetting == "inherit" {
			detail += "; inherit 表示配置写随总开关开启 (与 mcp6 一致), 想只保留运维写改 mcp_allow_config_write=false"
		}
		return "pass", detail
	})

	add("tailscale", func() (string, string) {
		if !tsEnabled {
			return "skip", "tailscale_enable 不是 true, 内置 Tailscale 未启用"
		}
		status, errText, err := s.fetchTailscaleStatusTimeout(ctx, 5*time.Second)
		if err != nil {
			return "fail", "tailscaled 状态获取失败 (未运行或 socket 不可达): " + truncateOutput(strings.TrimSpace(errText), 512)
		}
		tsState = status.BackendState
		if tsState == "Running" {
			return "pass", "tailscaled BackendState=Running"
		}
		return "warn", fmt.Sprintf("tailscaled BackendState=%s (未上线; NeedsLogin 时用 mihomo.tailscale login-url 登录)", tsState)
	})

	add("tailscale_monitor", func() (string, string) {
		if !tsEnabled {
			return "skip", "Tailscale 未启用, monitor 不适用"
		}
		pidData, err := os.ReadFile(filepath.Join(s.paths.runDir(), "tailscale-monitor.pid"))
		if err != nil {
			return "warn", "路由规则 monitor 未运行 (无 pid 文件): 网络切换/登录后 ip rule 不会自动修正, 执行 mihomo.tailscale start 可启动"
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(pidData)))
		if err != nil || pid <= 0 {
			return "warn", "monitor pid 文件内容不合法"
		}
		cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if err != nil {
			return "warn", fmt.Sprintf("monitor 进程不存在 (pid %d 已退出)", pid)
		}
		if !strings.Contains(strings.ReplaceAll(string(cmdline), "\x00", " "), "mihomo.tailscale") ||
			!strings.Contains(strings.ReplaceAll(string(cmdline), "\x00", " "), "monitor") {
			return "warn", fmt.Sprintf("monitor pid %d 已被其他进程复用", pid)
		}
		return "pass", fmt.Sprintf("路由规则 monitor 运行中 (pid %d)", pid)
	})

	add("ip_rules", func() (string, string) {
		if !tsEnabled {
			return "skip", "Tailscale 未启用, Android ip rule 修正不适用"
		}
		return s.checkIPRules(ctx, tsState)
	})

	add("tun_bypass", func() (string, string) {
		mode := st.get("network_mode", "")
		if mode != "tun" {
			return "skip", fmt.Sprintf("network_mode=%s, TUN bypass 链不适用", mode)
		}
		if st.getBool("bypass_cn_ip", false) != true && !tsEnabled {
			return "skip", "TUN 且大陆 IP 分流与 Tailscale 均未开启: bypass 链按设计不安装, 由核心 auto-route 导流"
		}
		return s.checkTunBypass(ctx, st, tsEnabled)
	})

	// Log sizes: rotated logs warn past the rotation cap (rotation
	// pending or failing), the core log past a larger threshold
	// (it only rotates on core restart).
	type logSpec struct {
		name string
		path string
		warn int64
	}
	logs := []logSpec{
		{"log_size_mcp_audit", s.paths.auditPath(), logRotateMaxBytes},
		{"log_size_mcp", filepath.Join(s.paths.runDir(), "mcp.log"), logRotateMaxBytes},
		{"log_size_tailscaled", filepath.Join(s.paths.runDir(), "tailscaled.log"), logRotateMaxBytes},
		{"log_size_core", filepath.Join(s.paths.runDir(), bin+".log"), 8 << 20},
	}
	for _, spec := range logs {
		spec := spec
		add(spec.name, func() (string, string) {
			fi, err := os.Stat(spec.path)
			if err != nil {
				return "pass", fmt.Sprintf("%s 不存在 (尚无日志)", filepath.Base(spec.path))
			}
			detail := fmt.Sprintf("%s %d 字节 (警告阈值 %d)", filepath.Base(spec.path), fi.Size(), spec.warn)
			if fi.Size() > spec.warn {
				return "warn", detail + ": 已超阈值, 轮转可能未生效或核心长期未重启"
			}
			return "pass", detail
		})
	}

	overall := "pass"
	counts := map[string]int{"pass": 0, "warn": 0, "fail": 0, "skip": 0}
	for _, c := range checks {
		counts[c.Status]++
		switch {
		case c.Status == "fail":
			overall = "fail"
		case c.Status == "warn" && overall != "fail":
			overall = "warn"
		}
	}
	healthCfg := s.cfgSnapshot()
	out := map[string]any{
		"overall":              overall,
		"checks":               checks,
		"counts":               counts,
		"mcp_version":          mcpVersion,
		"bin_name":             bin,
		"network_mode":         st.get("network_mode", ""),
		"allow_write":          healthCfg.AllowWrite,
		"allow_config_write":   healthCfg.AllowConfigWrite,
		"config_write_setting": healthCfg.ConfigWriteSetting,
	}
	if healthCfg.ConfigWriteWarning != "" {
		out["config_write_warning"] = healthCfg.ConfigWriteWarning
	}
	if healthCfg.ReloadWarning != "" {
		out["settings_reload_warning"] = healthCfg.ReloadWarning
	}
	return out, nil
}

// checkIPRules parses `ip rule show` / `ip -6 rule show` for the
// 5200 goto shadow rule (mcp8): pref 5200 fwmark 0x80000/0xff0000
// goto 10000 sends tailscaled's own marked traffic to Android
// netd's rules before its 5210/5230/5250 rules are evaluated.
// Those tailscaled rules existing is normal (shadowed), not a
// failure -- device diagnosis showed tailscaled re-adds them
// within a minute of any deletion, so mcp2-mcp7's delete approach
// never persisted. Missing goto while 5210/5230/5250 exist (or
// while Running) is fail; a command that cannot run is warn.
func (s *Server) checkIPRules(ctx context.Context, tsState string) (string, string) {
	var problems, warns, infos []string
	ran := 0
	for _, fam := range []struct {
		label string
		args  []string
	}{
		{"ipv4", []string{"rule", "show"}},
		{"ipv6", []string{"-6", "rule", "show"}},
	} {
		out, err := s.runFixed(ctx, 3*time.Second, "ip", fam.args...)
		if err != nil {
			warns = append(warns, fmt.Sprintf("%s ip rule 命令失败无法判断: %s", fam.label, truncateOutput(strings.TrimSpace(out), 256)))
			continue
		}
		ran++
		hasGoto := false
		var shadowed []string
		plain5270, not5270 := false, false
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSpace(line)
			pref, _, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			switch pref {
			case "5200":
				if strings.Contains(line, " fwmark 0x80000/0xff0000 goto 10000") &&
					!strings.Contains(line, "not fwmark") {
					hasGoto = true
				}
			case "5210", "5230", "5250":
				shadowed = append(shadowed, pref)
			case "5270":
				if strings.Contains(line, "not fwmark") {
					not5270 = true
				} else if strings.Contains(line, "lookup 52") {
					plain5270 = true
				}
			}
		}
		switch {
		case hasGoto:
			detail := fmt.Sprintf("%s 5200 goto 10000 影子规则存在", fam.label)
			if len(shadowed) > 0 {
				detail += fmt.Sprintf(" (%s 存在但被影子覆盖, 正常)", strings.Join(shadowed, "/"))
			}
			infos = append(infos, detail)
		case len(shadowed) > 0:
			problems = append(problems, fmt.Sprintf("%s 缺少 5200 goto 10000 影子规则, tailscaled 的 %s 未被影子覆盖会绕过 netd 路由",
				fam.label, strings.Join(shadowed, "/")))
		case tsState == "Running":
			problems = append(problems, fmt.Sprintf("%s 缺少 5200 goto 10000 影子规则 (Running 时 monitor 应已确保)", fam.label))
		default:
			warns = append(warns, fmt.Sprintf("%s 尚无 5200 goto 10000 影子规则 (tailscaled 未 Running, 登录上线后 monitor 会确保)", fam.label))
		}
		if plain5270 && not5270 {
			warns = append(warns, fmt.Sprintf("%s 5270 双形式并存 (plain 与旧版 not-fwmark), fix-rules 会清理旧版那条", fam.label))
		} else if not5270 && !plain5270 {
			infos = append(infos, fmt.Sprintf("%s 5270 为旧版 not-fwmark 形式 (仍有效, 保留)", fam.label))
		}
	}
	if len(problems) > 0 {
		return "fail", strings.Join(append(append(problems, warns...), infos...), "; ") +
			"; monitor 应自动补回, 持续缺失可手动执行 /data/adb/modules/mihomo_for_root/tailscale/mihomo.tailscale fix-rules, 日志 /data/adb/mihomo/run/tailscaled.log"
	}
	if ran == 0 || len(warns) > 0 {
		return "warn", strings.Join(append(warns, infos...), "; ")
	}
	return "pass", strings.Join(infos, "; ")
}

// checkTunBypass verifies the mangle TUN bypass chains exist (and,
// with Tailscale on, carry the tailnet RETURN exemption). Chain
// names mirror mihomo.iptables tun_bypass_pre_chain/out_chain.
func (s *Server) checkTunBypass(ctx context.Context, st *Settings, tsEnabled bool) (string, string) {
	type chainSpec struct {
		bin    string
		chain  string
		parent string
	}
	specs := []chainSpec{
		{"iptables", "MIHOMO_TUN_BYPASS_PRE", "PREROUTING"},
		{"iptables", "MIHOMO_TUN_BYPASS_OUT", "OUTPUT"},
	}
	if st.getBool("ipv6", false) {
		specs = append(specs,
			chainSpec{"ip6tables", "MIHOMO_TUN_BYPASS6_PRE", "PREROUTING"},
			chainSpec{"ip6tables", "MIHOMO_TUN_BYPASS6_OUT", "OUTPUT"})
	}
	var problems, notes, present []string
	for _, spec := range specs {
		out, err := s.runFixed(ctx, 3*time.Second, spec.bin,
			"-t", "mangle", "-S", spec.chain)
		if err != nil {
			combined := strings.ToLower(out + err.Error())
			if strings.Contains(combined, "no chain") || strings.Contains(combined, "doesn't exist") ||
				strings.Contains(combined, "does not exist") {
				problems = append(problems, fmt.Sprintf("链 %s 不存在", spec.chain))
			} else {
				notes = append(notes, fmt.Sprintf("链 %s 检查命令失败无法判断: %s",
					spec.chain, truncateOutput(strings.TrimSpace(out), 256)))
			}
			continue
		}
		present = append(present, spec.chain)
		if tsEnabled && !strings.Contains(out, "100.64.0.0/10") &&
			!strings.Contains(out, "fd7a:115c:a1e0::/48") {
			notes = append(notes, fmt.Sprintf("链 %s 存在但未见 tailnet 网段 RETURN 豁免", spec.chain))
		}
		// Chain existing is not enough: without the parent jump the
		// exemption never runs (mcp23 keeps chains on partial
		// failure for diagnosis, so health must check the hook).
		jumpOut, jumpErr := s.runFixed(ctx, 3*time.Second, spec.bin,
			"-t", "mangle", "-S", spec.parent)
		if jumpErr != nil {
			notes = append(notes, fmt.Sprintf("%s jump 检查命令失败无法判断", spec.parent))
		} else if !strings.Contains(jumpOut, "-j "+spec.chain) {
			problems = append(problems, fmt.Sprintf("%s 未 jump 到 %s(链存在但未挂载)", spec.parent, spec.chain))
		}
	}
	// Manual-routing table (pref 99 -> table 2025, mirrors
	// mihomo.iptables tun_route_pref/table): missing means marked
	// traffic falls back to main (proxy capture degraded, tailnet
	// exemption unaffected) -> warn, not fail.
	if ruleOut, ruleErr := s.runFixed(ctx, 3*time.Second, "ip", "rule", "show", "pref", "99"); ruleErr == nil &&
		!strings.Contains(ruleOut, "lookup 2025") {
		notes = append(notes, "ip rule pref 99 lookup 2025 缺失, TUN 打标导流未就绪")
	} else if routeOut, routeErr := s.runFixed(ctx, 3*time.Second, "ip", "route", "show", "table", "2025"); routeErr == nil &&
		!strings.Contains(routeOut, "default") {
		notes = append(notes, "路由表 2025 无 default(TUN 设备), TUN 打标导流未就绪")
	}
	if len(problems) > 0 {
		return "fail", strings.Join(append(problems, notes...), "; ") +
			"; TUN+Tailscale/CNIP 时 bypass 链应已安装, tailnet 流量可能进核心 TUN"
	}
	if len(notes) > 0 {
		return "warn", strings.Join(notes, "; ")
	}
	return "pass", "TUN bypass 链已安装: " + strings.Join(present, ", ")
}
