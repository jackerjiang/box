package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type toolDef struct {
	Name        string
	Description string
	Write       bool
	// ConfigWrite marks whole-config write tools, additionally
	// gated by the resolved mcp_allow_config_write permission.
	ConfigWrite bool
	InputSchema map[string]any
	Run         func(ctx context.Context, args map[string]any) (any, error)
}

func schema(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func strProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func intProp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func boolProp(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

func (s *Server) tools() []toolDef {
	cfg := s.cfgSnapshot()
	writeNote := ""
	if !cfg.AllowWrite {
		writeNote = " [requires mcp_allow_write=true, currently disabled]"
	}
	configWriteNote := writeNote
	updateConfigNote := writeNote
	rawReadNote := ""
	if cfg.AllowWrite && !cfg.AllowConfigWrite {
		configWriteNote = " [requires mcp_allow_config_write=inherit or true, currently disabled]"
		updateConfigNote = " [config write currently disabled (mcp_allow_config_write=false), except target=settings changing solely the mcp_allow_config_write line to restore the permission]"
	}
	if !cfg.AllowConfigWrite {
		rawReadNote = " [redact=false requires config-write permission (mcp_allow_write=true and mcp_allow_config_write not false), currently disabled]"
	}
	return []toolDef{
		{
			Name:        "get_overview",
			Description: "Box for Root 总览: 模块版本、当前内核/网络模式/代理模式、核心是否运行、MCP 写权限状态、controller 版本(可达时)。",
			InputSchema: schema(map[string]any{}),
			Run:         s.toolGetOverview,
		},
		{
			Name:        "get_health",
			Description: "一次结构化健康检查: 核心进程、controller、写权限分级、Tailscale 状态与 monitor、Android ip rule、TUN bypass 链、日志大小。每项 name/status(pass|warn|fail|skip)/detail, overall 取最差项(skip 不拉低)。只读、固定 argv、单项失败不影响其余项。",
			InputSchema: schema(map[string]any{}),
			Run:         s.toolGetHealth,
		},
		{
			Name:        "get_settings",
			Description: "脱敏后的关键设置视图(订阅只报数量不报链接, token 类不返回)。",
			InputSchema: schema(map[string]any{}),
			Run:         s.toolGetSettings,
		},
		{
			Name:        "list_policies",
			Description: "策略组列表: 组名、类型、当前选中节点、成员及最近延迟。仅 mihomo/sing-box。",
			InputSchema: schema(map[string]any{}),
			Run:         s.toolListPolicies,
		},
		{
			Name:        "get_connections",
			Description: "当前活跃连接(域名/IP、命中规则、策略链、流量), 可按域名过滤。仅 mihomo/sing-box。",
			InputSchema: schema(map[string]any{
				"domain": strProp("可选, 只返回主机名包含此字符串的连接"),
				"limit":  intProp("最多返回条数, 默认100, 上限500"),
			}),
			Run: s.toolGetConnections,
		},
		{
			Name:        "get_rules",
			Description: "规则列表, 可按关键词过滤并分页。仅 mihomo/sing-box。",
			InputSchema: schema(map[string]any{
				"keyword": strProp("可选, 匹配规则类型/内容/目标策略"),
				"offset":  intProp("分页偏移, 默认0"),
				"limit":   intProp("最多返回条数, 默认100, 上限500"),
			}),
			Run: s.toolGetRules,
		},
		{
			Name:        "diagnose_domain",
			Description: "给定域名综合诊断: 相关活跃连接、命中规则(与 match_rule 同一本地求值, 含 RULE-SET 本地缓存/mrs 与 assume_defaults, 顶层 matched/definite/assumptions/policy_chain 与 match_rule 一致, 完整结果在 match_rule 字段)、各策略组当前落点。可选 port/network/in_type/src_ip/src_port/process/ip/assume_defaults 与 match_rule 同义。仅 mihomo/sing-box。",
			InputSchema: schema(map[string]any{
				"domain":          strProp("要诊断的域名, 如 example.com"),
				"ip":              strProp("可选目标 IP, 缺省 assume_defaults 时经核心 DNS 自动解析"),
				"port":            intProp("可选目标端口, 缺省假设 443"),
				"network":         strProp("可选 tcp|udp, 缺省假设 tcp"),
				"in_type":         strProp("可选入站类型 TUN/REDIR/TPROXY/SOCKS/HTTP 等, 不假设"),
				"src_ip":          strProp("可选源 IP"),
				"src_port":        intProp("可选源端口"),
				"process":         strProp("可选进程名/路径, 不假设"),
				"assume_defaults": boolProp("默认 true: 自动补 port=443/network=tcp/域名解析 IP 并列入 assumptions; false 关闭"),
			}, "domain"),
			Run: s.toolDiagnoseDomain,
		},
		{
			Name:        "get_traffic",
			Description: "总流量与当前上下行速率快照(采样间隔内计算)。仅 mihomo/sing-box。",
			InputSchema: schema(map[string]any{
				"sample_seconds": intProp("采样秒数, 默认1, 上限5"),
			}),
			Run: s.toolGetTraffic,
		},
		{
			Name:        "get_logs",
			Description: "读取白名单日志尾部并脱敏。file: runs(模块日志)|core(内核日志)|mcp(MCP日志)。",
			InputSchema: schema(map[string]any{
				"file":  strProp("runs | core | mcp, 默认 runs"),
				"lines": intProp("行数, 默认200, 上限500"),
			}),
			Run: s.toolGetLogs,
		},
		{
			Name:        "get_tailscale_status",
			Description: "内置 Tailscale 状态摘要: 是否启用、后端状态、本机 hostname/MagicDNS 名/tailnet IP、peer 数量与在线数、当前 exit node。未启用或未运行时返回结构化说明。",
			InputSchema: schema(map[string]any{}),
			Run:         s.toolGetTailscaleStatus,
		},
		{
			Name:        "get_config_file",
			Description: "读取整份配置文件原文: target=core(当前内核配置, 按 settings.ini 解析实际路径)|settings(settings.ini)。默认 redact=true: secret/password/uuid/token 与订阅 URL 凭据替换为 __BOX_REDACTED_n__ 占位符, 编辑回传时保留占位符即可, 服务端恢复原值。redact=false 返回原文并记审计(需配置写权限)。上限 2MiB。" + rawReadNote,
			InputSchema: schema(map[string]any{
				"target": strProp("core | settings, 默认 core"),
				"redact": boolProp("默认 true; false 返回未脱敏原文(记审计)"),
			}),
			Run: s.toolGetConfigFile,
		},
		{
			Name:        "list_config_backups",
			Description: "列出 update_config_file/restore_config_backup 前自动生成的配置备份(run/config-backups/, 每 target 保留最近 10 份)。",
			InputSchema: schema(map[string]any{
				"target": strProp("可选过滤: core | settings"),
			}),
			Run: s.toolListConfigBackups,
		},
		{
			Name:        "get_request_logs",
			Description: "核心请求/运行日志尾部(run/<bin>.log, 解析 time/level/message 并脱敏), 可按 level 过滤(error/warning/info/debug)。mihomo 请求级日志需 log-level=info 及以上。",
			InputSchema: schema(map[string]any{
				"limit": intProp("最多返回条数, 默认100, 上限500"),
				"level": strProp("可选过滤: error|warning|info|debug"),
			}),
			Run: s.toolGetRequestLogs,
		},
		{
			Name:        "match_rule",
			Description: "解释某域名/IP 会命中哪条规则: 按 /rules 顺序本地求值 DOMAIN/SUFFIX/KEYWORD/REGEX/WILDCARD、IP-CIDR(6)/IP-SUFFIX、SRC-IP-CIDR、DST/SRC-PORT、NETWORK、IN-TYPE、PROCESS-NAME/PATH(含正则/通配)、MATCH、AND/OR/NOT 逻辑组合(三值逻辑), 以及 RULE-SET 本地缓存文件(classical/domain/ipcidr, yaml/text/mrs; sing-box binary 与 GEOIP/GEOSITE 仍无法求值), 返回首个确定命中、其之前无法求值的规则(可能更早命中, definite=false)与策略链当前落点。assume_defaults 默认 true: 缺 port 按 443、缺 network 按 tcp、域名经核心 DNS 自动解析补 IP(fake-ip 不采用), 假设全部列在 assumptions, definite=true 也是带假设判定; 显式传参优先, assume_defaults=false 关闭。近似结果, 实际以 get_connections 为准。仅 mihomo/sing-box。",
			InputSchema: schema(map[string]any{
				"domain":          strProp("域名, 如 www.example.com (与 ip 至少给一个)"),
				"ip":              strProp("目标 IP (与 domain 至少给一个)"),
				"port":            intProp("可选目标端口, 缺省假设 443"),
				"network":         strProp("可选 tcp|udp, 缺省假设 tcp"),
				"in_type":         strProp("可选入站类型 TUN/REDIR/TPROXY/SOCKS/HTTP 等, 不假设"),
				"src_ip":          strProp("可选源 IP"),
				"src_port":        intProp("可选源端口"),
				"process":         strProp("可选进程名/路径, 不假设"),
				"assume_defaults": boolProp("默认 true: 自动补 port=443/network=tcp/域名解析 IP 并列入 assumptions; false 关闭"),
			}),
			Run: s.toolMatchRule,
		},
		{
			Name:        "query_dns",
			Description: "经核心 DNS 查询域名(controller /dns/query, 返回应答与 TTL)。仅 mihomo; fake-ip 模式下 A 记录可能是假地址。",
			InputSchema: schema(map[string]any{
				"name": strProp("域名, 如 example.com"),
				"type": strProp("记录类型, 默认 A (A/AAAA/CNAME/TXT/MX/NS/SRV/PTR/HTTPS 等)"),
			}, "name"),
			Run: s.toolQueryDNS,
		},
		{
			Name:        "get_dns_status",
			Description: "核心配置 dns 段摘要: enable/listen/enhanced-mode/fake-ip-range 与 filter 条数、nameserver(只保留 scheme://host)、nameserver-policy 键名。仅 mihomo/sing-box。",
			InputSchema: schema(map[string]any{}),
			Run:         s.toolGetDNSStatus,
		},
		{
			Name:        "get_node_detail",
			Description: "单个节点/策略组详情: 类型、alive、udp、延迟历史、所属 provider, 附配置文件中该节点的静态条目(脱敏, 主机名可见、凭据占位符; provider 节点无静态条目)。仅 mihomo/sing-box。",
			InputSchema: schema(map[string]any{
				"name": strProp("节点或策略组名"),
			}, "name"),
			Run: s.toolGetNodeDetail,
		},
		{
			Name:        "list_providers",
			Description: "proxy-provider 与 rule-provider 列表: 类型、vehicle、更新时间、节点/规则数、存活数、健康检查开关。不返回订阅 URL。仅 mihomo/sing-box。",
			InputSchema: schema(map[string]any{}),
			Run:         s.toolListProviders,
		},
		{
			Name:        "get_core_memory",
			Description: "核心内存: controller /memory 的 inuse/oslimit(mihomo/sing-box) + 核心进程 RSS/峰值(/proc)。",
			InputSchema: schema(map[string]any{}),
			Run:         s.toolGetCoreMemory,
		},
		{
			Name:        "get_tailscale_peers",
			Description: "内置 Tailscale peer 明细: hostname/MagicDNS 名/tailnet IP、在线状态、lastSeen、直连或 DERP relay、exit node 标记。仅白名单字段。",
			InputSchema: schema(map[string]any{}),
			Run:         s.toolGetTailscalePeers,
		},
		{
			Name:        "check_config",
			Description: "校验当前内核配置是否合法(box.tool check)。",
			InputSchema: schema(map[string]any{}),
			Run:         s.toolCheckConfig,
		},
		{
			Name:        "select_policy",
			Description: "切换策略组选中节点(校验组与节点存在)。仅 mihomo/sing-box。" + writeNote,
			Write:       true,
			InputSchema: schema(map[string]any{
				"group": strProp("策略组名"),
				"node":  strProp("要选中的节点名"),
			}, "group", "node"),
			Run: s.toolSelectPolicy,
		},
		{
			Name:        "set_mode",
			Description: "切换出站模式: rule | global | direct。仅 mihomo/sing-box。" + writeNote,
			Write:       true,
			InputSchema: schema(map[string]any{
				"mode": strProp("rule | global | direct"),
			}, "mode"),
			Run: s.toolSetMode,
		},
		{
			Name:        "test_delay",
			Description: "测试节点或策略组延迟(ms)。仅 mihomo/sing-box。" + writeNote,
			Write:       true,
			InputSchema: schema(map[string]any{
				"name": strProp("节点或策略组名"),
				"url":  strProp("可选测速 URL, 默认 https://www.gstatic.com/generate_204"),
			}, "name"),
			Run: s.toolTestDelay,
		},
		{
			Name:        "update_provider",
			Description: "立即更新一个 proxy-provider 或 rule-provider(重新拉取订阅, 最长约 60 秒)。仅 mihomo/sing-box。" + writeNote,
			Write:       true,
			InputSchema: schema(map[string]any{
				"name": strProp("provider 名, 见 list_providers"),
				"kind": strProp("proxy | rule, 默认 proxy"),
			}, "name"),
			Run: s.toolUpdateProvider,
		},
		{
			Name:        "close_connections",
			Description: "关闭活跃连接: id 关单条、domain 按主机名包含过滤批量关、all=true 关全部。必须指定其一。仅 mihomo/sing-box。" + writeNote,
			Write:       true,
			InputSchema: schema(map[string]any{
				"id":     strProp("连接 id, 见 get_connections"),
				"domain": strProp("只关主机名包含此字符串的连接"),
				"all":    boolProp("true 关全部连接"),
			}),
			Run: s.toolCloseConnections,
		},
		{
			Name:        "clear_dns_cache",
			Description: "清核心 DNS 与 fake-ip 缓存: mihomo/sing-box 经 clash API POST /cache/dns/flush 与 /cache/fakeip/flush, 逐项报告结果, 部分失败 ok=false 不掩盖(sing-box 旧版无 dns flush 端点会如实报 404)。其他内核明确不支持。" + writeNote,
			Write:       true,
			InputSchema: schema(map[string]any{}),
			Run:         s.toolClearDNSCache,
		},
		{
			Name:        "reload_config",
			Description: "热重载当前核心配置文件, 不重启核心。仅 mihomo 支持(PUT /configs?force=true, path 为实际配置文件路径); sing-box 的 PUT /configs 是 no-op, 明确报不支持并提示 restart_core, 不冒充热重载也不自动 fallback 到重启。settings.ini 变更不经此生效。" + writeNote,
			Write:       true,
			InputSchema: schema(map[string]any{}),
			Run:         s.toolReloadConfig,
		},
		{
			Name:        "update_subscription",
			Description: "更新订阅(box.tool subs, 最长约 180 秒): 下载订阅, 核心运行时随后 reload。副作用: mihomo 且 auto_modify_config=true 时重写核心配置 proxy-providers 段; renew=true 时整份替换 mihomo 配置并重启核心; sing-box 整份替换配置并重启核心。settings.ini update_subscription=false 或内核非 mihomo/sing-box 时直接拒绝不执行。运维级写权限(config_write=false 时仍可用)。" + writeNote,
			Write:       true,
			InputSchema: schema(map[string]any{}),
			Run:         s.toolUpdateSubscription,
		},
		{
			Name:        "update_geo",
			Description: "更新 GeoIP/GeoSite 数据(box.tool geox, 最长约 180 秒): 下载当前内核的 geo 数据文件, 核心运行时随后 reload(不重启)。不含订阅更新(geosub 合并命令未包装)。settings.ini update_geo=false 时直接拒绝不执行。运维级写权限(config_write=false 时仍可用)。" + writeNote,
			Write:       true,
			InputSchema: schema(map[string]any{}),
			Run:         s.toolUpdateGeo,
		},
		{
			Name:        "update_cnip",
			Description: "更新 CN IP 列表(box.tool upcnip, 最长约 120 秒): 按 settings 启用的族下载列表, 核心运行且 bypass_cn_ip=true 时重写入 cnip/cnip6 ipset; 不 reload/重启核心。未启用 CN 分流时为无操作成功。运维级写权限(config_write=false 时仍可用)。" + writeNote,
			Write:       true,
			InputSchema: schema(map[string]any{}),
			Run:         s.toolUpdateCNIP,
		},
		{
			Name:        "restart_core",
			Description: "重启代理内核并重建透明代理规则(box.service restart)。" + writeNote,
			Write:       true,
			InputSchema: schema(map[string]any{}),
			Run:         s.toolRestartCore,
		},
		{
			Name:        "start_box",
			Description: "启动 Box(核心 + 透明代理规则)。" + writeNote,
			Write:       true,
			InputSchema: schema(map[string]any{}),
			Run:         s.toolStartBox,
		},
		{
			Name:        "restart_tailscale",
			Description: "重启内置 Tailscale (/data/adb/modules/box_for_root/tailscale/box.tailscale restart, 含 Android 路由规则修正)。tailscale_enable=false 时仅返回未启用说明。" + writeNote,
			Write:       true,
			InputSchema: schema(map[string]any{}),
			Run:         s.toolRestartTailscale,
		},
		{
			Name:        "update_config_file",
			Description: "整份写入配置文件(target=core|settings)。content 中的 __BOX_REDACTED_n__ 占位符由服务端从当前文件恢复原值, 未知占位符拒绝写入。写入前用内核二进制校验(可用时)、自动备份旧文件、原子替换; expected_sha256 传 get_config_file 返回的 sha256 可防误覆盖(文件已变则在校验/备份前拒绝并返回当前 sha256); dry_run=true 只做占位符恢复+校验+脱敏 diff, 不写不备份不 reload; reload=true 时重启核心并检查进程与 controller /version(写入前 controller 已坏时不因此回滚), 不健康自动回滚备份并再重启。审计只记哈希不记内容。" + updateConfigNote,
			Write:       true,
			ConfigWrite: true,
			InputSchema: schema(map[string]any{
				"target":          strProp("core | settings, 默认 core"),
				"content":         strProp("完整新内容(上限 2MiB); 保留 get_config_file 返回的占位符原样"),
				"reload":          boolProp("默认 false; true 则写入后重启核心, 进程/controller 不健康自动回滚"),
				"expected_sha256": strProp("可选: 期望的当前文件 sha256(来自 get_config_file); 不一致时拒绝写入并返回当前 sha256"),
				"dry_run":         boolProp("默认 false; true 只校验并返回脱敏 diff 摘要, 不写文件、不备份、不 reload"),
			}, "content"),
			Run: s.toolUpdateConfigFile,
		},
		{
			Name:        "restore_config_backup",
			Description: "从 list_config_backups 的备份恢复配置文件(恢复前同样校验并备份当前文件, reload 语义同 update_config_file)。" + configWriteNote,
			Write:       true,
			ConfigWrite: true,
			InputSchema: schema(map[string]any{
				"name":   strProp("备份名, 如 core-20261228-233000"),
				"reload": boolProp("默认 false; true 则恢复后重启核心, 失败自动回滚"),
			}, "name"),
			Run: s.toolRestoreConfigBackup,
		},
		{
			Name:        "stop_box",
			Description: "停止 Box(透明代理规则 + 核心)。MCP 服务本身不受影响, 可再用 start_box 恢复。" + writeNote,
			Write:       true,
			InputSchema: schema(map[string]any{}),
			Run:         s.toolStopBox,
		},
	}
}

func (s *Server) findTool(name string) *toolDef {
	for _, t := range s.tools() {
		if t.Name == name {
			tool := t
			return &tool
		}
	}
	return nil
}

// --- argument helpers ---

func argString(args map[string]any, key string) string {
	if v, ok := args[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func argInt(args map[string]any, key string, def, min, max int) int {
	v, ok := args[key].(float64)
	if !ok {
		return def
	}
	n := int(v)
	if n < min {
		return min
	}
	if n > max {
		return max
	}
	return n
}

// --- shared helpers ---

func (s *Server) settings() (*Settings, error) {
	return parseSettingsFile(s.paths.settingsPath())
}

func (s *Server) requireControllerCore() (*Settings, error) {
	st, err := s.settings()
	if err != nil {
		return nil, fmt.Errorf("read settings.ini: %w", err)
	}
	bin := st.get("bin_name", "mihomo")
	if bin != "mihomo" && bin != "sing-box" {
		return nil, fmt.Errorf("当前内核 %s 不提供 Clash 兼容 API, 此工具仅支持 mihomo/sing-box; 可用 get_logs/get_overview/start_box/stop_box/restart_core", bin)
	}
	return st, nil
}

func decodeJSON(raw json.RawMessage, v any) error {
	return json.Unmarshal(raw, v)
}

// --- read tools ---

func (s *Server) toolGetOverview(ctx context.Context, _ map[string]any) (any, error) {
	st, err := s.settings()
	if err != nil {
		return nil, fmt.Errorf("read settings.ini: %w", err)
	}
	cfg := s.cfgSnapshot()
	out := map[string]any{
		"mcp_version":            mcpVersion,
		"mcp_build":              buildCommit,
		"mcp_allow_write":        cfg.AllowWrite,
		"mcp_allow_config_write": cfg.AllowConfigWrite,
		"config_write_setting":   cfg.ConfigWriteSetting,
		"mcp_listen":             cfg.Listen,
		"bin_name":               st.get("bin_name", "mihomo"),
		"network_mode":           st.get("network_mode", ""),
		"proxy_mode":             st.get("proxy_mode", ""),
		"boot_auto_start":        st.getBool("boot_auto_start", true),
		"core_running":           false,
		"controller_ok":          false,
	}
	if cfg.ConfigWriteWarning != "" {
		out["config_write_warning"] = cfg.ConfigWriteWarning
	}
	if cfg.ReloadWarning != "" {
		out["settings_reload_warning"] = cfg.ReloadWarning
	}
	if data, err := os.ReadFile(s.paths.modulePropPath()); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
				switch k {
				case "version":
					out["module_version"] = v
				case "versionCode":
					out["module_version_code"] = v
				case "name":
					out["module_name"] = v
				}
			}
		}
	}
	if pidData, err := os.ReadFile(filepath.Join(s.paths.runDir(), "box.pid")); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(pidData))); err == nil && pid > 0 {
			out["core_pid"] = pid
			if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err == nil {
				out["core_running"] = true
			}
			if fi, err := os.Stat(filepath.Join(s.paths.runDir(), "box.pid")); err == nil {
				out["core_uptime_seconds"] = int(time.Since(fi.ModTime()).Seconds())
			}
		}
	}
	// Controller diagnostics: derived address + where it came from +
	// classified failure, so a controller_ok=false report explains
	// itself (custom port not picked up vs secret mismatch vs core
	// down). Address/source only — never the secret.
	target := s.controller.target()
	out["controller_addr"] = target.displayAddr()
	out["controller_source"] = target.source
	out["controller_secret_set"] = target.secret != ""
	if bin := st.get("bin_name", "mihomo"); bin != "mihomo" && bin != "sing-box" {
		out["controller_error"] = "当前内核 " + bin + " 不提供 Clash 兼容 API"
	} else if raw, err := s.controller.get(ctx, "/version"); err != nil {
		out["controller_error"] = redactText(err.Error(), s.token, target.secret)
	} else {
		var v map[string]any
		if decodeJSON(raw, &v) == nil {
			out["controller_ok"] = true
			out["controller_version"] = v
		} else {
			out["controller_error"] = "controller /version 返回了非 JSON 内容"
		}
	}
	return out, nil
}

func (s *Server) toolGetSettings(_ context.Context, _ map[string]any) (any, error) {
	st, err := s.settings()
	if err != nil {
		return nil, fmt.Errorf("read settings.ini: %w", err)
	}
	keys := []string{
		"boot_auto_start", "bin_name", "auto_modify_config", "network_mode",
		"ipv6", "performance_mode", "proxy_mode", "proxy_tcp", "proxy_udp",
		"bypass_cn_ip", "enable_network_service_control", "renew",
		"update_subscription", "update_geo", "run_crontab", "interva_update",
		"use_ghproxy", "mihomo_stable", "singbox_stable",
		"mcp_enable", "mcp_listen", "mcp_allow_cidrs", "mcp_allow_write",
		"mcp_allow_config_write",
		"mcp_lockdown_controller",
	}
	out := map[string]any{}
	for _, k := range keys {
		if v, ok := st.Raw[k]; ok {
			out[k] = v
		}
	}
	out["subscription_url_mihomo_count"] = st.ArrayCount["subscription_url_mihomo"]
	out["subscription_url_singbox_set"] = st.Raw["subscription_url_singbox"] != ""
	out["githubtoken_set"] = st.Raw["githubtoken"] != ""
	return out, nil
}

type proxyEntry struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Now     string   `json:"now"`
	All     []string `json:"all"`
	History []struct {
		Delay int `json:"delay"`
	} `json:"history"`
}

func (s *Server) fetchProxies(ctx context.Context) (map[string]proxyEntry, error) {
	raw, err := s.controller.get(ctx, "/proxies")
	if err != nil {
		return nil, err
	}
	var resp struct {
		Proxies map[string]proxyEntry `json:"proxies"`
	}
	if err := decodeJSON(raw, &resp); err != nil {
		return nil, fmt.Errorf("parse /proxies: %w", err)
	}
	return resp.Proxies, nil
}

func (s *Server) toolListPolicies(ctx context.Context, _ map[string]any) (any, error) {
	if _, err := s.requireControllerCore(); err != nil {
		return nil, err
	}
	proxies, err := s.fetchProxies(ctx)
	if err != nil {
		return nil, err
	}
	groups := []map[string]any{}
	for name, p := range proxies {
		if len(p.All) == 0 {
			continue
		}
		members := []map[string]any{}
		for _, member := range p.All {
			m := map[string]any{"name": member}
			if mp, ok := proxies[member]; ok && len(mp.History) > 0 {
				m["delay_ms"] = mp.History[len(mp.History)-1].Delay
			}
			members = append(members, m)
		}
		groups = append(groups, map[string]any{
			"name": name, "type": p.Type, "now": p.Now, "members": members,
		})
	}
	sort.Slice(groups, func(i, j int) bool {
		return groups[i]["name"].(string) < groups[j]["name"].(string)
	})
	return map[string]any{"groups": groups, "group_count": len(groups)}, nil
}

type connectionEntry struct {
	ID       string   `json:"id"`
	Upload   int64    `json:"upload"`
	Download int64    `json:"download"`
	Start    string   `json:"start"`
	Chains   []string `json:"chains"`
	Rule     string   `json:"rule"`
	Metadata struct {
		Network       string `json:"network"`
		Type          string `json:"type"`
		Host          string `json:"host"`
		DestinationIP string `json:"destinationIP"`
		SourceIP      string `json:"sourceIP"`
	} `json:"metadata"`
}

type connectionsResp struct {
	DownloadTotal int64             `json:"downloadTotal"`
	UploadTotal   int64             `json:"uploadTotal"`
	Connections   []connectionEntry `json:"connections"`
}

func (s *Server) fetchConnections(ctx context.Context) (*connectionsResp, error) {
	raw, err := s.controller.get(ctx, "/connections")
	if err != nil {
		return nil, err
	}
	var resp connectionsResp
	if err := decodeJSON(raw, &resp); err != nil {
		return nil, fmt.Errorf("parse /connections: %w", err)
	}
	return &resp, nil
}

func summarizeConnection(c connectionEntry) map[string]any {
	return map[string]any{
		"id": c.ID, "host": c.Metadata.Host,
		"destination_ip": c.Metadata.DestinationIP,
		"source_ip":      c.Metadata.SourceIP,
		"network":        c.Metadata.Network, "type": c.Metadata.Type,
		"rule": c.Rule, "chains": c.Chains,
		"upload": c.Upload, "download": c.Download, "start": c.Start,
	}
}

func (s *Server) toolGetConnections(ctx context.Context, args map[string]any) (any, error) {
	if _, err := s.requireControllerCore(); err != nil {
		return nil, err
	}
	resp, err := s.fetchConnections(ctx)
	if err != nil {
		return nil, err
	}
	domain := strings.ToLower(argString(args, "domain"))
	limit := argInt(args, "limit", 100, 1, 500)
	out := []map[string]any{}
	for _, c := range resp.Connections {
		if domain != "" && !strings.Contains(strings.ToLower(c.Metadata.Host), domain) {
			continue
		}
		out = append(out, summarizeConnection(c))
		if len(out) >= limit {
			break
		}
	}
	return map[string]any{
		"total_connections": len(resp.Connections),
		"returned":          len(out),
		"download_total":    resp.DownloadTotal,
		"upload_total":      resp.UploadTotal,
		"connections":       out,
	}, nil
}

type ruleEntry struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
	Proxy   string `json:"proxy"`
}

func (s *Server) fetchRules(ctx context.Context) ([]ruleEntry, error) {
	raw, err := s.controller.get(ctx, "/rules")
	if err != nil {
		return nil, err
	}
	var resp struct {
		Rules []ruleEntry `json:"rules"`
	}
	if err := decodeJSON(raw, &resp); err != nil {
		return nil, fmt.Errorf("parse /rules: %w", err)
	}
	return resp.Rules, nil
}

func (s *Server) toolGetRules(ctx context.Context, args map[string]any) (any, error) {
	if _, err := s.requireControllerCore(); err != nil {
		return nil, err
	}
	rules, err := s.fetchRules(ctx)
	if err != nil {
		return nil, err
	}
	keyword := strings.ToLower(argString(args, "keyword"))
	offset := argInt(args, "offset", 0, 0, 100000)
	limit := argInt(args, "limit", 100, 1, 500)
	filtered := []map[string]any{}
	for i, r := range rules {
		if keyword != "" {
			hay := strings.ToLower(r.Type + " " + r.Payload + " " + r.Proxy)
			if !strings.Contains(hay, keyword) {
				continue
			}
		}
		filtered = append(filtered, map[string]any{
			"index": i, "type": r.Type, "payload": r.Payload, "proxy": r.Proxy,
		})
	}
	total := len(filtered)
	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return map[string]any{
		"total_rules": len(rules), "matched": total,
		"offset": offset, "returned": end - offset,
		"rules": filtered[offset:end],
	}, nil
}

func (s *Server) toolDiagnoseDomain(ctx context.Context, args map[string]any) (any, error) {
	domain := strings.ToLower(strings.TrimSuffix(argString(args, "domain"), "."))
	if domain == "" {
		return nil, fmt.Errorf("domain is required")
	}
	if _, err := s.requireControllerCore(); err != nil {
		return nil, err
	}
	out := map[string]any{"domain": domain}

	if resp, err := s.fetchConnections(ctx); err == nil {
		conns := []map[string]any{}
		for _, c := range resp.Connections {
			if strings.Contains(strings.ToLower(c.Metadata.Host), domain) {
				conns = append(conns, summarizeConnection(c))
			}
		}
		out["active_connections"] = conns
	} else {
		out["connections_error"] = err.Error()
	}

	// mcp27: reuse match_rule's local evaluation (RULE-SET local
	// cache incl. mrs, assume_defaults) so both tools report the
	// same matched rule/policy/definite/assumptions instead of
	// diagnose_domain only literal-matching DOMAIN*/MATCH.
	margs := make(map[string]any, len(args))
	for k, v := range args {
		margs[k] = v
	}
	margs["domain"] = domain
	if mr, err := s.evalMatchRule(ctx, margs); err == nil {
		out["match_rule"] = mr
		for _, k := range []string{
			"input", "assumptions", "total_rules", "matched",
			"matched_detail", "definite", "definite_note",
			"skipped_unevaluable_count", "skipped_unevaluable",
			"policy_chain", "policy_chain_error",
		} {
			if v, ok := mr[k]; ok {
				out[k] = v
			}
		}
	} else if errors.Is(err, errMatchRulesFetch) {
		out["rules_error"] = err.Error()
	} else {
		return nil, err
	}

	if proxies, err := s.fetchProxies(ctx); err == nil {
		now := map[string]string{}
		for name, p := range proxies {
			if len(p.All) > 0 {
				now[name] = p.Now
			}
		}
		out["policy_groups_now"] = now
	}
	out["note"] = "matched/definite/assumptions/policy_chain 与 match_rule 同一本地求值(含 RULE-SET 本地缓存/mrs, assume_defaults 默认补 port=443/network=tcp 并经核心 DNS 解析 IP, fake-ip 不采用); GEOIP/GEOSITE、sing-box binary 规则集等仍无法本地求值, 列在 skipped_unevaluable, 排在命中前时 definite=false。近似结果, 实际命中以 active_connections 的 rule/chains 为准。"
	return out, nil
}

func (s *Server) toolGetTraffic(ctx context.Context, args map[string]any) (any, error) {
	if _, err := s.requireControllerCore(); err != nil {
		return nil, err
	}
	sample := argInt(args, "sample_seconds", 1, 0, 5)
	first, err := s.fetchConnections(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]any{
		"download_total":     first.DownloadTotal,
		"upload_total":       first.UploadTotal,
		"active_connections": len(first.Connections),
	}
	if sample > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(sample) * time.Second):
		}
		second, err := s.fetchConnections(ctx)
		if err == nil {
			out["download_rate_bps"] = (second.DownloadTotal - first.DownloadTotal) / int64(sample)
			out["upload_rate_bps"] = (second.UploadTotal - first.UploadTotal) / int64(sample)
			out["download_total"] = second.DownloadTotal
			out["upload_total"] = second.UploadTotal
			out["active_connections"] = len(second.Connections)
		}
	}
	return out, nil
}

func (s *Server) toolGetLogs(_ context.Context, args map[string]any) (any, error) {
	file := argString(args, "file")
	if file == "" {
		file = "runs"
	}
	lines := argInt(args, "lines", 200, 1, 500)
	var path string
	switch file {
	case "runs":
		path = filepath.Join(s.paths.runDir(), "runs.log")
	case "mcp":
		path = filepath.Join(s.paths.runDir(), "mcp.log")
	case "core":
		st, err := s.settings()
		if err != nil {
			return nil, err
		}
		bin := st.get("bin_name", "mihomo")
		// bin_name comes from settings; keep it a plain filename.
		if bin != filepath.Base(bin) || strings.Contains(bin, "..") {
			return nil, fmt.Errorf("invalid bin_name in settings.ini")
		}
		path = filepath.Join(s.paths.runDir(), bin+".log")
	default:
		return nil, fmt.Errorf("file must be one of runs|core|mcp")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read log %s: %w", file, err)
	}
	all := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	text := redactText(strings.Join(all, "\n"), s.token, s.currentControllerSecret())
	return map[string]any{
		"file": file, "lines_returned": len(all),
		"log": truncateOutput(text, 64<<10),
	}, nil
}

func (s *Server) toolCheckConfig(ctx context.Context, _ map[string]any) (any, error) {
	out, err := s.runScript(ctx, 60*time.Second, "box.tool", "check")
	if err != nil {
		return map[string]any{"ok": false, "output": out}, err
	}
	return map[string]any{"ok": true, "output": out}, nil
}

// --- write tools ---

func (s *Server) toolSelectPolicy(ctx context.Context, args map[string]any) (any, error) {
	group, node := argString(args, "group"), argString(args, "node")
	if group == "" || node == "" {
		return nil, fmt.Errorf("group and node are required")
	}
	if _, err := s.requireControllerCore(); err != nil {
		return nil, err
	}
	proxies, err := s.fetchProxies(ctx)
	if err != nil {
		return nil, err
	}
	g, ok := proxies[group]
	if !ok || len(g.All) == 0 {
		return nil, fmt.Errorf("策略组不存在: %s", group)
	}
	found := false
	for _, m := range g.All {
		if m == node {
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("节点 %s 不在策略组 %s 中", node, group)
	}
	if _, err := s.controller.do(ctx, "PUT", "/proxies/"+escapeSegment(group),
		map[string]any{"name": node}); err != nil {
		return nil, err
	}
	return map[string]any{"group": group, "selected": node, "previous": g.Now}, nil
}

func (s *Server) toolSetMode(ctx context.Context, args map[string]any) (any, error) {
	mode := strings.ToLower(argString(args, "mode"))
	switch mode {
	case "rule", "global", "direct":
	default:
		return nil, fmt.Errorf("mode must be rule|global|direct")
	}
	if _, err := s.requireControllerCore(); err != nil {
		return nil, err
	}
	if _, err := s.controller.do(ctx, "PATCH", "/configs",
		map[string]any{"mode": mode}); err != nil {
		return nil, err
	}
	return map[string]any{"mode": mode}, nil
}

func (s *Server) toolTestDelay(ctx context.Context, args map[string]any) (any, error) {
	name := argString(args, "name")
	if name == "" {
		return nil, fmt.Errorf("name is required")
	}
	testURL := argString(args, "url")
	if testURL == "" {
		testURL = "https://www.gstatic.com/generate_204"
	}
	if _, err := s.requireControllerCore(); err != nil {
		return nil, err
	}
	path := "/proxies/" + escapeSegment(name) + "/delay?timeout=5000&url=" + url.QueryEscape(testURL)
	raw, err := s.controller.get(ctx, path)
	if err != nil {
		return nil, err
	}
	var resp map[string]any
	if err := decodeJSON(raw, &resp); err != nil {
		return nil, err
	}
	resp["name"] = name
	return resp, nil
}

func (s *Server) toolRestartCore(ctx context.Context, _ map[string]any) (any, error) {
	out, err := s.runScript(ctx, 120*time.Second, "box.service", "restart")
	if err != nil {
		return map[string]any{"ok": false, "output": out}, err
	}
	return map[string]any{"ok": true, "output": out}, nil
}

func (s *Server) toolStartBox(ctx context.Context, _ map[string]any) (any, error) {
	out1, err := s.runScript(ctx, 120*time.Second, "box.service", "start")
	if err != nil {
		return map[string]any{"ok": false, "output": out1}, err
	}
	out2, err := s.runScript(ctx, 120*time.Second, "box.iptables", "enable")
	if err != nil {
		return map[string]any{"ok": false, "output": out1 + out2}, err
	}
	return map[string]any{"ok": true, "output": out1 + out2}, nil
}

func (s *Server) toolStopBox(ctx context.Context, _ map[string]any) (any, error) {
	out1, err := s.runScript(ctx, 120*time.Second, "box.iptables", "disable")
	if err != nil {
		return map[string]any{"ok": false, "output": out1}, err
	}
	out2, err := s.runScript(ctx, 120*time.Second, "box.service", "stop")
	if err != nil {
		return map[string]any{"ok": false, "output": out1 + out2}, err
	}
	return map[string]any{"ok": true, "output": out1 + out2}, nil
}

func (s *Server) toolGetTailscaleStatus(ctx context.Context, _ map[string]any) (any, error) {
	st, err := s.settings()
	if err != nil {
		return nil, fmt.Errorf("read settings.ini: %w", err)
	}
	enabled := st.getBool("tailscale_enable", false)
	out := map[string]any{"enabled": enabled}
	if !enabled {
		out["note"] = "tailscale_enable 不是 true, 内置 Tailscale 未启用 (见 docs/tailscale.md)"
		return out, nil
	}
	status, errText, err := s.fetchTailscaleStatus(ctx)
	if err != nil {
		out["running"] = false
		out["error"] = errText
		return out, nil
	}
	// Only whitelisted fields are returned; node keys and any key-like
	// material in the raw status never leave the device. Peer detail
	// is in get_tailscale_peers.
	out["running"] = true
	out["backend_state"] = status.BackendState
	out["auth_url_present"] = status.AuthURL != ""
	out["magic_dns_suffix"] = status.MagicDNSSuffix
	if status.CurrentTailnet != nil {
		out["tailnet"] = status.CurrentTailnet.Name
	}
	if status.Self != nil {
		out["self_hostname"] = status.Self.HostName
		out["self_dns_name"] = strings.TrimSuffix(status.Self.DNSName, ".")
		out["self_ips"] = status.Self.TailscaleIPs
		out["self_online"] = status.Self.Online
	}
	online := 0
	exitNode := ""
	for _, peer := range status.Peer {
		if peer.Online {
			online++
		}
		if peer.ExitNode {
			exitNode = peer.HostName
		}
	}
	out["peer_count"] = len(status.Peer)
	out["peers_online"] = online
	out["exit_node"] = exitNode
	return out, nil
}

func (s *Server) toolRestartTailscale(ctx context.Context, _ map[string]any) (any, error) {
	out, err := s.runFixed(ctx, 120*time.Second, s.paths.tailscaleScriptPath(), "restart")
	if err != nil {
		return map[string]any{"ok": false, "output": out}, err
	}
	return map[string]any{"ok": true, "output": out}, nil
}
