# Mihomo for Root

Mihomo for Root 是 mihomo 专用透明代理工具箱 + 内置 MCP Server + 系统级 Tailscale，让 AI 客户端经 tailnet 安全地诊断、运维和改配置你的 Android Root 代理。

本仓库源自 [boxproxy/box](https://github.com/boxproxy/box)（模块名 **Mihomo for Root**，作者 Jacker），在上游基础上新增 MCP 与 Tailscale 两部分；mcp29 起全改名：模块 ID `mihomo_for_root`、工作目录 `/data/adb/mihomo`、脚本 `mihomo.*`。从旧版（ID `box_for_root`、目录 `/data/adb/box`）升级时安装器自动迁移 settings、核心配置、MCP token 与 Tailscale 身份到新目录，旧目录保留作备份，确认正常后请在管理器卸载旧模块。更新源为本仓库的 `update.json`，发布包见 [Releases](https://github.com/jackerjiang/mihomo-for-root/releases)。

## 特性

- **透明代理工具箱**（上游，mihomo 专用）：管理 mihomo 核心，TProxy / Redirect / Tun / Mixed / Enhance 多网络模式，订阅、Geo 资源与 WebUI 维护脚本。mcp28 起已移除 sing-box / xray / v2fly / hysteria / v2ray 支持；旧配置 `bin_name` 非 `mihomo` 会报错，请改回 `mihomo` 并把核心配置迁移到 `mihomo/config.yaml`。
- **MCP Server**（Go arm64，独立于代理核心）：37 个白名单工具，核心停止或配置出错时仍可达；只读默认、写权限分级门控、整份配置脱敏读写（占位符恢复、校验、自动备份、失败回滚）、`match_rule` 本地规则求值（含 mrs 规则集、逻辑规则、自动补 IP/端口）。见 [docs/mcp.md](docs/mcp.md)。
- **系统级 Tailscale**（root `tailscaled`）：整机加入 tailnet，不占 VPN 名额；与 TUN/TPROXY 共存处理（fwmark 豁免、MagicDNS、goto 路由影子、monitor 自愈、fake-ip 下经核心代理登录）。见 [docs/tailscale.md](docs/tailscale.md)。
- **WebUI**：iOS 分组列表风状态页（深/浅双主题），状态 / 日志 / 节点 / 健康四视图，MCP、Tailscale、运维写、配置写开关，令牌脱敏显示与一键复制客户端配置。
- **自更新**：模块管理器经 `update.json` 检测新版（versionCode 为整数，`YYYYMMDDNN` 方案）；Release 附 `SHA256SUMS` 校验。

## 安装

1. 从 [Releases](https://github.com/jackerjiang/mihomo-for-root/releases) 下载最新 `mihomo-for-root-1.2.8-mcpXX.zip`（可选：`sha256sum -c SHA256SUMS` 核对）。
2. 在 KernelSU / Magisk / APatch 中刷入模块 zip 并重启。刷入前建议备份现有 `/data/adb/mihomo/` 配置；升级会保留 `settings.ini` 同名键、MCP token 与 Tailscale 身份。
3. 打开模块 WebUI：
   - **开 MCP**：拨「MCP 服务器」开关（默认监听 `0.0.0.0:9979`）。按需再拨「运维写」「配置写」权限开关（默认关/跟随）。
   - **开 Tailscale**：拨「Tailscale」开关，首次需登录 tailnet（浏览器登录链接或 auth key，见 [docs/tailscale.md](docs/tailscale.md)）。
   - **连接客户端**：在「连接信息」点「复制客户端配置」，把 `mcpServers.mihomo` JSON 粘到 MCP 客户端；地址为 `http://<tailnet IP>:9979/mcp`，鉴权为 Bearer token。
4. 之后更新走模块管理器自更新提示，或手动刷新版 zip。

MCP 与 Tailscale 均**默认关闭**，需在 WebUI 或 `/data/adb/mihomo/settings.ini` 显式开启（`mcp_enable` / `tailscale_enable`）。

## MCP 工具清单（37）

### 只读（21）

| 工具 | 说明 |
| --- | --- |
| `get_overview` | 总览：模块/核心版本、模式、核心与 controller 状态、写权限 |
| `get_health` | 结构化健康检查：核心、controller、权限、Tailscale、ip rule、TUN bypass、日志大小 |
| `get_settings` | 脱敏关键设置（订阅只报数量） |
| `list_policies` | 策略组、当前选中与成员延迟 |
| `get_connections` | 活跃连接（域名、命中规则、策略链、流量） |
| `get_rules` | 规则列表（关键词过滤、分页） |
| `diagnose_domain` | 域名综合诊断（连接、命中规则与 match_rule 同一本地求值含 RULE-SET/mrs、策略落点） |
| `get_traffic` | 总流量与上下行速率快照 |
| `get_logs` | 白名单日志尾部（脱敏） |
| `get_request_logs` | 核心请求/运行日志（解析、level 过滤、脱敏） |
| `match_rule` | 解释域名/IP 命中哪条规则（本地求值，含 RULE-SET/mrs） |
| `query_dns` | 经核心 DNS 查询（mihomo） |
| `get_dns_status` | 核心 dns 段摘要 |
| `get_node_detail` | 节点/策略组详情与配置静态条目（脱敏） |
| `list_providers` | proxy/rule provider 列表（不返回订阅 URL） |
| `get_core_memory` | 核心内存（controller + 进程 RSS） |
| `get_tailscale_status` | Tailscale 状态摘要（backend、本机名/IP、peer 数） |
| `get_tailscale_peers` | peer 明细（在线、直连/DERP、exit node 标记） |
| `get_config_file` | 整份配置脱敏读（占位符；原文需配置写权限） |
| `list_config_backups` | 配置备份列表（每 target 最近 10 份） |
| `check_config` | 校验当前 mihomo 配置 |

### 运维写（14，需 `mcp_allow_write=true`）

| 工具 | 说明 |
| --- | --- |
| `select_policy` | 切换策略组选中节点 |
| `set_mode` | 切换 rule / global / direct 模式 |
| `test_delay` | 测节点/策略组延迟 |
| `update_provider` | 立即更新一个 provider |
| `close_connections` | 关闭连接（单条/按域名/全部） |
| `clear_dns_cache` | 清 DNS 与 fake-ip 缓存 |
| `reload_config` | 热重载核心配置（mihomo） |
| `update_subscription` | 更新订阅（`mihomo.tool subs`） |
| `update_geo` | 更新 Geo 数据（`mihomo.tool geox`） |
| `update_cnip` | 更新 CN IP 列表（`mihomo.tool upcnip`） |
| `restart_core` | 重启代理内核 |
| `start_mihomo` / `stop_mihomo` | 启动 / 停止 Mihomo（MCP 本身不受影响） |
| `restart_tailscale` | 重启内置 Tailscale（含路由修正） |

### 配置写（2，另需 `mcp_allow_config_write` 非 false）

| 工具 | 说明 |
| --- | --- |
| `update_config_file` | 整份写配置：占位符恢复、内核校验、自动备份、原子替换、`expected_sha256` 防误覆盖、`dry_run` 脱敏 diff、reload 不健康自动回滚 |
| `restore_config_backup` | 从备份恢复配置（同校验/备份/回滚流水线） |

权限热重读：改 `settings.ini` 的写权限后下次请求即生效，不用重启；`config_write=false` 时仍可经 MCP 只改回该键本身恢复权限。

## Tailscale 说明

- 系统级 root `tailscaled`（官方静态 arm64 二进制随包分发），状态与身份保存在 `/data/adb/mihomo/tailscale-state/`，升级保留、卸载删除。
- 与透明代理共存：tailnet 网段与 MagicDNS 在捕获/DNS 劫持前豁免；Android ip rule 用 goto 影子（pref 5200）避开与 `tailscaled` 抢规则；monitor 守护登录与规则自愈；fake-ip + tproxy 下控制面经核心代理出站、自动注入 fake-ip-filter。
- 支持 accept-routes、advertise-routes、exit node、自定义 control URL（Headscale）等 settings，详见 [docs/tailscale.md](docs/tailscale.md)。

## 安全说明

- MCP 与 Tailscale **默认关闭**；写权限默认关，配置写可单独关（分级门控）。
- MCP 需 Bearer token 鉴权（`/data/adb/mihomo/mcp.token`，0600，升级保留），并有来源 CIDR 白名单（默认 tailnet + loopback）与鉴权失败限速。
- 只暴露白名单工具，无任意 shell/文件访问；输出脱敏订阅 URL、token、secret 等，整份配置读写用编号占位符，原文读需配置写权限并记审计。
- MCP 启用时收口核心无鉴权 controller 暴露（改 loopback + secret，不覆盖用户自定义）。
- 写操作串行执行并记审计日志（只记哈希/大小，不记内容）。

## 文档

- [docs/mcp.md](docs/mcp.md)：MCP 工具、权限与配置读写细节
- [docs/tailscale.md](docs/tailscale.md)：Tailscale 开启、登录与共存说明
- [docs/design.md](docs/design.md)：设计与现状记录（已验证/未验证）
- [docs/RELEASE_NOTES.md](docs/RELEASE_NOTES.md)：发版流程

## 项目结构

模块工作目录：`/data/adb/mihomo/`

```text
/data/adb/mihomo/
├── bin/                # 代理核心与工具二进制
├── mihomo/             # mihomo 配置目录
├── scripts/            # mihomo.service / mihomo.iptables / mihomo.tool
├── mcp/                # MCP 服务与生命周期脚本
├── tailscale/          # Tailscale 二进制与生命周期脚本
├── run/                # 运行时状态与日志
└── settings.ini        # 全局配置（shell 脚本）
```

## 致谢

上游 [boxproxy/box](https://github.com/boxproxy/box) 及其源头 box4magisk、AndroidTProxyShell、taamarin/box_for_magisk；Tailscale 官方二进制（BSD-3-Clause，见 `tailscale/LICENSE`）；mrs 解析依赖 klauspost/compress（BSD-3-Clause）。

## 许可证

GPL-3.0，见 [LICENSE](LICENSE)。
