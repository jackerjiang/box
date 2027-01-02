# Box for Root MCP + Tailscale 设计文档（活文档）

> 正本位置：仓库内 `docs/design.md`。交付副本在
> `~/workspace/your_files/boxproxy-mcp-design/boxproxy-box-mcp-design.md`，
> 两份内容一致，修改时先改正本再同步副本。
> 状态截至 1.2.8-mcp38（versionCode 2027010211）。
> 使用说明见 `docs/mcp.md` 与 `docs/tailscale.md`，本文记录设计与现状。

## 1. 仓库基线与发布状态

- 上游仓库：`boxproxy/box`（不是 taamarin/box_for_magisk，两者模块 ID
  同为 `box_for_root`、同用 `/data/adb/box`，不能共存，装一个替换另一个）。
- 基线：master `ab94b42`，上游正式版 1.2.8（versionCode 20260613），
  GPL-3.0。默认核心 mihomo，默认网络模式 tun，另支持 tproxy/redirect 等。
- 本 fork 在此基线上增加 MCP Server 与系统级 Tailscale。用户
  2026-12-29 决定推自己的 GitHub fork `jackerjiang/box` 自维护
  （不提上游 PR）；发布准备已做（updateJson/update.json 指向
  fork、release.yml 仓库地址动态化、mrs fixture base64 内嵌、
  README fork 说明）；已推送并发布首个 Release 1.2.8-mcp12。
- versionCode 方案（2026-12-29 定）：`YYYYMMDDNN`（日期+当日
  序号，10 位单调），`module.prop` 为唯一真源，发版前本地 bump；
  release workflow 只校验（tag=version、格式、>上个 tag 的
  code）不改写，update.json 用同一值；debug 不改 code。过渡：
  mcp12 本地包 20261239、Release zip/update.json 20261228 不重发，
  mcp13 起 `2026122901` 大于两者，方案生效。细节见 `docs/RELEASE_NOTES.md`。
- mcp14 发布工程：release workflow 生成 SHA256SUMS 随 Release
  上传（`sha256sum -c SHA256SUMS` 校验）；upstream-check workflow
  每周一 02:17 UTC + 手动检查上游 boxproxy/box 落后提交数，
  落后则开/更新固定标题 Issue（label upstream，去重评论），
  不自动 merge。WebUI：webroot/index.html 落地页经 KernelSU/APatch
  ksu.exec 桥读状态（回调参数是全局函数名字符串，mcp16 修复此前传函数对象永不回调；8 秒超时 reject；token 只在 shell 内脱敏为前4…后4，完整值
  不进页面）、开关四项 settings 键（MCP/Tailscale/运维写/配置写）并重启对应服务（confirm 先行；mcp18 起 iOS 分组列表风、连接信息区可复制含完整令牌的客户端配置，令牌不显示在页面；mcp19 起顶部 segmented 四视图 状态/日志/节点/健康——日志 tail 200 行 shell 脱敏、节点 JS 解析 status --json 且 Self 置顶、健康页 shell 采集 + JS 按 get_health 口径判定；mcp20 起节点页与状态页 Self 设备名优先 DNSName 第一段、无则回退 HostName，后台改名即时反映）；
  box.tool webroot() 只注入核心面板地址占位行，不再覆盖页面；
  Magisk 无 WebUI、页面无桥时静态说明。
- 上一已交付包：`box-1.2.8-mcp11.zip`（规则类型归一化），真机
  match_rule 已判出 mrs 规则集，三域名命中对应规则集，
  skipped 从 34 降到 11-12（全是缺端口/IP/网络输入的规则，
  用户不用 GEOIP/GEOSITE）。
- 当前包 `box-1.2.8-mcp38.zip`（多内核 + 防断网门控/假成功修复 + 下载校验/settings 报告与 0600 + NAT DNS 链拆分/失败日志带 stderr + pid 判断统一；mcp33 全局锁因真机自锁已于 mcp38 回退，start.sh 开机清理残留 box.lock；mcp28 只-mihomo 与 mcp29 改名 Mihomo for Root 已撤销，mcp30/mcp31 为恢复版）：
  本文档随包分发，无法自引包哈希，大小/SHA-256 以交付消息与
  测试清单为准。

## 2. 架构

```
AI 客户端 ──Tailscale/WireGuard──▶ box-mcp (Go arm64, root, :9979/mcp)
                                      │ 白名单工具，固定 argv
                                      ├─▶ 核心 controller (127.0.0.1, secret)
                                      ├─▶ box.service / box.tool 固定命令
                                      ├─▶ 配置文件（脱敏读/校验写/备份）
                                      └─▶ tailscale CLI (本地 socket)
tailscaled (root, tailscale0) ── 独立 tun，作为一台设备加入 tailnet
代理核心 (mihomo/sing-box/…) ── TUN / TPROXY / Redirect 透明代理
```

- MCP 是 `mcp-src/` 中的 Go 程序（唯一第三方依赖为
  klauspost/compress 的 zstd 解压，mcp10 引入），交叉编译为
  arm64 静态二进制 `mcp/box-mcp`。协议为 Streamable HTTP
  `POST /mcp`，无状态，支持 initialize 版本协商
  （2025-06-18 / 2025-03-26，未知版本回退）、ping、tools/list、
  tools/call；`GET /mcp` 返回 405，拒绝带 Origin 的请求。
- MCP 与 Tailscale 都独立于代理核心运行：核心停止、manual 模式、
  模块在管理器中被禁用时仍可达，以便远程诊断与恢复。
  `start.sh` 在 manual 模式提前退出之前先启动两者。
  代价是「禁用模块」停不掉它们，彻底关闭要改 settings 并重启，
  或执行各自的 stop 命令（文档已明示）。
- 生命周期脚本：`mcp/box.mcp {start|stop|restart|status|token}`、
  `tailscale/box.tailscale {start|stop|restart|status|fix-rules|login-url}`，
  均不在 PATH 中，用户可见提示一律用完整安装路径。
- 版本号构建时由 module.prop 经 `-ldflags -X` 注入
  healthz / serverInfo / get_overview / `-version`，build.sh 校验
  二进制与模块版本一致，不一致直接报错（mcp2 曾报旧版本，真机反馈）。

## 3. 安全模型与默认值

- **默认全关**：`mcp_enable=false`、`mcp_allow_write=false`、
  `tailscale_enable=false`，开启一个不连带开启另一个；
  写工具在关闭时描述中标注 currently disabled。
- **双层防护**：Bearer token（常量时间比较）+ 来源 CIDR 白名单
  （默认 `100.64.0.0/10 fd7a:115c:a1e0::/48 127.0.0.0/8 ::1/128`）。
  `/healthz` 同样需要鉴权。传输为明文 HTTP，靠 Tailscale 隧道加密；
  不要把白名单放宽到局域网/公网后仍用明文。
- **密钥分离**：MCP token 在 `/data/adb/box/mcp.token`（0600，
  首次启用生成，升级保留）；controller secret 在
  `/data/adb/box/mcp.controller-secret`（0600，升级保留）；
  Tailscale auth key 在 `/data/adb/box/tailscale.authkey`（0600，
  经 `--auth-key=file:` 传入，不进 argv/日志/settings）；
  Tailscale 状态在 `/data/adb/box/tailscale-state/`（0700，升级保留）。
- **白名单表面**：root 进程只提供固定工具与固定 argv 命令，
  没有任意 shell、没有任意文件读写。唯一整份文件读写是两个固定
  目标（核心配置、settings.ini），路径解析后限制在 box 目录内。
- **controller lockdown**（`mcp_lockdown_controller=true`，默认开）：
  上游默认 mihomo 配置暴露无鉴权 `0.0.0.0:9090` controller，
  同局域网任何设备可切节点。启用 MCP 时，默认无鉴权监听
  （含带引号写法、空 secret）改到 `127.0.0.1:9090` 并设 secret，
  代价是局域网 dashboard 直开失效。用户已自定义地址+secret 时
  逐字节不改；自定义无 secret 只警告。收口在核心准备配置时生效，
  受 `auto_modify_config` 门控。
- **审计**：写操作与鉴权失败记 `/data/adb/box/run/mcp-audit.log`，
  参数脱敏；配置写入只记新旧 sha256/大小/备份名，不记内容；
  raw 读配置单独审计。工具输出与日志统一脱敏订阅 URL、token、
  secret、auth key（`tskey-`、`ghp_` 等模式）。
- **鉴权失败限速**（mcp7）：按来源 IP 内存计数，1 分钟内失败
  20 次（坏 token/白名单外/Origin 均计）后该 IP 返回 429 并
  拒绝 1 分钟（Retry-After，期间正确 token 也拒绝），成功鉴权
  清零。审计只记窗口首条失败与触发限速的汇总行，刷请求不再
  逐条刷爆审计日志；token 永不进日志。
- **日志轮转**（mcp7）：1MiB 上限、保留 `.1`/`.2`。审计日志由
  box-mcp 写入时 rename 轮转（每行 open-append + 审计锁，无丢失）；
  `mcp.log`/`tailscaled.log` 是守护进程持 O_APPEND fd 的 shell
  重定向日志，rename 会让守护进程继续写旧 inode，故用
  copytruncate（保 inode/mode，O_APPEND 写入方自动续写新文件；
  仅拷贝与截断之间写入的少量字节可能重复/丢失）。box-mcp 每分钟
  轮转一次，box.mcp/box.tailscale 启动时与 Tailscale monitor
  轮询时也轮转，MCP 关闭时仍覆盖 tailscaled 日志。核心日志维持
  原有 `.old.log` 机制（核心启动轮转、一天前日志清理），
  runs.log 核心启动截断，均不重复造。
- **写串行与超时**：写工具串行执行、固定 argv、带超时与输出截断。

## 4. 设置项

MCP（`box/settings.ini`）：

| 设置 | 默认 | 说明 |
| --- | --- | --- |
| `mcp_enable` | `false` | 总开关 |
| `mcp_listen` | `0.0.0.0:9979` | 监听地址（靠 CIDR 白名单收口来源） |
| `mcp_allow_cidrs` | Tailscale v4/v6 + loopback | 来源白名单 |
| `mcp_allow_write` | `false` | 写总开关 |
| `mcp_allow_config_write` | `inherit` | 配置级写分级：inherit 跟随总开关（升级兼容）/true/false 只保留运维写；非法值按 inherit 并警告 |
| `mcp_lockdown_controller` | `true` | controller 收口 |

Tailscale：`tailscale_enable=false`、`tailscale_hostname="box"`、
`tailscale_accept_routes=true`、`tailscale_accept_dns=false`、
`tailscale_allow_incoming=true`、`tailscale_advertise_routes=""`、
`tailscale_exit_node=""`、`tailscale_control_url=""`、
`tailscale_port="41641"`、`tailscale_proxy="auto"`。
`mcp_allow_write`/`mcp_allow_config_write`/`mcp_allow_cidrs` 热重读
（mcp22 起，每次请求前重读 settings.ini，改后下次请求生效；解析
失败保留旧值并以 settings_reload_warning 警告）；`mcp_enable`/
`mcp_listen`/`mcp_lockdown_controller`/token 需重启 MCP，改
`tailscale_*` 需重启 Tailscale。

## 5. 工具清单（37 个：只读 21 + 写 16）

只读：`get_overview`、`get_health`、`get_settings`（脱敏）、`list_policies`、
`get_connections`、`get_rules`、`diagnose_domain`、`match_rule`、
`get_traffic`、`get_logs`、`get_request_logs`、`query_dns`、
`get_dns_status`、`get_node_detail`、`list_providers`、
`get_core_memory`、`get_tailscale_status`、`get_tailscale_peers`、
`get_config_file`、`list_config_backups`、`check_config`。

写（需 `mcp_allow_write=true`，其中整份配置写还需配置级权限）：`select_policy`、`set_mode`、
`test_delay`、`update_provider`、`close_connections`、
`clear_dns_cache`、`reload_config`、`update_subscription`、
`update_geo`、`update_cnip`、`restart_core`、
`restart_tailscale`、`start_box`、`stop_box`、
`update_config_file`、`restore_config_backup`。

要点：

- `get_health`（mcp7）：一次结构化检查列表（name/status/detail，
  status=pass/warn/fail/skip，overall 取最差、skip 不拉低）：
  核心进程 pid 存活、controller 健康（复用既有推导/no-proxy/
  WithoutCancel/loopback 优先；无 controller 内核 skip）、写权限
  分级状态（含非法值警告）、Tailscale backend state 与 monitor
  是否在跑、Android ip rule（固定 argv `ip rule show`/`ip -6 rule
  show` 解析，mcp8 起以 5200 goto 10000 影子规则存在为 pass，
  5210/5230/5250 存在但被影子覆盖为正常；5200 缺失而 5210 等
  存在、或 Running 时缺失为 fail；5270 双形式 warn；命令不可用
  warn）、TUN bypass 链（mangle 表
  BOX_TUN_BYPASS_PRE/OUT，IPv6 时 6 链；非 tun 或按设计不装链时
  skip，链缺失 fail，命令失败 warn）、日志大小（轮转日志超
  1MiB、核心日志超 8MiB warn）。全部只读、固定 argv、单项超时
  与失败/panic 隔离、detail 脱敏截断。命令走可注入 runner，
  单测用假 ip/iptables 输出覆盖。
- **分级写权限**（mcp7）：`mcp_allow_config_write` 三态
  inherit（默认/留空）/true/false。inherit 解析为跟随
  `mcp_allow_write`，与 mcp6 完全一致，升级不悄悄降权；
  false 时运维写可用、整份配置写与 `redact=false` 原文读拒绝
  （脱敏读照常）；true 仍需总开关开启，总开关优先；非法值按
  inherit 并在 get_health/get_overview/healthz 警告。三处暴露
  解析后 allow_write/allow_config_write，tools/list 动态标注
  currently disabled。原文读自 mcp7 起属配置级权限，只读模式
  下不可用（此前可用，属有意收紧）。mcp24 恢复例外：
  allow_write=true 且 config_write=false 时 update_config_file
  target=settings 差异仅 mcp_allow_config_write 赋值行（增/删/改，
  占位符恢复后比对、严格行匹配防 shell 藏行尾）放行恢复权限，
  其余差异/core/restore 仍拒绝，dry_run 同规则。
- 依赖 controller 的工具仅支持 mihomo / sing-box；xray / v2fly /
  hysteria 返回明确不支持，日志/启停/配置读写仍可用。
- controller 地址每次调用按 settings.ini 指向的实际配置文件重新
  推导（不缓存、不写死文件名），解析容忍引号/空 secret/重复键/
  `:端口` 形式；请求强制不走环境代理、脱离 MCP 请求上下文、
  独立预算，局域网 IP 配置先试 loopback 同端口。
  `get_overview` 带 `controller_addr/source/secret_set/error`
  诊断字段（不含 secret）。
- `match_rule` 按 `/rules` 顺序本地求值（mihomo 无匹配 API）：
  DOMAIN/SUFFIX/KEYWORD/REGEX/WILDCARD、IP-CIDR(6)、SRC-IP-CIDR、
  DST/SRC-PORT、PROCESS-NAME/PATH、MATCH 可判；mcp9 起
  AND/OR/NOT 逻辑组合三值求值（AND 有假即假、OR 有真即真），
  RULE-SET 按核心配置 rule-providers（sing-box route.rule_set）
  定位本地缓存文件求值（classical/domain/ipcidr，yaml/text/mrs；
  mrs 为 zstd+MRSv1 头+succinct trie/range，mcp10 起本地解析，
  引入 klauspost/compress zstd 解压依赖；sing-box 仅 local
  source；路径限 box 目录内，8MiB/20 万条目上限，mtime 缓存）。
  GEOIP/GEOSITE、sing-box binary 规则集、
  provider 文件缺失标 `unevaluable` 并列出命中前跳过项，
  `definite` 标记有无跳过，附策略链当前落点与 matched_detail。
  不做 DNS 解析，未给 ip 时 IP 类规则不可判。明确标注近似，
  不装精确；实际命中以 `get_connections` 的 rule/chains 为准。
- **维护工具**（mcp9，运维级写）：`update_subscription`
  （box.tool subs，180s；auto_modify_config 时重写
  proxy-providers 段，renew/sing-box 整份替换配置并重启核心）、
  `update_geo`（box.tool geox，180s；下载 geo 数据并 reload，
  不含订阅）、`update_cnip`（box.tool upcnip，120s；下载 CN IP
  列表并重写入 ipset，不 reload）。核实结论：subs/geox 在核心
  运行时都会随后 reload；geox 的失败退出码会被 reload 掩盖，
  故工具预检 settings 开关（update_subscription/update_geo
  为 false 直接拒绝不执行）并以输出失败标记判定成败。固定
  argv 无用户参数，输出 URL 脱敏为 scheme://host 并截断，
  审计只记工具/结果/耗时。内核更新 upkernel 不包装（风险高）。
- `query_dns` 仅 mihomo（`/dns/query`）；sing-box 明确报不支持。
- `reload_config` 仅 mihomo 真热重载（`PUT /configs?force=true`）；
  sing-box 该接口是 no-op（204 不重载），明确报不支持并提示
  `restart_core`，不冒充、不自动 fallback 重启。
- `clear_dns_cache` 依次 POST dns/fakeip flush，逐项报告，
  部分失败 `ok=false` 不掩盖；sing-box 旧版无 dns 端点如实报 404。
- `list_providers` 不返回订阅 URL；`update_provider` 60 秒预算。
- `close_connections` 必须指定 id/domain/all，无过滤拒绝。

## 6. 整份配置读写

- `get_config_file(target=core|settings, redact=true)`：core 路径按
  `bin_name` + `*_config` 解析，支持五种核心；2MiB 上限，返回
  path/size/sha256/mtime。默认脱敏：secret/password/uuid/token/
  auth/private-key/psk/short-id 等键值、订阅 URL 的 userinfo/
  长路径/query、裸 UUID、令牌、PEM 私钥替换为按出现顺序编号的
  `__BOX_REDACTED_n__` 占位符（URL 保留 scheme://host）。
  `redact=false` 返回原文并审计（不记内容），需配置级写权限。
- `update_config_file(target, content, reload=false,
  expected_sha256?, dry_run=false)`：
  - 占位符由服务端从当前文件恢复原值，secret 不出手机；
    未知/过期占位符拒绝写入。
  - `expected_sha256` 乐观并发控制：与当前文件不一致时在
    校验/备份/写入前拒绝并返回当前 sha256；不传向后兼容。
  - `dry_run=true`：占位符恢复 + 校验 + 脱敏 diff 摘要
    （编号归一化消噪声、限 200 行/16KiB、只改 secret 时不显示
    其内容），不写文件、不备份、不 reload。
  - 流水线：同目录临时文件 → 内核校验（mihomo `-t`、sing-box
    `check`、xray `run -test`、v2fly `test`；hysteria 无只校验
    模式跳过并注明；settings 是被 source 的 shell 脚本（含 busybox if 段/mkdir/数组），做 sh -n 语法检查（真机 /system/bin/sh mksh，非赋值 shell 行不拒绝，坏语法拦截；mcp21 前逐行 key=value 校验误拒真机文件）；JSON 先验
    合法性）→ 备份到 `run/config-backups/`（0600，每 target
    保留 10 份）→ 原子 rename 保 mode/owner。校验失败不替换，
    错误输出先擦除占位符原值再脱敏。
  - `reload=true` 重启核心并健康检查：进程存活，且写前
    controller 健康时写后 `/version` 必须健康，否则自动恢复
    备份再重启，返回 `rolled_back`/`rollback_reason`；
    写前已坏不强制回滚（结果注明 health before/after/required）；
    无 controller 的核心只查进程。
- `list_config_backups` / `restore_config_backup`：恢复走同一
  流水线（校验 + 先备份当前），备份名严格校验防路径穿越。
- MCP 请求体上限 8MiB 以容纳整份配置回传。

## 7. Tailscale（路线 B：系统级 tailscaled）

- 内置官方 Tailscale 1.106.6 arm64 静态二进制（BSD-3，
  `tailscale/LICENSE`），root 运行、独立 `tailscale0` 接口，
  作为一台设备加入 tailnet——与 Quantumult X 内置 Tailscale 等价，
  不占 Android VPN 名额。Android Root 的 Box TUN 本就是 root
  tun+iptables，真正冲突是路由/DNS 捕获与回环，按下述处理。
- 登录：auth key 文件（推荐）或浏览器登录（`login-url`）。
  已 Running 时启动不再传 auth key，避免强制重新鉴权。
- **monitor 自愈**：`start` 启动轻量 monitor，只在
  `tailscale_enable=true` 且 tailscaled 存活时运行，绑定启动时
  pid，防重复（pid 文件 + cmdline 校验防 pid 复用），
  stop/restart 同步清理，status 显示状态。轮询策略：
  未 Running 时 5 秒一查、上限 10 分钟（等浏览器登录，
  转 Running 立即确保 5200 goto 规则）；Running 后 60 秒一查
  5200 goto 是否缺失/内容不对。未用 `ip monitor` 事件方案
  （toybox 支持未真机核实），网络切换恢复延迟 ≤60 秒，
  只在转换/实际修正时写日志（`/data/adb/box/run/tailscaled.log`）。
- **fix-rules（goto 影子，mcp8）**：tailscaled 安装的 ip rule
  5210/5230/5250 会绕过 Android netd 按网络路由（pref>=10000）。
  mcp2–mcp7 删除这三条并把 5270 改 not-fwmark，真机确诊不
  持久：手动删 5210 成功后不到一分钟 tailscaled 全部加回
  （持续调和），get_health ip_rules 因此 fail。mcp8 不删它的
  规则，在其前加 `pref 5200 fwmark 0x80000/0xff0000 goto 10000`
  （v4/v6、幂等、加完回读确认才报成功、失败带错误摘要且退出
  码非零）：带标流量直跳 netd 10000+ 规则（内核 goto 落到
  pref>=10000 第一条，无需恰好有 10000），5210 等被影子覆盖
  永不求值，app 流量仍走 5270 lookup 52。旧版 5270
  not-fwmark 与 plain 并存时按完整规格清理旧版那条，只有
  not-fwmark 时保留（仍有效）。stop 删除 5200 规则，卸载经
  stop 同样清理。
- **声明式 routes/exit-node**：`ts_up` 总是传
  `--advertise-routes=<值> --exit-node=<值>`，清空 settings 后
  重启自动下发空值清除旧状态，settings.ini 为唯一事实来源。
  `tailscale_control_url` 清空语义未核实，未做同样处理。
- **tailscale_proxy**（默认 auto）：fake-ip + 直连受限环境下
  tailscaled 把 controlplane 解析成 fake-ip 且直连不通，登录
  链接都出不来。auto 按核心配置探测 mixed/http/socks 入口
  （mihomo 读 mixed-port→port→socks-port；sing-box 用 yq 读
  入站 listen_port），注入代理环境变量，NO_PROXY 含
  loopback 与 tailnet 网段；探测不到警告并直连，不猜端口。
  显式 URL 原样使用（日志脱敏），`off`/空直连。
- **fake-ip-filter 注入**：启用 Tailscale 时给 mihomo
  `dns.fake-ip-filter` 注入 controlplane/login/log.tailscale.com
  与 `*.tailscale.com` 豁免（幂等；whitelist 模式跳过并警告）。
- **MagicDNS 解析**：`tailscale_accept_dns` 默认关（Android 无
  resolv.conf）；核心准备配置时注入 `+.ts.net` →
  `100.100.100.100` 的 nameserver-policy（mihomo）或 ts.net
  DNS 规则（sing-box），不覆盖用户已有配置，受
  `auto_modify_config` 门控。

## 8. TUN / TPROXY 共存

- tailnet 网段 `100.64.0.0/10` 本在内网绕过表；补齐 IPv6
  `fd7a:115c:a1e0::/48`（无条件生效）。
- `tailscale_enable=true` 时在 DNS 劫持/捕获/打标之前插入豁免：
  tailscaled fwmark `0x80000/0xff0000` RETURN、tailnet 网段
  RETURN、MagicDNS `100.100.100.100` 与 `fd7a:115c:a1e0::53`
  的 TCP/UDP 53 RETURN。覆盖 TPROXY 普通/性能链、Redirect
  普通/性能链、NAT DNS 链、TUN bypass pre/out 链；规则在既有
  自定义链内，整链 flush 时随之清理。按 fwmark 豁免而非 root
  UID（模块自身也以 root 运行，UID 豁免过宽）。
- TUN 模式：开启 Tailscale 时即使未开大陆 IP 分流也强制安装
  bypass 链，核心同步关闭 auto-route 改手动导流，tailnet 流量
  不进核心 TUN、不依赖核心规则；白名单模式也不先打 tun_route 标。
  `auto_modify_config=false` 时日志明确警告需手动关
  auto-route/auto_route 或配 route-exclude-address。
- mcp23 装链失败处理（真机 TUN 链不存在、约 1 分钟后 tailnet
  断连后修）：装链谓词无误，失败在处理——forward() 返回非零
  曾一票否决装链、jump/route 失败曾整链拆除且错误被吞。现
  forward 失败降级警告、失败保留链+jump、route replace 重试
  并错误入日志、判定输入与装后存在验证入日志；prepare_mihomo
  补 tun 段缺失 auto-route 等键并回读校验；box.service start
  在 TUN 手动路由时补 iptables enable。链缺失时核心 auto-route
  捕获默认路由含 tailnet 回包，是断连机制。

- mcp25 TUN 设备名解析（真机 auto_modify=false、期望 meta 但
  Cannot find device meta、链已装 MCP 可达 health warn 后修）：
  旧解析 mihomo 取任意第一处 device: 并默认 meta、sing-box 要求
  严格间距，auto_modify=false 时 prepare 不改配置，错名直接对
  不存在设备下 route。现装链前 resolve_tun_device 从核心配置
  解析——mihomo 顶层 tun 段 device/enable/stack（块式/行内 {}、
  引号注释），sing-box type=tun 入站 interface_name/stack（yq
  优先，无 yq 时 JSON/JSONC 对象扫描兜底）；解析不到从 ip link
  探测常见 TUN 名（排除 tailscale0、唯一候选才采用、多候选不
  猜回退默认 meta/tun0）；等待 12→30 秒，非配置来源等待中再
  探测；超时/装链判定/route replace 失败日志写期望设备、来源
  （config/probe/default）、配置 device、tun.enable 与实际接口
  列表。auto_modify=false 且 mihomo tun.enable 非 true 或
  sing-box 无 tun 入站时明确警告需手动开启/添加并确认设备名。

## 9. 构建与 CI

- `build.sh` 打包模块 zip：排除 `mcp-src/`、包含 LICENSE；
  缺 `mcp/box-mcp` 或 Tailscale 二进制时报错（除非
  `SKIP_MCP=1` / `SKIP_TAILSCALE=1`）；校验二进制版本与
  module.prop 一致。二进制不提交仓库（.gitignore 排除
  `mcp/box-mcp`、`mcp-src/boxmcp`、`tailscale/tailscale*`、`*.zip`）。
- CI（debug/release workflow）：setup-go 后先跑
  `go vet ./...`、`go test ./...` 与 shell 语法检查
  （sh -n / bash -n 按脚本实际 shell 区分，start.sh 含数组用
  bash -n），测试失败阻止打包；Go 测试不依赖 Tailscale 下载。
  之后交叉编译 arm64 box-mcp（注入版本）、下载固定版本
  Tailscale tarball 并校验 SHA-256、llvm-strip 后打包
  （runner 无 llvm-strip 时 apt-get 安装 llvm，strip 失败即
  CI 失败并 ls -l 前后对比；mcp15 前静默跳过致 Release zip
  约 40MB）。
  未加 shellcheck：现有上游脚本存量告警多，为加而大改不值得，
  语法检查先行。
- **updateJson**：工程收口时曾删除（mcp7 起生效，当时无自己的
  更新源、原值指上游会覆盖 MCP 版）；发布准备起加回，指向
  `jackerjiang/box` 的 update.json 自维护更新。已发 mcp12 包
  不含该行，下一包起生效。
- 包体积约 21.9 MB（Tailscale 两二进制 strip 后约 50 MB，
  压缩后约 +18 MB）。仅 arm64。

## 10. 演进记录（mcp1–mcp38）

| 版本 | 工具 | 内容 | 包 SHA-256（前 8 位） |
| --- | --- | --- | --- |
| mcp1 | 15 | MCP 一期、controller lockdown | `3cd49eb9` |
| mcp2 | 17 | 路线 B 系统级 Tailscale、共存豁免、fix-rules | `c46def06` |
| mcp3 | 17 | tailscale_proxy auto、fake-ip-filter、controller 推导/探测修复、版本注入 | 多次重打包，均已取代 |
| mcp4 | 21 | 整份配置读写（脱敏占位符/校验/备份/回滚） | `5cddbaec` |
| mcp5 | 31 | 诊断工具补齐（日志/match_rule/DNS/节点/provider/内存/关连接/peers） | `37f121a0` |
| mcp6 | 33 | Tailscale monitor 自愈、TUN 强制 bypass、expected_sha256/dry_run、reload 健康回滚、clear_dns_cache/reload_config | `e6bfd12c` |
| mcp7 | 34 | get_health、日志轮转、鉴权限速、分级写权限，并入工程收口（删 updateJson/CI 测试/设计活文档） | `dad3f8f4` |
| mcp8 | 34 | Android 路由修正改 goto 影子（删除式 fix-rules 真机确诊不持久），get_health ip_rules 同步判定 | `a733e5ef` |
| mcp9 | 37 | 维护工具 update_subscription/update_geo/update_cnip；match_rule 逻辑组合 + RULE-SET 本地求值 | `a7e79d4f` |
| mcp10 | 37 | mrs 二进制规则集本地解析（domain/ipcidr） | 以交付消息为准 |
| mcp11 | 37 | 规则类型归一化（API 形式→配置形式） | `63411630` |
| mcp12 | 37 | match_rule 自动补 port/network/解析 IP（assumptions 透明列出，fake-ip 不采用） | 以交付消息为准 |
| mcp13 | 37 | module.prop 作者改为 Jacker；versionCode YYYYMMDDNN 方案生效（2026122901） | 以交付消息为准 |
| mcp14 | 37 | 模块名 Box MCP；WebUI 落地页（状态/脱敏 token/一键开关，ksu 桥）；Release SHA256SUMS + upstream-check 定时 Issue 提醒 | 以交付消息为准 |
| mcp15 | 37 | CI strip 修复：llvm-strip 缺失时 apt-get 安装、失败即 CI 失败、ls -l 验证，Release zip 回到约 22MB | 以交付消息为准 |
| mcp16 | 37 | WebUI ksu.exec 回调改全局函数名字符串（此前传函数对象永不回调，卡读取状态）+ 8 秒超时清理 | 以交付消息为准 |
| mcp17 | 37 | WebUI Tailscale 设备名/IP 只取 Self 段（awk -F 首个匹配 + tailscale ip -4），修复贪婪 sed 显示成 peer | 以交付消息为准 |
| mcp18 | 37 | WebUI 重做 iOS 分组列表风（双主题/分区卡片/蓝色开关/连接信息/复制客户端配置，配置写 inherit 显示跟随、拨动写明确值） | 以交付消息为准 |
| mcp19 | 37 | WebUI 日志/节点/健康三页（segmented 四视图；日志 tail 200 行 shell 脱敏截断、节点 JS 解析 JSON Self 置顶、健康 shell 采集 JS 按 get_health 口径判定） | 以交付消息为准 |
| mcp20 | 37 | WebUI 设备名优先 DNSName 第一段（后台改名只改 DNSName），无 DNSName 回退 HostName；节点页/状态页 Self/排序同步 | 以交付消息为准 |
| mcp21 | 37 | settings 校验改 sh -n 语法检查兼容 shell 段（if/mkdir/数组），修复逐行 key=value 误拒真机 settings.ini；坏 shell 语法仍拦截 | 以交付消息为准 |
| mcp22 | 37 | settings 热重读：mcp_allow_write/mcp_allow_config_write/mcp_allow_cidrs 每次请求前重读、改后即生效（修复手动改 config_write=false 不重启不生效）；解析失败保留旧值 + settings_reload_warning；enable/listen/token 仍需重启 | 以交付消息为准 |
| mcp23 | 37 | TUN 共存修复：forward 失败不再否决装链、jump/route 失败保留 bypass 链不拆除、route replace 重试+错误入日志、装链判定/装后验证入日志、prepare_mihomo 补 tun 缺失 auto-route 等键并回读校验、box.service start TUN 手动路由补 iptables enable、get_health tun_bypass 查 jump+导流表 | 以交付消息为准 |
| mcp24 | 37 | 经 MCP 恢复配置写权限：config_write=false 时 update_config_file target=settings 仅 mcp_allow_config_write 行差异放行（其余/core/restore 拒绝，dry_run 同规则）；CI telegram-upload 开关变量名改 TG_UPLOAD_ENABLED | 以交付消息为准 |

| mcp25 | 37 | TUN 设备名解析修复：装链前 mihomo 只读顶层 tun 段 device/enable/stack（块式/行内）、sing-box 只读 type=tun 入站 interface_name（yq 优先、JSON/JSONC 扫描兜底）；解析不到从 ip link 探测常见 TUN 接口（排除 tailscale0、唯一候选才采用）；等待 12→30 秒，超时/装链/route 失败日志写期望设备+来源+配置值+实际接口列表；auto_modify=false 且 tun.enable 非 true（sing-box 无 tun 入站）明确警告手动开启 | 以交付消息为准 |
| mcp26 | 37 | 备份迁移：box.backup export 打包 settings/核心配置/token/controller-secret/authkey/tailscale-state 到 Download（含 MANIFEST、600、含密钥警告）；import 校验清单（拒绝对路径/清单外文件）、导入前备份当前文件、恢复收紧权限并重启核心/MCP/Tailscale；WebUI 状态页加备份迁移分区（confirm 警告） | 以交付消息为准 |
| mcp27 | 37 | diagnose_domain 一致性：复用 match_rule 本地求值（evalMatchRule 共用，含 RULE-SET/mrs、assume_defaults），顶层 matched/definite/assumptions/policy_chain 与 match_rule 逐字段一致、完整结果在 match_rule 字段，移除 possible_rule_matches，保留 active_connections/policy_groups_now，/rules 失败降级 rules_error | 以交付消息为准 |

⚠️ 已取代哈希警告：mcp3 曾多次重打包
（`4d61cb98`、`7c0e1f5d`、`b2bdfa8f`、`ffa0ebc8`、`1ebcf110`），
其中 `ffa0ebc8` 曾刷入真机、`1ebcf110` 未刷入即被 mcp4 取代；
| mcp28 | 37 | 只保留 mihomo、移除其他内核（净删约 1343 行） | 已撤销，勿刷 |
| mcp29 | 37 | 全改名 Mihomo for Root（ID/目录/仓库/迁移）；真机核心未起 + TPROXY 死端口断网 | 已撤销，勿刷 |
| mcp30 | 37 | 撤销改名恢复 Box（mcp28 状态） | 已被 mcp31 取代 |
| mcp31 | 37 | 撤销只-mihomo，恢复多内核 mcp27 代码 | 以交付消息为准 |
| mcp32 | 37 | 防断网门控（装捕获规则前查 bin/pid cmdline/controller，失败中止+清捕获规则、保留 TUN bypass、非零退出；disable 不门控）+ 假成功修复（reload 查 HTTP 码、geox/subs 退出码透传、iptables 规则失败计数汇总非零退出） | 以交付消息为准 |
| mcp35 | 37 | pid 判断统一：全仓 pid 文件+cmdline 校验（box_core_pid/box_find_pids 等），清除 pidof/pgrep/pkill/killall 按名判断，Go corePid() 同口径，stop 强杀复查 | 以交付消息为准 |
| mcp38 | 37 | 回退全局锁（mcp36/37 两修真机仍自锁+断网）：移除入口取锁/锁函数/token 前缀/MCP 独立进程组，开机清理残留 box.lock；保留下载校验/settings/NAT/pid 判断 | 以交付消息为准（当前） |
| mcp37 | 37 | 锁自锁再修：同进程组重入、嵌套显式传 token、等待复查、MCP 独立进程组 | 已被 mcp38 回退，勿刷 |
| mcp36 | 37 | 锁死锁修复：持有者为自身祖先时重入放行（token 丢失兜底）、开机清理残留锁、锁建于开机前判残留、INT/TERM 释放锁 | 以交付消息为准 |
| mcp34 | 37 | NAT DNS 链拆分（PREROUTING 用无 owner 的 `<base>_PRE` 链、OUTPUT 用含 owner 的 `<base>` 链，修热点转发 DNS 跳转被内核拒；disable 同步清理）+ ensure_* 失败日志带 stderr | 以交付消息为准（当前） |
| mcp33 | 37 | 全局锁 run/box.lock（mkdir 原子锁+owner pid/token、残留/超龄回收、清理类强制回收、嵌套 token 重入）+ pid cmdline 校验 + 下载校验（超时/临时文件/magic/原子替换、默认验 TLS 失败回退警告、Xray/v2fly .dgst sha256 比对）+ settings 未知/重复键报告与 0600 | 以交付消息为准 |

mcp1–mcp11、mcp28、mcp29 包均已被后续版本取代，不要再刷。只认当前 mcp38
与后续新包哈希（以交付消息为准）。

## 11. 真机验证状态

测试环境：Jiang Jacker 的 Root 安卓机，mihomo + tproxy +
fake-ip DNS，ipv6=false，自定义 controller 端口带 secret。
经果冻回传。本地/mock 测试通过不等于真机通过，以下分开列。

已真机验证：

- mcp2：安装与目录/进程启动；手动代理绕法登录 Tailscale，
  设备名 box；经 tailnet 访问 MCP 9979，无 token 返回 401；
  本地 healthz 正常、写权限默认关；tools/list 17 个；
  ip rule 5210/5230/5250 当时已清除（后确诊删除不持久，见
  mcp7/mcp8 记录）；get_overview 基本字段正确。
- mcp3：覆盖刷入后重启、无手动 export，Tailscale 自动上线，
  重启自愈通过（tailscale_proxy auto）。
- mcp4：controller_ok=true、版本对齐；get_config_file 脱敏读；
  占位符往返写回、自动备份、reload、核心正常启动。
- mcp5：tools/list 31 个、controller_ok=true、match_rule 与
  query_dns 正常、重启自愈再次通过。
- mcp6 第一轮：tools/list 33 个（含 clear_dns_cache、
  reload_config）、module/mcp 均 1.2.8-mcp6、controller_ok=true、
  core_running=true、重启自愈再次通过、get_request_logs 解析
  正常、list_config_backups 列出 5 份。
- mcp7：get_health 真机抓到 ip_rules fail；手动
  `ip rule del pref 5210` 成功但不到一分钟 5210/5230/5250
  被 tailscaled 全部加回，删除式 fix-rules 不持久已确诊
  （mcp8 goto 方案由此而来）。
- mcp8：刷入重启后 module 1.2.8-mcp8、controller_ok=true，
  get_health overall=pass，2 分钟后复查仍 pass。goto 影子
  方案真机成立，ip_rules 问题解决。
- mcp9 第一轮：刷入重启后 tools/list 37 个（含三个维护
  工具）、get_health overall=pass；match_rule 查
  www.google.com 仍 definite=false 命中 Match（前面有
  GEOIP/GEOSITE 或 mrs 跳过，属当时设计）。
- mcp11：module 1.2.8-mcp11、health pass；match_rule 判出 mrs
  规则集，www.google.com/www.baidu.com/muse.ai 均命中对应
  规则集，skipped 从 34 降到 11-12，剩下的全是缺端口/IP/网络
  输入无法求值的规则（用户确认不用 GEOIP/GEOSITE），
  definite=false 符合预期。mrs 解析真机闭环。

未真机验证：

- mcp12 全部：match_rule 自动补 port=443/network=tcp/域名解析
  IP 后三域名重查（skipped/definite/assumptions 与实际分流
  对照；fake-ip 域名 IP 类规则保持 unevaluable 注明）。
- mcp9 其余：三个维护工具实际调用（订阅/geo/CNIP 更新与
  reload/重启副作用）、match_rule RULE-SET（yaml/text）与逻辑
  规则对照实际分流。
- mcp8 goto 方案余项：tailnet 连通与普通代理分流细节、
  stop 后 5200 消失、`ip rule show` 全表确认 10000+ netd
  规则存在（overall=pass 与 2 分钟复查已验证，见上）。
- mcp7 其余新项：config=false 时配置写拒绝而运维写可用/改回
  inherit 恢复、鉴权限速 429 与恢复、日志轮转（.1/.2 生成、
  守护进程续写）；get_health 其余检查项输出。
- TUN 共存（无大陆 IP 分流强制 bypass）：mcp22 及以前真机失败
  （链不存在、tailnet 约 1 分钟断连），mcp23 修复待真机复测；
  IPv6=true。
- monitor 网络切换补回 5200、浏览器登录自动确保 5200、
  清空 advertise_routes/exit_node 真机清除、monitor 耗电。
- expected_sha256 / dry_run 真机往返、reload controller
  不健康自动回滚真机路径。
- clear_dns_cache / reload_config 实际调用效果。
- 节点明细、故意写坏 YAML 拦截、实际恢复备份。
- sing-box 核心全套、xray/v2fly/hysteria 路径。
- MagicDNS 完整互通、subnet routes、exit node 实际使用。
- 升级保留 MCP token / controller secret / Tailscale 身份逐项
  确认（多次覆盖刷入后 box 仍在线，但清单意义上的逐项确认未回传）。
- 干净卸载无残留；Magisk/KernelSU/APatch 各自环境未逐一验证。

## 12. 已知缺口

- `match_rule` 的 GEOIP/GEOSITE 与 sing-box binary 规则集
  不可本地求值；geo 数据文件解析未做。mihomo mrs 已可求值
  （mcp10），但解析依赖 zstd 库且格式随上游演进需跟随。
- sing-box 的 `query_dns`、`reload_config` 不支持（API 层面缺失/
  no-op），保持明确报错，不冒充。
- `tailscale_control_url` 清空语义未核实，改回官方控制服务器
  可能需手动处理。
- 仅 arm64；包体积约 21.9 MB（Tailscale 二进制占大头）。
- `auto_modify_config=false` 时 controller 收口、MagicDNS 注入、
  fake-ip-filter、TUN auto-route 关闭都不自动生效，靠警告+手动。
- 禁用模块停不掉 MCP/Tailscale（远程恢复的代价，文档已明示）。

## 13. 决策记录

- 目标仓库 boxproxy/box（用户纠正过一次找错仓库）。
- 先设计文档、按推荐方案做一期：controller lockdown 开、
  写权限默认关、healthz 鉴权；当时本地 fork 不推送，2026-12-29 改推 jackerjiang/box 自维护。
- Tailscale 选路线 B 系统级 tailscaled（QX 等价），不选 tsnet
  内嵌（只解决 MCP 可达、不给全系统 tailnet）。
- 整份配置可读可写（用户选整份而非结构化字段），以脱敏占位符
  + 校验/备份/回滚 + expected_sha256/dry_run 控制风险。
- 诊断工具全加上（对齐 QX），但 match_rule 近似性明确标注。
- 后续版本优先自愈与已知缺口，不追工具数量。
- 真机测试在 Jiang Jacker 侧进行；修复包与清单可直接发果冻
  复测（用户 standing authorization），源码不在许可内。
- 工程收口：本地两段式提交检查点（mcp6 已交付状态 + 收口改动）、
  删 updateJson、CI 补测试、本文档为活文档；不推送、不提 PR，
  是否公开待用户决定。
- mcp7 小范围（用户选定）：get_health、日志轮转+鉴权限速、
  分级写权限；分级默认 inherit 保升级兼容，收紧靠用户改 false。
  维护工具与 match_rule 增强未做，待用户另行选定。
- mcp8：删除式 fix-rules 被真机证据推翻后改 goto 影子，
  不与 tailscaled 争抢它调和的规则；get_health 判定同步。
- mcp9（用户选定）：维护工具只包装 subs/geox/upcnip，
  upkernel 内核更新不包装；match_rule 先做 RULE-SET 本地
  缓存（yaml/text）与逻辑组合，GEOIP/GEOSITE/mrs 保持
  unevaluable 不装精确。
- mcp10（用户选定）：mrs 解析按三层补验（官方样本对照、
  单测、真机对照）；纯 Go 解析优先于调用核心转换，引入
  klauspost/compress（BSD-3）仅作 zstd 解压。
