# MCP 服务使用说明

Box for Root 内置了一个 MCP（Model Context Protocol）Server，让 AI 客户端
（如 Muse）能远程诊断和维护这台设备上的代理：看策略组与落点、实时连接、
规则、流量、日志，切节点/模式，启停 Box 等。

**默认关闭。** 开启前请先读完下面的安全说明。

## 安全模型（先读）

- MCP 进程以 root 运行，但只提供白名单工具，**没有**任意 shell / 任意文件读写。
  唯一的整份文件读写是配置工具（核心配置与 settings.ini 两个固定目标，
  见下文「整份配置读写」），写入需 `mcp_allow_write` 开启。
- 双层防护：Bearer token 鉴权 + 来源网段白名单。默认只接受 Tailscale 网段
  （`100.64.0.0/10`、`fd7a:115c:a1e0::/48`）与本机回环，局域网设备连不上。
- 写操作（切节点、切模式、测速、重启/启停）由 `mcp_allow_write` 单独控制，
  默认关闭；关闭时只有只读诊断工具可用。整份配置写另有分级开关
  `mcp_allow_config_write`（见下文「分级写权限」）。
- 鉴权失败限速：同一来源 IP 1 分钟内失败 20 次（坏 token、来源不在
  白名单、带 Origin 均计）后，该 IP 被拒绝 1 分钟并返回 429
  （带 Retry-After），期间正确 token 也进不来；成功鉴权清零计数。
  审计日志只记窗口内首条失败与触发限速的汇总行，不逐条记录。
- MCP 独立于代理核心运行：核心停止、模块在管理器中被禁用、manual 模式下
  MCP 仍可达，以便远程恢复。**禁用模块不会停掉 MCP**，彻底关闭见下文。
- 启用 MCP 时默认收口内核 controller（`mcp_lockdown_controller="true"`）：
  只有无鉴权的默认监听（`0.0.0.0:9090` 等且无 secret）或未配置
  external-controller 时，才改到 `127.0.0.1:9090` 并设置 secret，代价是
  局域网浏览器直开 dashboard 失效。你已自定义 controller 地址/端口并
  设置了 secret 时，收口不会改动你的配置，面板照常可用；自定义地址
  但无 secret 时只警告、不自动修改。MCP 每次调用都会按 settings.ini
  指向的核心配置文件重新读取 external-controller 与 secret，改端口/
  改 secret/改配置文件名后无需重启 MCP。此前默认配置是 `0.0.0.0:9090` 无鉴权，同一局域网任何设备都能
  切你的节点；不想收口可把该项改 `false`，自行承担风险。
  注意：收口在核心启动准备配置时生效（需 `auto_modify_config="true"`，
  默认即是），改完设置后重启一次核心。
- 传输是明文 HTTP，靠 Tailscale 的 WireGuard 隧道加密。不要把
  `mcp_allow_cidrs` 放宽到局域网/公网后仍用明文传输。

## 开启步骤

1. 设备加入你的 Tailscale 网络并保持在线（可用模块内置的
   Tailscale，见 docs/tailscale.md；也可继续用官方 App）。
2. 编辑 `/data/adb/box/settings.ini`，把 `mcp_enable="false"` 改为 `"true"`。
   如需写操作，再把 `mcp_allow_write` 改为 `"true"`（建议先只读用几天）。
   只想放行运维写、不想让 AI 改整份配置时，再把
   `mcp_allow_config_write` 改为 `"false"`（默认 `inherit` 表示跟随
   `mcp_allow_write`，即含整份配置写）。
3. 重启设备，或以 root 执行：
   `/data/adb/modules/box_for_root/mcp/box.mcp restart`
4. 获取 token（root 执行，本地查看，不要截图或粘贴到聊天软件）：
   `/data/adb/modules/box_for_root/mcp/box.mcp token`
   token 首次启用时自动生成，存在 `/data/adb/box/mcp.token`（0600），
   升级模块不会变化。
5. 在 AI 客户端里添加远程 MCP Server：
   - URL：`http://<设备 Tailscale IP 或 MagicDNS 名>:9979/mcp`
   - 请求头：`Authorization: Bearer <token>`
   - token 存入客户端的安全存储，不要写进普通配置文件或聊天记录。

## 管理命令

```sh
su -c /data/adb/modules/box_for_root/mcp/box.mcp status   # 状态
su -c /data/adb/modules/box_for_root/mcp/box.mcp start    # 启动
su -c /data/adb/modules/box_for_root/mcp/box.mcp stop     # 停止
su -c /data/adb/modules/box_for_root/mcp/box.mcp restart  # 改 mcp_enable/mcp_listen/token 后重启生效
su -c /data/adb/modules/box_for_root/mcp/box.mcp token    # 查看/生成 token
```

`mcp_allow_write`、`mcp_allow_config_write`、`mcp_allow_cidrs` 热重读：
MCP 每次请求前重读 settings.ini，改后下次请求即生效，无需重启
（mcp22 起；此前只在启动时读，手动改权限不重启不生效）。值写错
（非法布尔/CIDR）或文件不可读时保留旧值，并在 `/healthz` /
`get_overview` / `get_health` 的 `settings_reload_warning` 中警告。
`mcp_enable`、`mcp_listen`、`mcp_lockdown_controller` 与 token
仍需 `/data/adb/modules/box_for_root/mcp/box.mcp restart`（或重启设备）才生效。

## 本机验证

手机上通常没有 curl，用 busybox wget（root shell 里执行；token 不要
截图或粘贴到聊天软件）：

```sh
TOKEN=$(cat /data/adb/box/mcp.token)
# 健康检查：应返回 {"status":"ok","version":"<模块版本>",...}
busybox wget -qO- --header="Authorization: Bearer $TOKEN" http://127.0.0.1:9979/healthz
# 无 token 应被拒绝（401，wget 报错退出即为预期）
busybox wget -qO- http://127.0.0.1:9979/healthz
```

注意：busybox wget 的 `--post-data` 不可靠（真机实测实际发出 GET，
`/mcp` 返回 405），不要用它发 POST。手机本机发 MCP POST 用
busybox nc 手工拼 HTTP 请求：

```sh
TOKEN=$(cat /data/adb/box/mcp.token)
BODY='{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
printf 'POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s' \
  "$TOKEN" "${#BODY}" "$BODY" | busybox nc 127.0.0.1 9979
```

在电脑上验证最省事：把 `127.0.0.1` 换成设备的 Tailscale IP /
MagicDNS 名，用 curl：
`curl -H "Authorization: Bearer <token>" http://<设备>:9979/healthz`，
POST 同理 `curl -H "Authorization: Bearer <token>" -H "Content-Type: application/json" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' http://<设备>:9979/mcp`。

## 彻底关闭

把 `settings.ini` 中 `mcp_enable` 改回 `"false"` 并重启设备；
或立即执行 `/data/adb/modules/box_for_root/mcp/box.mcp stop`（重启后若 `mcp_enable` 仍为 true 会再次启动）。

## token 轮换

删掉 `/data/adb/box/mcp.token` 后执行 `/data/adb/modules/box_for_root/mcp/box.mcp restart`，
会生成新 token，旧 token 立即失效。怀疑 token 泄露时这样做，
并同步更新客户端的安全存储。

## 工具清单

只读（21 个）：`get_overview`、`get_health`、`get_settings`（脱敏）、`list_policies`、
`get_connections`、`get_rules`、`diagnose_domain`、`match_rule`、
`get_traffic`、`get_logs`、`get_request_logs`、`query_dns`、
`get_dns_status`、`get_node_detail`、`list_providers`、`get_core_memory`、
`get_tailscale_status`、`get_tailscale_peers`、`get_config_file`、
`list_config_backups`、`check_config`。

写（16 个，需 `mcp_allow_write="true"`）：`select_policy`、`set_mode`、
`test_delay`、`update_provider`、`close_connections`、`clear_dns_cache`、
`reload_config`、`update_subscription`、`update_geo`、`update_cnip`、
`restart_core`、`restart_tailscale`、`start_box`、
`stop_box`、`update_config_file`、`restore_config_backup`。共 37 个工具
（其中 `update_config_file`、`restore_config_backup` 还需配置级写权限，
见下文分级说明）。

诊断工具说明：

- `get_health`：一次结构化健康检查，返回检查列表（每项
  name/status/detail，status 为 pass/warn/fail/skip）与 overall
  （取最差项，skip 不拉低）。覆盖核心进程、controller、写权限
  分级状态、Tailscale 状态与路由规则 monitor、Android ip rule
  （应存在 5200 goto 10000 影子规则；5210/5230/5250 存在但被
  影子覆盖为正常）、TUN bypass
  链是否安装、审计/MCP/Tailscale/核心日志大小。只读，单项失败
  不影响其余项；排障时先调它看哪项 fail/warn。
- `get_request_logs(limit?, level?)`：核心日志 `run/<bin>.log` 尾部，
  解析 time/level/message 并脱敏。mihomo 请求级日志需
  `log-level: info` 及以上；核心重启会截断该文件，上一轮在
  `<bin>.old.log`。
- `match_rule(domain?/ip?/port?/network?/in_type?/src_ip?/src_port?/process?/assume_defaults?)`：按
  规则顺序在本地求值 DOMAIN/SUFFIX/KEYWORD/REGEX/WILDCARD、
  IP-CIDR(6)/IP-SUFFIX、SRC-IP-CIDR、DST/SRC-PORT、NETWORK、
  IN-TYPE、PROCESS-NAME/PATH（含正则/通配）、MATCH，
  以及 AND/OR/NOT 逻辑组合（三值逻辑：AND 有假即假、OR 有真即真、
  NOT 不可判仍不可判）。RULE-SET 按核心配置的 rule-providers
  （sing-box 为 route.rule_set）定位本地缓存文件求值：behavior
  classical/domain/ipcidr、format yaml/text/mrs 支持（mrs 仅
  domain/ipcidr，本地解 zstd+succinct trie/range 求值；sing-box
  仅 local source 格式；provider 路径必须在 box 目录下，文件上限
  8MiB/20 万条目，解析结果按 mtime 缓存）。返回首个确定命中
  （含 `matched_detail` 说明命中的 provider 条目）与策略链当前
  落点。GEOIP/GEOSITE、sing-box binary 规则集、provider
  文件缺失等仍无法本地求值，会列在 `skipped_unevaluable` 中——
  它们排在命中规则之前时实际命中可能更靠前（`definite=false`）。
  `assume_defaults` 默认 true：缺 port 按 443、缺 network 按 tcp、
  域名经核心 `/dns/query` 自动解析 A/AAAA 补 IP（多 IP 任一落入
  网段即命中）；解析只得到 fake-ip（落在 `dns.fake-ip-range`，
  缺省 198.18.0.1/16）时不采用，IP 类规则保持无法求值并注明；
  sing-box 无 `/dns/query` 时跳过自动解析并注明。假设全部列在
  输出 `assumptions` 中，`definite=true` 带假设时附
  `definite_note`；显式传参优先，`assume_defaults=false` 关闭
  自动补全（恢复只按显式输入求值）。process/in_type 不假设。
  实际命中以 `get_connections` 的 rule/chains 为准。
- `update_subscription`（写）：`box.tool subs` 更新订阅，核心运行时
  随后 reload。副作用注意：mihomo 且 `auto_modify_config=true` 时
  重写核心配置的 proxy-providers 段；`renew=true` 时整份替换
  mihomo 配置并重启核心；sing-box 整份替换配置并重启核心。
  `update_subscription=false` 或内核非 mihomo/sing-box 时直接拒绝
  不执行。最长约 180 秒。
- `update_geo`（写）：`box.tool geox` 下载当前内核 GeoIP/GeoSite
  数据，核心运行时随后 reload（不重启）；不含订阅更新
  （`geosub` 合并命令未包装）。`update_geo=false` 时直接拒绝
  不执行（该命令退出码会被随后的 reload 掩盖，工具另以输出
  失败标记判定成败）。最长约 180 秒。
- `update_cnip`（写）：`box.tool upcnip` 按 settings 启用的族下载
  CN IP 列表，核心运行且 `bypass_cn_ip=true` 时重写入
  cnip/cnip6 ipset；不 reload/重启核心，未启用时为无操作成功。
  最长约 120 秒。三者均为运维级写权限
  （`mcp_allow_config_write=false` 时仍可用），固定命令无参数，
  输出脱敏（URL 只留 scheme://host）并截断，审计只记工具/结果/耗时。
- `query_dns(name, type=A)`：经核心 DNS 解析（仅 mihomo），fake-ip
  模式下 A 记录可能是 198.18.x.x 假地址。`get_dns_status` 看配置
  dns 段（nameserver 只保留 scheme://host）。
- `get_node_detail(name)`：alive/udp/延迟历史/provider，附配置中
  该节点静态条目（脱敏占位符）；provider 订阅节点无静态条目。
- `list_providers` / `update_provider(name, kind=proxy|rule)`（写）：
  provider 列表（不返回订阅 URL）与立即更新订阅。
- `get_core_memory`：controller 内存 + 核心进程 RSS。
- `close_connections(id?/domain?/all?)`（写）：必须指定过滤，
  拒绝无过滤关闭全部。
- `get_tailscale_peers`：peer 明细（在线、lastSeen、直连/DERP
  relay、exit node），仅白名单字段。
- `clear_dns_cache`（写）：清核心 DNS 与 fake-ip 缓存
  （`POST /cache/dns/flush` + `POST /cache/fakeip/flush`），逐项
  报告结果，部分失败 `ok=false` 不掩盖。sing-box 旧版无 dns
  flush 端点会如实报 404；fake-ip 未启用时该项可能为 no-op。
- `reload_config`（写）：热重载当前核心配置文件、不重启核心。
  仅 mihomo 支持（`PUT /configs?force=true`，path 为实际配置
  文件路径，路径在 mihomo 工作目录外时需 `SAFE_PATHS` 放行）。
  sing-box 的 `PUT /configs` 是 no-op（返回 204 但不重载），
  明确报不支持并提示 `restart_core`，不冒充热重载、也不自动
  fallback 到重启。settings.ini 变更不经此生效。

依赖内核 API 的工具仅支持 mihomo / sing-box；xray / v2fly / hysteria
下会返回明确的不支持提示，日志与启停类工具仍可用。配置读写工具
对所有内核可用（校验方式见下）。

写操作会记录审计日志到 `/data/adb/box/run/mcp-audit.log`（参数脱敏，
配置写入只记新旧哈希与备份名、不记内容），鉴权失败也会记录来源 IP
（限速后只记首条与汇总，见上文）。日志轮转：审计日志、`mcp.log`、
`tailscaled.log` 均按 1MiB 轮转并保留 `.1`/`.2` 两份；核心日志
维持原有机制（核心重启时上一轮转 `<bin>.old.log`）。

## 整份配置读写

像 Quantumult X 的 MCP 那样，AI 客户端可以直接读、改整份配置：

- `get_config_file(target="core"|"settings")`：返回整份原文。`core`
  是当前内核的实际配置文件（按 settings.ini 的 `bin_name` 与
  `*_config` 解析，改名配置也能找到）；`settings` 是 settings.ini。
  上限 2MiB，返回含路径、大小、sha256、修改时间。
- **默认脱敏**（`redact=true`）：secret / password / uuid / token 类
  值与订阅 URL 的凭据（userinfo、长路径、query）被替换为
  `__BOX_REDACTED_1__`、`__BOX_REDACTED_2__`… 占位符（按出现顺序
  编号，主机名保留可见）。`redact=false` 返回未脱敏原文并记审计
  日志——订阅链接与 secret 会离开手机，非必要不要用；原文读属
  配置级权限，需要 `mcp_allow_write="true"` 且
  `mcp_allow_config_write` 不是 `"false"`，只读模式下不可用
  （脱敏读不受影响）。
- `update_config_file(target, content, reload=false,
  expected_sha256?, dry_run=false)`（需配置级写权限，见下）：
  整份写入。content 里保留的占位符由
  服务端从当前文件恢复原值，所以「脱敏读 → 改 → 回传」全程 secret
  不出手机、也不会被覆盖丢失；占位符与当前文件对不上（文件已被
  改动或编造占位符）直接拒绝写入，重新读一次再改。
- 写入安全流水线：先写同目录临时文件并校验——mihomo
  `-t`、sing-box `check`、xray `run -test`、v2fly `test`
  （hysteria 无只校验模式，跳过并在结果里注明；settings 是被 source 的 shell 脚本，做
  sh -n 语法检查，兼容 if/mkdir/数组等 shell 段）——校验不过不替换任何文件，错误信息里的
  配置片段同样脱敏。校验通过后把旧文件备份到
  `/data/adb/box/run/config-backups/`（每 target 保留最近 10 份，
  0600），再原子替换并保留原权限/属主。
- `expected_sha256`（可选）：传 `get_config_file` 返回的 sha256
  做乐观并发控制。当前文件与预期不一致（已被他人改动）时，在
  校验/备份/写入前拒绝并返回当前 sha256，重新读一次再改。
  不传保持原行为。
- `dry_run=true`：完成占位符恢复与校验并返回脱敏 diff 摘要
  （增删行数、最多 200 行/16KiB，敏感值统一显示
  `__BOX_REDACTED__`，占位符编号归一化不产生噪声；只改
  secret/订阅值时 diff 不显示其内容），但不写文件、不备份、
  不 reload。审计只记哈希与结果，不记 diff 原文。
- `reload=true`：写入后重启核心并做健康检查——进程存活，且
  mihomo/sing-box 的 controller `/version` 正常响应。不健康自动
  恢复写入前备份并再重启，结果里报 `rolled_back` 与
  `rollback_reason`。写入前 controller 本来就不健康时不因此
  强制回滚（只以进程存活判定，结果里注明
  `controller_health_before/after/required`）；xray/v2fly/hysteria
  无 controller，只查进程。`target=settings` 时同样重启核心使
  设置生效；`mcp_allow_write`/`mcp_allow_config_write`/`mcp_allow_cidrs`
  热重读即时生效，`mcp_enable`/`mcp_listen`/token 需另行重启 MCP。
- `list_config_backups(target?)` / `restore_config_backup(name, reload?)`：
  查看与恢复备份。恢复前同样校验并备份当前文件，写错了还能再退回来。

## 分级写权限

`mcp_allow_write` 是写总开关，`mcp_allow_config_write` 在其之上
分级控制整份配置写（`update_config_file`、`restore_config_backup`
与 `redact=false` 原文读）：

| `mcp_allow_write` | `mcp_allow_config_write` | 运维写 | 配置写/原文读 |
| --- | --- | --- | --- |
| false | 任意 | 拒绝 | 拒绝 |
| true | `inherit`（默认/留空） | 允许 | 允许（与旧版一致） |
| true | `true` | 允许 | 允许 |
| true | `false` | 允许 | 拒绝（脱敏读照常） |

- 默认 `inherit` 是为了升级兼容：已开启 `mcp_allow_write` 的设备
  升级后权限不变，不会被悄悄降权。**警告：`inherit` +
  `mcp_allow_write="true"` 等于允许改整份配置**，想只保留运维写
  请改 `mcp_allow_config_write="false"`。
- `mcp_allow_config_write="true"` 不能单独开启任何写权限：
  `mcp_allow_write="false"` 时全部写工具仍拒绝（总开关优先）。
- 非法值按 `inherit` 处理，并在 `get_health` / `get_overview` /
  `/healthz` 的 `config_write_warning` 中警告；三处也都暴露解析后
  的 `allow_write` / `allow_config_write`。`tools/list` 中被分级
  关闭的工具描述会标注 currently disabled。
- 改后热重读即时生效（下次请求），无需重启 MCP（mcp22 起）。
- 恢复例外（mcp24 起）：`allow_write=true` 且
  `mcp_allow_config_write="false"` 时，`update_config_file`
  target=settings 若新内容与当前文件差异只涉及
  `mcp_allow_config_write` 赋值行（增/删/改该行），允许写入以
  恢复权限（结果带 `permission_restore=true`）；顺带改其他键、
  target=core、restore 仍拒绝，dry_run 同规则。

警告：配置写权限开启时，拿到 MCP token 的客户端可以改写你的全部
代理配置（包括订阅与节点）。token 只存客户端安全存储、来源网段
保持 Tailscale/回环默认，不要放宽。

## 常见问题

- **连不上**：确认设备 Tailscale 在线、`/data/adb/modules/box_for_root/mcp/box.mcp status` 显示运行中、
  客户端来源 IP 在 `mcp_allow_cidrs` 内、token 正确。日志在
  `/data/adb/box/run/mcp.log` 与 `mcp-audit.log`。
- **get_overview 里 controller_ok=false**：看同返回的 `controller_addr`
  （MCP 实际拨的地址）、`controller_source`（地址来源：哪个核心配置
  文件，或 default 回退）和 `controller_error`（失败分类：
  connection-refused=该地址无监听，多为端口不对或核心未启动；
  401 unauthorized=secret 不匹配）。面板能连而这里 false 时，把这三个
  字段（不含 secret）反馈即可定位。
- **dashboard 打不开了**：这是 controller 收口的预期结果。改用 MCP 工具
  看状态，或把 `mcp_lockdown_controller` 改 `false` 后重启核心
  （同时恢复局域网无鉴权暴露风险；已写入配置的 secret 不会自动删除，
  面板需填 secret 才能连）。
- **非 arm64 设备**：一期只提供 arm64 二进制，MCP 不可用，不影响代理功能。
