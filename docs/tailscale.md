# Tailscale 使用说明

Mihomo for Root（fork 自 boxproxy/box）内置了官方 Tailscale（`tailscaled` + `tailscale` CLI，
arm64 静态包，定版 1.106.6），以 root 运行、独立 tun 接口
（`tailscale0`），作为一台独立设备加入你的 tailnet。类似 Quantumult X
内置 Tailscale 的做法：不占用 Android 的 VPN 名额，不需要再装
Tailscale App，与 Mihomo 的 TUN / TPROXY / Redirect 等模式共存。

**默认关闭。** 开启后手机全系统都能访问 tailnet 内设备
（NAS、家里电脑等），AI 客户端也能经 MagicDNS 名连 MCP 服务。

## 开启步骤

1. 编辑 `/data/adb/mihomo/settings.ini`，把 `tailscale_enable="false"`
   改为 `"true"`，按需改 `tailscale_hostname`（默认 `mihomo`）。
2. 选择登录方式（二选一）：
   - **Auth key（推荐）**：在 Tailscale 管理后台生成 auth key，
     写入 `/data/adb/mihomo/tailscale.authkey` 并设权限 600：
     ```sh
     su -c 'printf %s "tskey-auth-..." > /data/adb/mihomo/tailscale.authkey'
     su -c 'chmod 600 /data/adb/mihomo/tailscale.authkey'
     ```
     key 只经 `--auth-key=file:` 传给 CLI，不出现在进程命令行、
     日志或 `settings.ini` 里。不要把 key 粘贴到聊天软件或截图。
   - **浏览器登录**：不放 authkey 文件，启动后执行
     `/data/adb/modules/mihomo_for_root/tailscale/mihomo.tailscale login-url` 拿到登录链接，在浏览器打开完成登录。
     登录转 Running 后 monitor 会自动确保 5200 goto 路由影子规则，无需手动 fix-rules。
3. 重启设备，或以 root 执行：
   `/data/adb/modules/mihomo_for_root/tailscale/mihomo.tailscale restart`
4. 验证：`/data/adb/modules/mihomo_for_root/tailscale/mihomo.tailscale status` 应显示 `Running` 和本机
   100.x 地址；其他 tailnet 设备应能 ping 通
   `<hostname>.<tailnet>.ts.net`。

设备身份（节点密钥等）保存在 `/data/adb/mihomo/tailscale-state/`
（权限 700），升级模块时自动保留，不需要重新登录。
**卸载模块会删除整个 `/data/adb/mihomo`**，包括状态和 authkey，
重装后需要重新登录。

## 管理命令

```sh
su -c /data/adb/modules/mihomo_for_root/tailscale/mihomo.tailscale status     # 状态
su -c /data/adb/modules/mihomo_for_root/tailscale/mihomo.tailscale start      # 启动并上线
su -c /data/adb/modules/mihomo_for_root/tailscale/mihomo.tailscale stop       # 下线并停止
su -c /data/adb/modules/mihomo_for_root/tailscale/mihomo.tailscale restart    # 改设置后重启生效
su -c /data/adb/modules/mihomo_for_root/tailscale/mihomo.tailscale fix-rules  # 手动修正 Android 路由规则(平时 monitor 自动做)
su -c /data/adb/modules/mihomo_for_root/tailscale/mihomo.tailscale login-url  # 浏览器登录链接
```

日志在 `/data/adb/mihomo/run/tailscaled.log`。
改 `tailscale_*` 设置后必须 `/data/adb/modules/mihomo_for_root/tailscale/mihomo.tailscale restart`（或重启设备）。

MCP 启用时可用 `get_tailscale_status` 查看状态摘要；
`mcp_allow_write="true"` 时可用 `restart_tailscale` 远程重启。

## 设置项

| 设置 | 默认 | 说明 |
| --- | --- | --- |
| `tailscale_enable` | `false` | 总开关 |
| `tailscale_hostname` | `mihomo` | tailnet 设备名 |
| `tailscale_accept_routes` | `true` | 接受其他设备广播的子网路由 |
| `tailscale_accept_dns` | `false` | 接受 Tailscale DNS 设置（见下） |
| `tailscale_allow_incoming` | `true` | 允许 tailnet 设备主动连入；`false` = shields-up |
| `tailscale_advertise_routes` | 空 | 广播子网路由，逗号分隔，如 `192.168.1.0/24` |
| `tailscale_exit_node` | 空 | 使用的 exit node（设备名或 100.x） |
| `tailscale_control_url` | 空 | 自建 Headscale 地址；空 = 官方控制服务器 |
| `tailscale_port` | `41641` | WireGuard UDP 监听端口 |
| `tailscale_proxy` | `auto` | tailscaled 访问控制面/DERP 的代理，见下节 |

广播子网路由 / exit node 还需要在 Tailscale 管理后台批准。
`settings.ini` 是唯一事实来源：清空 `tailscale_advertise_routes` /
`tailscale_exit_node` 后重启，脚本会自动下发空值清除已广播路由 /
exit node，不需要手动 `tailscale up`。

## fake-ip / 直连受限环境与 tailscale_proxy

真机验证发现：mihomo + TPROXY + fake-ip DNS 时，tailscaled 会把
`controlplane.tailscale.com` 解析成 fake-ip（198.18.x.x）且拨号不可达，
DERP 直连 IP 也可能被墙，结果是登录不上、`login-url` 也出不来。
原因是 tailscaled 自身流量按 fwmark 豁免了透明代理、走直连，
而直连在该网络下不通。

解决办法是让 tailscaled 的控制面/DERP 流量改走本机核心的代理入口
（`https_proxy` 等环境变量），这正是 `tailscale_proxy` 的作用：

- `auto`（默认）：启动时自动探测本机 mihomo 入口——读配置的
  `mixed-port`，其次 `port`（http），其次 `socks-port`（socks5）。
  探测不到时打警告并直连，**不会猜端口**。日志
  （`/data/adb/mihomo/run/tailscaled.log`）会写明实际使用的代理端点。
- 填 URL（如 `http://127.0.0.1:1080`）：原样使用。带账号密码时
  日志里会自动脱敏。
- `off` 或留空：不使用代理，tailscaled 直连（直连通畅的网络可用）。

同时 `NO_PROXY` 会包含 `127.0.0.1,localhost,100.64.0.0/10`，
保证本机与 tailnet 流量不被送进代理。代理环境变量只在守护进程
启动时生效，改完设置需执行
`/data/adb/modules/mihomo_for_root/tailscale/mihomo.tailscale restart`。

另外，启用 Tailscale 后核心准备配置时还会给 mihomo 的
`dns.fake-ip-filter` 自动注入 `controlplane.tailscale.com`、
`login.tailscale.com`、`log.tailscale.com`、`*.tailscale.com`
（覆盖 derpN 主机名）豁免，使这些域名拿到真实 IP 而非 fake-ip；
已有更宽条目（如 `+.tailscale.com`）时不重复注入，
`fake-ip-filter-mode: whitelist` 时语义相反、不会注入并打警告。
这只解决解析，**直连被墙时仍需上面的代理**。

## 与 Mihomo 透明代理的共存原理

- **tailnet 网段绕过捕获**：`100.64.0.0/10` 本就在 Mihomo 的内网绕过表
  里；本次补上了 IPv6 的 `fd7a:115c:a1e0::/48`（无条件生效，
  该网段是 Tailscale 专用 ULA，即使你用官方 App 也应绕过）。
- **MagicDNS 豁免**：发往 `100.100.100.100:53`
  （v6 `fd7a:115c:a1e0::53`）的查询在 DNS 劫持规则之前被放行，
  直达 tailscaled。TPROXY（含性能链）、Redirect/Mixed/Enhance 的
  NAT DNS 链、TUN bypass 链都已覆盖。
- **tailscaled 自身流量豁免**：控制面、DERP、WireGuard 端点都是
  公网 IP，若被透明代理捕获会回环。tailscaled 给自身 socket 打了
  SO_MARK `0x80000`，Mihomo 在各捕获链头部对该 fwmark 直接放行。
- **Android 路由修正（fix-rules，goto 影子）**：tailscaled 安装的
  ip rule 5210/5230/5250 会把自身流量送进 main/default 表，
  绕过 Android netd 的按网络路由（优先级 >=10000），可能导致
  连不上。旧版曾删除这三条并改写 5270，但真机确诊
  tailscaled 会持续调和自己的规则：手动删除成功后不到一分钟
  就被全部加回，删除不持久。mcp8 改为不删它的规则，在其前加
  `pref 5200 fwmark 0x80000/0xff0000 goto 10000`（IPv4/IPv6
  都处理，幂等）：tailscaled 自身带标流量直跳 netd 的
  10000+ 规则（内核 goto 落到 pref>=10000 的第一条，不要求
  恰好有 10000 这条），5210/5230/5250 被影子覆盖、永不求值，
  它们存在是正常的；app 流量不受影响，仍走 5270 lookup 52。
  旧版遗留的 `5270 not fwmark ...` 与 tailscaled 的 plain
  5270 并存时，fix-rules 按完整规格清理旧版那条；只有
  not-fwmark 一条时保留（仍有效）。fix-rules 加完回读确认才
  报成功，失败会给出 ip 命令错误摘要且退出码非零。`start`
  启动的 monitor 自动确保该规则：未 Running（等待浏览器登录）
  时每 5 秒检查一次（每轮上限 10 分钟），状态转 Running 立即
  确保；Running 后每 60 秒检查，发现 5200 goto 缺失/内容不对
  时自动补回。monitor 只在 `tailscale_enable="true"` 且
  tailscaled 存活时运行，`stop` / `restart` 同步清理 monitor，
  `stop` 同时删除 5200 规则（卸载经 stop，同样清理），
  `status` 可看 monitor 状态，动作记入
  `/data/adb/mihomo/run/tailscaled.log`。手动 `fix-rules` 仍保留
  作兜底。
- **MagicDNS 解析**：Android 没有 resolv.conf，所以
  `tailscale_accept_dns` 默认关闭。`*.ts.net` 解析改走核心 DNS：
  启用 Tailscale 后，核心启动准备配置时（需
  `auto_modify_config="true"`，默认即是）会自动注入
  mihomo `nameserver-policy: "+.ts.net": [100.100.100.100]`；
  你已有的 ts.net 配置不会被覆盖。
  App 直接查 `100.100.100.100` 也可，豁免规则保证它直达。
- **TUN 模式**：开启 Tailscale 时即使未开大陆 IP 分流，也会强制
  安装 TUN bypass 链，tailnet 网段 / MagicDNS / tailscaled fwmark
  在链头放行、不进核心 TUN（白名单模式也不会先被打 tun_route
  标），核心同步关闭 auto-route 改由 bypass 链手动导流，
  不依赖核心规则。`auto_modify_config="false"` 时核心配置不会被
  自动改，日志会明确警告：请自行关闭 mihomo `tun.auto-route`，
  或给 tun 配 `route-exclude-address`
  排除 `100.64.0.0/10` 与 `fd7a:115c:a1e0::/48`，否则可能与
  bypass 链冲突。

Tailscale 独立于代理核心：核心停止、模块被禁用、manual 模式下
它仍运行（与 MCP 一致），以便远程恢复。**禁用模块不会停掉它**。

## 彻底关闭 / 移除

- 关闭：`tailscale_enable` 改回 `"false"` 并重启设备；
  或立即执行 `/data/adb/modules/mihomo_for_root/tailscale/mihomo.tailscale stop`（重启后若开关仍为 true 会再启动）。
- 移除设备身份：删除 `/data/adb/mihomo/tailscale-state/` 和
  `tailscale.authkey`，并在 Tailscale 管理后台删除该设备。
- 卸载模块会自动停掉 tailscaled 并删除全部状态（见上）。

## 包体积与构建说明

tailscale + tailscaled 两个官方二进制 strip 后约 50 MB，
模块 zip 因此显著变大（约 +18 MB 压缩后）。二进制不提交进仓库：
CI 下载官方静态包、校验 SHA-256 后放入 `tailscale/` 再打包；
本地打包需先手动下载（命令见 `build.sh` 报错提示），
或用 `SKIP_TAILSCALE=1 ./build.sh` 打不含 Tailscale 的包
（此时 `tailscale_enable` 开启也不会有服务）。
Tailscale 以 BSD-3-Clause 许可分发，许可文本在 `tailscale/LICENSE`。

## 常见问题

- **status 显示 NeedsLogin**：authkey 无效/过期，或浏览器登录未完成。
  换新 key 写入 `tailscale.authkey` 后 `/data/adb/modules/mihomo_for_root/tailscale/mihomo.tailscale restart`；
  或用 `login-url` 走浏览器登录，完成后 monitor 自动 fix-rules。
- **能上线但 ping 不通其他设备 / 其他设备连不进来**：
  先看 `status` 里 monitor 是否运行、日志
  `/data/adb/mihomo/run/tailscaled.log` 里是否有自动确保记录，
  `ip rule show` 应见 `5200: ... goto 10000`（5210 等共存
  正常；兜底可手动 `fix-rules`）；再确认 `tailscale_allow_incoming`
  不是 `false`、管理后台 ACL 允许、对方设备在线。
- **网络切换（Wi-Fi/流量）后短暂不通**：5200 goto 规则若被
  冲掉，monitor 会在 60 秒内自动补回；长时间不恢复再看
  `/data/adb/mihomo/run/tailscaled.log` 并手动 `fix-rules` 兜底。
- **非 arm64 设备**：只提供 arm64 二进制，Tailscale 不可用，
  不影响代理功能。
- **验证 MCP 经 tailnet 可达**：手机上通常没有 curl，在另一台
  tailnet 设备上用 `curl -H "Authorization: Bearer <token>"
  http://<本机 MagicDNS 名>:9979/healthz`（无 token 应返回 401）；
  在手机本机验证用 busybox wget，命令见 docs/mcp.md「本机验证」。
