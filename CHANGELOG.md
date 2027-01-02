#### Changelog 1.2.8-mcp38 - 02-01-2027
- 回退全局锁

#### Changelog 1.2.8-mcp38 - 02-01-2027
- 回退全局锁（mcp33 引入，mcp36 祖先重入/mcp37 同进程组+显式 token 两修真机仍自锁：启停等满超时、启动后断网）：移除 service/tool/iptables 入口取锁、settings.ini 全部 box_lock 函数、嵌套调用 token 前缀与 MCP 脚本独立进程组，启停恢复 mcp32 前的直接执行；start.sh 开机清理旧版残留 run/box.lock 目录。保留 mcp33 下载校验/settings 报告与 0600、mcp34 NAT DNS 链拆分、mcp35 pid 判断统一

#### Changelog 1.2.8-mcp37 - 02-01-2027
- 全局锁自锁再修（mcp36 真机仍慢：box.service start 持锁、子进程等释放，祖先判定未生效）：重入判据扩为四层——token 一致、持有者为祖先、同进程组（owner 新增记录 pgid/sid，等待者 pgid 相同即重入，覆盖 su/管理器整棵进程树）、嵌套调用点显式传 token（service/tool/backup/inotify/start.sh 全部嵌套调用加 BOX_LOCK_TOKEN= 前缀，env 穿透 setsid/双 fork 脱离父链）；等待循环每轮复查可重入（owner 文件未写完时首次判不了不再等满超时）；/proc stat 字段解析改逐字段剥离（弃 set -- 切分，mksh 兼容）；stale 判定修序（owner 未写完的 5 秒宽限在 pid 空判残留之前，防并发误抢刚建的锁）；MCP 侧每脚本独立进程组（Setpgid），并发写工具不因同组误重入

#### Changelog 1.2.8-mcp36 - 02-01-2027
- 修全局锁死锁（真机重启后服务起不来，提示等待全局锁释放、持有者 box.service stop）：嵌套调用靠继承 BOX_LOCK_TOKEN 重入，但 token 在 inotifyd/管理器 su 等入口可能不传递，子进程等祖先释放锁而死锁；重启残留锁目录还在，refresh 的 stop 与随后的 start 连环等待。现三重兜底——持有者为自身或祖先进程时沿 ppid 链识别并重入放行（认领 token，释放仍由祖先负责）；start.sh 开机早期直接清理残留锁（此时无合法持有者）；锁创建时间早于本次开机时间（/proc/stat btime）判残留回收，pid 复用骗不过。service/tool/iptables 另加 INT/TERM trap 释放锁后退出，被杀不再留锁

#### Changelog 1.2.8-mcp35 - 02-01-2027
- pid 判断统一：全仓进程存活/状态判断统一走 pid 文件 + cmdline 校验（settings.ini 新增 box_core_pid/box_find_pids/box_stray_core_pids/box_any_core_alive/box_kill_stray_cores），清除 pidof/pgrep/pkill/killall 按进程名判断残留——service status/box_bin_status（含运行时间按 pid 查）、start_box 残留核心检测、stop_box/force_stop/box_bin_alive 只杀 cmdline 路径匹配的本模块核心（同名无关进程不再误杀）、stop_cron/box_run_crontab 只认 cmdline 含 crond -c <box_run>、box.tool restart_box、box.iptables bin_alive/probe_user_group/core_ready 门控、start.sh enable_iptables/start_inotifyd（cmdline 含 box.inotify/net.inotify）；MCP get_health core_process/get_overview core_running/get_core_memory/coreRunning 改 corePid() 校验 cmdline 含核心 bin（pid 复用不再报运行中）；MCP/Tailscale stop 强杀前复查仍是自身进程，防 pid 退出被复用误杀

#### Changelog 1.2.8-mcp34 - 02-01-2027
- 修 NAT DNS 链 owner 钩子问题（真机 mcp32/mcp33 确定性失败：`iptables -t nat -I PREROUTING -j NAT_DNS_FORWARD` 被拒，热点转发 DNS 劫持一直没生效）：owner 匹配只适用于 OUTPUT 钩子，含核心进程 owner 旁路规则的链不允许从 nat PREROUTING 跳入。NAT_DNS_FORWARD 与 NAT_DNS_HIJACK（含 IPv6 的 *6）拆两条链——`<base>_PRE` 挂 PREROUTING（无 owner 规则，管热点/转发流量），`<base>` 挂 OUTPUT（含 owner 旁路，管本机流量，核心本机 DNS 只走 OUTPUT 语义不变）；升级时清理旧版 PREROUTING 直跳 `<base>` 的残留跳转，disable 同步清理两条链与全部跳转
- iptables 规则失败日志带 stderr：ensure_jump/ensure_rule_append/ensure_rule_insert/ensure_chain 失败时捕获命令 stderr（截 200 字符）一并打进日志，此前只记命令本身、定不了性

#### Changelog 1.2.8-mcp33 - 02-01-2027
- 全局锁：service/tool/iptables 写入口统一 run/box.lock（mkdir 原子锁，owner 记 pid/token/命令/时间；持有者 pid 已死或 cmdline 非 box 脚本的残留锁自动回收，存活持有者超龄 30 分钟回收，等待默认 180 秒超时报错不死等）；disable/stop/kcron 清理类短等后强制回收，残留锁卡不住清理；嵌套调用（service 调 tool/iptables、tool 调 service restart）靠继承 token 重入不自锁死；status/check 只读不取锁。pid 校验：box_pid 存活判定统一查 cmdline 含核心 bin（防 pid 复用误判/误杀，含 force_stop、stop_cron、cgroup、net.inotify）
- 下载校验：upfile 改临时文件下载（不再先移走原文件），连接 15 秒/总超时默认 300 秒，非空 + 文件头 magic 校验（gz/zip/xz/ELF 按目标类型，配置/订阅/geo 拒绝 HTML 错误页）后同目录原子替换；默认校验证书，仅 TLS 类失败回退 --insecure/--no-check-certificate 并警告（GitHub API 同）；Xray/v2fly 上游 .dgst 有 SHA256 时下载后比对，不匹配拒绝替换，取不到只警告
- settings：customize 增量合并前报告旧 settings.ini 的重复键与未知键（新版无此键、合并将丢弃，不再静默丢弃）；service start/restart 时重复键警告（后者覆盖前者）；settings.ini 权限收紧 0600（customize 安装后 + start.sh 开机，含 githubtoken 明文；WebUI/MCP 以 root 读不受影响）

#### Changelog 1.2.8-mcp32 - 02-01-2027
- 防断网门控：box.iptables enable/renew 装捕获规则前硬检查核心 bin 存在可执行、pid 存活且 cmdline 匹配（防 pid 复用）、mihomo/sing-box controller 已监听（无 controller 的 xray/v2fly/hysteria 只查 bin/pid），带 10 秒重试等核心初始化；不满足中止装规则、清理已装捕获规则（redirect/tproxy 双栈，TUN bypass 链保留保 tailnet 豁免）、非零退出，避免核心没起来时 TPROXY 把流量导向死端口全机断网。disable 不门控，清理永远允许
- 修假成功：box.tool reload 查 HTTP 状态码，非 2xx 报失败（此前只看 curl 退出码，401/500 也报重载成功）；geosub/geox/subs 的 upgeox 与 reload 失败退出码透传，不再被掩盖；box.iptables 自定义链规则下发失败计数汇总（前 5 条逐条打日志），enable 结束非零退出，不再报「创建完成」

#### Changelog 1.2.8-mcp31 - 02-01-2027
- 撤销只-mihomo（mcp28）与改名 Mihomo for Root（mcp29/mcp30）：代码恢复多内核 mcp27 状态（mihomo/sing-box/xray/v2fly/hysteria 均保留，模块 ID box_for_root、目录 /data/adb/box、仓库 jackerjiang/box），仅版本号 bump 以便已装 mcp28-mcp30 的设备收到更新

#### Changelog 1.2.8-mcp27 - 29-12-2026
- 修复 diagnose_domain 与 match_rule 不一致：此前 diagnose_domain 只字面匹配 DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD/MATCH 并称 RULE-SET 内部无法复现，真机对走 mrs 规则集的域名只给 MATCH，而 match_rule 已能本地求值 mrs 给确定命中。现 diagnose_domain 复用 match_rule 同一本地求值（抽出 evalMatchRule 共用，含 RULE-SET 本地缓存/mrs、assume_defaults 补 port/network/经核心 DNS 解析 IP、definite/assumptions/skipped_unevaluable 语义），顶层 matched/matched_detail/definite/assumptions/policy_chain 与 match_rule 逐字段一致，完整结果另在 match_rule 字段；可选参数 ip/port/network/in_type/src_ip/src_port/process/assume_defaults 与 match_rule 同义；保留 active_connections 与 policy_groups_now，移除 possible_rule_matches；/rules 拉取失败时降级为 rules_error 不拖垮整份诊断。回归测试：mrs RULE-SET 命中场景 diagnose 与 match 逐字段一致（含 assume_defaults=false）

#### Changelog 1.2.8-mcp26 - 29-12-2026
- 备份迁移导出/导入：新增 box/scripts/box.backup export|import，export 把 settings.ini、当前核心配置、mcp.token、mcp.controller-secret、tailscale.authkey、tailscale-state/ 打包到 /sdcard/Download/box-backup-<时间>.tar.gz（含 MANIFEST 清单，输出 chmod 600 并明确警告含密钥勿外传、迁移后删副本）；import 默认取 Download 最新 box-backup*.tar.gz，解包前校验 tar 清单（拒绝绝对路径/.. 与清单外文件、缺 MANIFEST/settings 拒绝），校验 MANIFEST 文件齐全，导入前先把当前文件备份到 run/backup-before-import-<时间>.tar.gz，恢复后收紧密钥权限（600/700）并重启核心/MCP/Tailscale。WebUI 状态页新增「备份迁移」分区：导出/导入两行，confirm 警告含密钥，导入说明取最新备份、覆盖与重启

#### Changelog 1.2.8-mcp25 - 29-12-2026
- 修复 TUN 设备名解析（真机 auto_modify_config=false、期望 tun_device=meta，但 ip route replace default dev meta 报 Cannot find device meta、12 秒未检测到 TUN 设备，bypass 链已装 MCP 可达但 get_health warn）：旧 mihomo 解析取文件里任意第一处 device: 并默认 meta、sing-box 解析要求严格的 '"interface_name": "' 间距，auto_modify=false 时 prepare 不改配置，解析错名就对不存在的设备下导流路由。现装链前从核心配置解析实际设备——mihomo 只读顶层 tun 段的 device/enable/stack（块式与行内 {} 写法、引号/注释处理，不再误取其他段 device），sing-box 只读 type=tun 入站的 interface_name/stack（yq 优先，无 yq 时 JSON/JSONC 扫描器按入站对象解析，任意间距/压缩格式）；配置解析不到时从 ip link 实际接口探测常见 TUN 名（meta/Meta/tun0/utun/sing 等，排除 tailscale0，仅唯一候选才采用，多候选不猜回退默认）；等待设备由 12 秒延长到 30 秒，等待中非配置来源可再探测，超时与装链判定、route replace 失败日志均写明期望设备、来源、配置 device、tun.enable 与实际接口列表；auto_modify_config=false 且 mihomo tun.enable 非 true（或 sing-box 无 tun 入站）时明确警告需手动开启/添加并确认设备名

#### Changelog 1.2.8-mcp24 - 29-12-2026
- 允许经 MCP 恢复配置写权限：此前 mcp_allow_config_write=false 后 update_config_file 连改回 inherit 都被分级门控拦住，只能手动改 settings.ini 或 WebUI 开关。现 allow_write=true 且 config_write=false 时，update_config_file target=settings 仅当新内容与当前文件差异只涉及 mcp_allow_config_write 赋值行（增/删/改该行，占位符恢复后比对，严格赋值行匹配防 shell 命令藏行尾）时放行，结果带 permission_restore=true，热重读立即恢复；顺带改其他键、target=core、restore_config_backup 仍拒绝，dry_run 同规则
- CI telegram-upload 开关变量名改为 TG_UPLOAD_ENABLED（debug/release 两 workflow 的 if 条件 vars.TG_UPLOAD_ENABLED == 'true'；未设置该仓库变量时 job skipped，不再因缺 TG secrets 标红）

#### Changelog 1.2.8-mcp23 - 29-12-2026
- 修复 TUN 共存失败（真机 network_mode=tun、tun enable=true、controller 正常，但 BOX_TUN_BYPASS_PRE/OUT 链不存在，约 1 分钟后 MCP 经 tailnet 连不上，切回 tproxy 恢复）：装链谓词（bypass_cn_ip 或 tailscale_enable）本身无误，问题在失败处理——apply_tun_family 先跑 forward()（FORWARD 放行+sysctl），其返回非零就直接 return、链根本没建；start_tun_bypass 任一步（jump/route replace）失败就 stop_tun_bypass 把已建链整链删除，且 route replace 错误被 >/dev/null 吞掉，日志无失败步骤。链缺失时核心 TUN auto-route 捕获默认路由含 tailnet 回包，DERP/直连超时后 MCP 失联。修复：forward 失败降级警告继续装链；jump/route 失败保留链与 jump（tailnet 豁免仍生效，导流失败仅打标流量降级走主表）；route replace 等 TUN 设备重试 5 次并把错误打进日志；装链判定输入（bypass_cn_ip/tailscale_enable/auto_modify_config/tun_device）与装后链存在验证打日志；prepare_mihomo 补 tun 段缺失的 auto-route/strict-route/auto-redirect/auto-detect-interface 键（此前 sed 只改已有行）并回读校验 auto-route；box.service start 在 TUN 手动路由模式下补 box.iptables enable 保证装链；get_health tun_bypass 增加 PREROUTING/OUTPUT jump 检查（链在但未挂载判 fail）与 pref 99/表 2025 导流检查（缺失 warn）

#### Changelog 1.2.8-mcp22 - 29-12-2026
- settings 热重读：此前 MCP 只在启动时读 settings.ini，真机手动改 mcp_allow_config_write=false 后 get_health 仍显示 inherit、配置写仍允许，必须重启 MCP 才生效；改为每次请求/工具调用前重读，mcp_allow_write、mcp_allow_config_write、mcp_allow_cidrs 改后下次请求即生效，tools/list disabled 标注与 get_health/get_overview/healthz 反映最新值；值解析失败（非法布尔/CIDR、文件不可读）保留旧值并在 settings_reload_warning 与 get_health write_permissions 中警告，不静默翻转权限；mcp_enable/mcp_listen/mcp_lockdown_controller 与 token 仍需重启 MCP

#### Changelog 1.2.8-mcp21 - 29-12-2026
- 修复 settings 校验误拒真机 settings.ini：该文件是被 source 的 shell 脚本，含 busybox if 段/mkdir/数组，此前逐行 key=value 校验在第 8 行 if 处拒绝写入；改为 sh -n 语法检查（真机 /system/bin/sh mksh、临时文件不执行），非赋值 shell 行不拒绝，未闭合 if/引号/数组等坏语法仍拦截，校验错误输出脱敏

#### Changelog 1.2.8-mcp20 - 29-12-2026
- WebUI 节点页与状态页 Self 设备名优先显示 DNSName 第一段（去尾点），无 DNSName 回退 HostName：后台改名只改 DNSName、HostName 是设备上报主机名，此前改名后页面显示不变；节点排序同步按显示名

#### Changelog 1.2.8-mcp19 - 29-12-2026
- WebUI 新增日志/节点/健康三页（顶部 segmented 切换 状态/日志/节点/健康，保持 iOS 分组列表风）：日志页选核心/MCP/Tailscale 显示最后 200 行等宽文本，订阅链接路径与 token/secret/Bearer/tskey 类字段在 shell 侧脱敏、截断约 48KiB；节点页 JS 解析 tailscale status --json，Self 置顶（本机标记）、在线优先排序、出口节点标记；健康页 shell 采集事实 + JS 按 get_health 口径判定（核心进程、controller/MCP 监听、Tailscale backend、monitor、5200 goto 影子规则、日志大小阈值），逐项通过/警告/失败/跳过

#### Changelog 1.2.8-mcp18 - 29-12-2026
- WebUI 重做为 iOS 分组列表风（参考 Quantumult X MCP 服务器页）：深/浅双主题、大标题分区、圆角卡片、行分隔线、蓝色开关、卡片下灰色说明；分区为设置（MCP/Tailscale 开关、端口）/权限（运维写、配置写，inherit 显示跟随状态、拨动写明确值）/核心/Tailscale/连接信息（状态、地址、令牌脱敏、复制客户端配置含完整令牌经确认后复制、令牌不显示在页面）

#### Changelog 1.2.8-mcp17 - 29-12-2026
- 修复 WebUI Tailscale 设备名/IP 显示成 peer（如 muse）：STATUS_CMD 把 status --json 压成一行后 sed 贪婪 .* 取了最后一个 HostName/TailscaleIPs（Peer 段）；改为 awk -F 分割取首个匹配——BackendState 取顶层首个、HostName 只取 Self 段首个，IP 优先 tailscale ip -4 首行、失败回退 Self 段 TailscaleIPs 首个

#### Changelog 1.2.8-mcp16 - 29-12-2026
- 修复 WebUI 卡在「读取状态」：KernelSU/APatch ksu.exec 异步回调参数是全局函数名字符串（ksu.exec(cmd, options, callbackName)，桥回调 window[callbackName](errno,stdout,stderr)），此前传函数对象导致永不回调；exec() 改为生成唯一全局回调名注册 window[name] 并以 ksu.exec(cmd, null, name) 调用，保留 promise 返回兼容，加 8 秒超时 reject 并清理全局回调，refresh 失败显示错误；三个开关 toggle 共用 exec 一并修复

#### Changelog 1.2.8-mcp15 - 29-12-2026
- 修复 CI 包体积：release/debug workflow 中 llvm-strip 在 GitHub runner 上不存在被静默跳过，Tailscale 二进制未 strip 导致 Release zip 约 40MB（本地约 22MB）；改为缺失时 apt-get 安装 llvm、strip 失败让 CI 失败、strip 前后 ls -l 验证体积

#### Changelog 1.2.8-mcp14 - 29-12-2026
- 模块名改为 Box MCP（module.prop name/description，id 不变，升级不丢配置）
- WebUI 落地页：核心/MCP/Tailscale 状态、token 脱敏显示、MCP/写权限/Tailscale 一键开关（KernelSU/APatch ksu 桥，操作前确认），保留打开核心面板入口；box.tool webroot 改为注入面板地址占位，不再纯跳转/覆盖页面
- 发布工程：Release 附 SHA256SUMS 校验文件；新增 upstream-check workflow（每周一+手动）检查上游 boxproxy/box 新提交，落后时开/更新去重 Issue 提醒，不自动合并

#### Changelog 1.2.8-mcp13 - 29-12-2026
- module.prop 作者改为 Jacker（安装后模块列表显示；README/致谢上游出处保留）
- versionCode 新方案 YYYYMMDDNN 生效：2026122901（大于 mcp12 本地包 20261239 与 Release 20261228），module.prop 为唯一真源，release workflow 只校验不改写

- chore(release): versionCode 统一为 YYYYMMDDNN（日期+当日序号，10 位单调），module.prop 为唯一真源；release workflow 只校验 tag=version、格式与大于上个 Release 的 code，不再按日期写回更小的值，update.json 用同一 code；debug workflow 不再改 versionCode。mcp12 已发布不重发（本地包 20261239、Release 20261228），下一版 2026122901 起步
- chore(release): changelog 自动生成认 -mcpN 后缀 tag 并排除 ci/Delete/chore(release) 维护提交；新增 docs/RELEASE_NOTES.md（发布步骤与手填格式）
- docs: 同步远端 README 用户改名与 Release 写回的 CHANGELOG 段，避免 snapshot 覆盖

#### Changelog 1.2.8-mcp12 - 28-12-2026
- ci: release workflow for fork (dynamic repo URLs, tests before build) (b41076f)
- Delete .github/workflows/release.yml (2d77e23)
- ci: debug workflow for fork (tests before build) (4ae2ffe)
- Delete .github/workflows/debug.yml (6d16540)
- ci: stage workflow files for web rename (a0e05be)
- feat: MCP server + system Tailscale for Box for Root (mcp1-mcp12) (7795580)
- 1.2.8 (ab94b42)
- fix(log): 统一脚本日志输出 (dfa2661)
- fix(net): 修复 TUN 模式下黑白名单与 fake-ip 连接异常 (ec78ef8)
- fix(net): 移除 net.inotify 并发锁，优化日志输出与防回环规则更新 (461f767)
- 提交上一版缺失的 box.tool 修改 (f98a590)
- feat: 优化网络规则刷新 (9f615f4)
- refactor: 重构代理规则与内核配置覆写，新增性能模式与其余模式 CNIP 兼容 (ea408a1)
- 1.2.7 (c42ddfb)
- fix: 调整订阅 provider 并修复服务/规则稳定性 (badedeb)
- feat(net): 重构 iptables 框架并增强网络匹配能力 (47a5185)
- feat: 优化脚本，添加新内容 - 优化 iptables 脚本，添加 cnip(需内核有 ipset) - 优化 tool 的 upxui，以支持从配置里获取面板链接与存储位置 - 新增 tool 的 upcnip，用于更新 cnip (370d9c7)
- 1.2.6 (ee2d444)
- fix(service): 修复一个 core 模式的问题，模块安装超时改为10s (4972c7f)
- perf: 为 proxy_mode 新增 core 模式，为模块安装新增超时自动选择（默认为音量+） (4236560)
- fix(service): 修复启动停止的问题，为修改 proxy-providers 添加 "auto_modify_config"="true" 的限制 (df073df)
- refactor: 重构网络状态控制，优化自动修改 proxy-providers 配置内容 - 简化 ctr.utils 的 ssid 是否在列表中 - 重构 ctr.inotify 部分代码 - 重新整理 settings.ini，并将 box.tool 的部分设置移至此配置文件 - 优化 box.tool 的自动修改 proxy-providers (dfc467d)
- feat(tool): 为更新订阅新增自动修改 mihomo 的 proxy-providers 配置内容 (34573eb)
- perf(customize): 为更新模块新增是否删除更新残留文件选项 (367926a)
- feat(tool): 更新 webUI 将不再是固定 dashboard 目录，会检索配置文件设置的路径 (4d25b3f)
- 1.2.5 (678274f)
- 优化默认 mihomo 配置 (441b9cd)
- 精简默认 mihomo 配置文件 (2c79b07)
- Update README.md (9453352)
- fix(service): prepare_singbox 先进入到配置文件目录再进行 `check -c`，以避免检查配置时遇到相对路径报错的问题 (e51de93)
- fix(service): 将 prepare_singbox 下的 `format -w -c` 改为 `check -c` (334be91)
- feat(tool): 增强 cpuset 等功能，并移动 GitHub 密钥到对应位置 - 将 GitHub 密钥位置移动到 `settings.ini` - 为 cpuset 等设置 box 组，不支持则回退 (cce73c6)
- perf(tool): 为 `box.tool` 新增可选填入 GitHub Token (b72f2f9)
- 修复拉取标准订阅时，未找到 proxies 字段的错误 (117ebfa)
- feat(settings): 增强安装脚本、订阅更新 - 为安装脚本添加 settings.ini 覆盖或增量更新的可选项 - 订阅将在 tool.log 掩码显示，并增加更多日志信息 (25ebe49)
- 添加 telegram bot 并构建转发 (3e79585)
- 1.2.4 (2948ddd)
- refactor(service): 同步上游重构 inotify & utils https://github.com/taamarin/box_for_magisk/commit/f61566bb2a0fbd4960734710568f5ef3d1375f63 (825c4e2)
- 优化 gid 匹配，优化 uid.log 显示 (98dbea8)
- 优化 WiFi SSID 匹配以支持带空格 SSID (9ee359a)
- 修复sing-box启动命令 (1de522e)
- feat(core): 修复改进一些问题   - `box.tool`: 改进renew=true时的log显示   - `box.iptables`: 同步上游,去掉tun_forward   - `box.service`: 优化核心启动的指令 (78c6e15)
- feat(tool): 修复使用wget安装报错问题，格式化settings.ini的bool类字段 (854bc4e)
- feat(tool): 修改安装程序并优化订阅更新功能   - `settings.ini` 已还原为覆盖更新   - `box.tool` 优化 mihomo 的订阅更新功能以适配 renew=true (015b20b)
- feat(subs): 增强 mihomo 和 sing-box 的订阅功能 为 mihomo 实现了多订阅支持： - `settings.ini` 中的 'subscription_url_mihomo' 和 'name_provide_mihomo_config' 支持数组格式，允许配置多个订阅链接及其对应的文件名。 (acb7553)
- 修复安装程序特殊字符被错误处理的问题 (80a7ad7)
- feat: 优化退出码与回退版本   - 优化 `box.tool` 内 singbox 更新订阅的退出码以适配软件的 toast 提示   - `box.iptables` 回退版本 (55ef8b1)
- feat: 改进修复在magisk上安装报错的问题 (311bc0b)
- feat: 改进安装脚本中的音量键检测 (ef7597d)
- fix(update): 修复之前安装与更新的加速链接错误的问题 (bba1252)

#### Changelog 1.2.8-mcp12 - 08-01-2027
- feat(mcp): match_rule 自动补连接输入。mcp11 真机 skipped 剩 11-12 条全是缺端口/IP/网络输入无法求值的规则（用户不用 GEOIP/GEOSITE）。新增 network（tcp/udp）与 in_type 参数、assume_defaults 开关（默认 true）：缺 port 按 443、缺 network 按 tcp、域名经核心 /dns/query 自动解析 A/AAAA 补 IP（多 IP 任一落入网段即命中，全部列出）；显式传参永远优先，assume_defaults=false 恢复 mcp11 行为。fake-ip 防护：解析结果落在 dns.fake-ip-range（缺省 198.18.0.1/16）内不采用，IP 类规则保持 unevaluable 并注明原因；sing-box 无 /dns/query 时跳过自动解析并注明，不报错。输出新增 assumptions 列全部假设与来源，definite=true 带假设时附 definite_note 说明
- feat(mcp): NETWORK/IN-TYPE/IP-SUFFIX 与 PROCESS-*-REGEX/WILDCARD 本地求值（process/in_type 不假设，缺输入 reason 写清缺什么）；IN-PORT/IN-NAME/IN-USER/UID/DSCP reason 明确缺哪类输入
- docs: design/清单同步 mcp12；mcp11 真机 mrs 命中、skipped 11-12 为缺输入入已验证
- chore(release): 发布准备（推 jackerjiang/box fork 自维护）。module.prop 加回 updateJson 指向本 fork 的 update.json（zipUrl 对齐 release.yml 的 download/$VERSION/box-$VERSION.zip 命名，tag 填 1.2.8-mcp12 无 v 前缀）；release.yml 的 zipUrl/changelog 改 ${{ github.repository }} 动态；mrs 测试 fixture 改 base64 内嵌（仓库纯文本）；README 加 fork 说明。版本号不变，已发 mcp12 包不含 updateJson，下一包起生效

#### Changelog 1.2.8-mcp11 - 07-01-2027
- fix(mcp): 规则类型归一化。根因（真机确诊）：mihomo controller /rules 返回 API 形式 type（DomainSuffix/RuleSet/IPCIDR/DstPort/Match 等，constant/rule.go），而 match_rule 求值只认配置形式（DOMAIN-SUFFIX/RULE-SET/IP-CIDR/DST-PORT/MATCH），mock 测试也一直用配置形式，本地全过、真机全跳——mcp10 真机 match_rule 三域名 definite=false、34 条 RULE-SET 全跳过，mrs 解析根本没被调用。新增 normalizeRuleType 在求值入口统一映射 API 形式与 sing-box snake_case 到配置形式，覆盖 match_rule、逻辑子条件、classical 条目与 diagnose_domain；get_rules/match_rule 输出 type 保持 API 原样不破坏既有输出。回归测试改用真机 API 形式跑全链（含 mrs RULE-SET 命中 definite=true）
- 核实 provider 相对路径基准无误：box.service 以 -d/-D ${box_dir}/${bin_name} 启动核心，配置目录即核心 home，./rules/*.mrs 缓存真机确认存在非空，路径解析不改，测试覆盖该相对形式
- docs: design/清单同步 mcp11；mcp10 mrs 真机未生效原因记录，mcp11 待真机复查

#### Changelog 1.2.8-mcp10 - 06-01-2027
- feat(mcp): match_rule 支持 mihomo format=mrs 二进制规则集本地求值（behavior domain/ipcidr）。格式按 mihomo 源码核实：整文件 zstd 压缩，内含 MRSv1 头（magic/behavior/count/extra）+ payload v1（domain 为 succinct trie、ipcidr 为地址 range 列表）；解析器枚举条目后复用既有 domain/ipcidr 求值（+. 后缀、. 子域、*. 单级通配、CIDR 边界），matched_detail/definite 语义与 yaml/text 一致，路径限制/8MiB/20 万条目/mtime 缓存/时间预算不变。损坏、截断、版本不支持、behavior 与配置不符、classical+mrs 均明确标 unevaluable 不猜。引入唯一第三方依赖 klauspost/compress v1.17.9（BSD-3）仅作 zstd 解压，纯 Go 不依赖核心进程；GEOIP/GEOSITE 与 sing-box binary 仍不可判
- test(mcp): 三层补验——官方 mihomo v1.19.36 convert-ruleset 自生成 domain/ipcidr mrs fixture 入仓（testdata/，注明生成方式），解析条目与源文本逐条一致（含反向转换对照）；官方 meta-rules-dat cn.mrs/cn-ip.mrs 样本本地对照（不入仓）：条目数 108628/5404 与核心反向转换一致，baidu.com/qq.com 在 cn 集、google.com/github.com 不在，223.5.5.5/114.114.114.114 在 cn-ip 集、8.8.8.8/1.1.1.1 不在；单测覆盖精确/后缀/子域/通配、CIDR v4/v6 边界、损坏/截断/behavior 不符/classical+mrs、resolver 全链
- docs: mcp/design 文档同步 mrs 支持与依赖说明；mcp9 第一轮真机（37 工具、health pass）入已验证

#### Changelog 1.2.8-mcp9 - 05-01-2027
- feat(mcp): 新增三个维护写工具（工具总数 37，只读 21 + 写 16），均为运维级写权限（mcp_allow_config_write=false 时仍可用）、固定命令无参数、串行执行、审计只记工具/结果/耗时、输出脱敏截断（URL 只留 scheme://host）：update_subscription（box.tool subs，最长约 180 秒；mihomo 且 auto_modify_config=true 时重写 proxy-providers 段，renew=true 或 sing-box 时整份替换配置并重启核心，settings update_subscription=false 或内核不支持时直接拒绝不执行）、update_geo（box.tool geox 下载 GeoIP/GeoSite 并 reload，不含订阅；update_geo=false 直接拒绝——该命令退出码会被随后的 reload 掩盖，工具另以输出失败标记判定成败）、update_cnip（box.tool upcnip 下载 CN IP 列表并重写入 ipset，不 reload/重启，未启用时无操作成功）。内核更新（upkernel）不包装
- feat(mcp): match_rule 增强。AND/OR/NOT 逻辑组合本地求值（三值逻辑：AND 有假即假、OR 有真即真、NOT 不可判仍不可判，含嵌套）；RULE-SET 按核心配置 rule-providers（sing-box route.rule_set）定位本地缓存文件求值，behavior classical/domain/ipcidr、format yaml/text 支持（sing-box 仅 local source），provider 路径限制在 box 目录下防穿越，文件上限 8MiB/20 万条目、解析按 mtime 缓存、求值有时间预算，命中返回 matched_detail。GEOIP/GEOSITE、format=mrs/binary 二进制规则集、provider 文件缺失仍明确标 unevaluable，不猜
- docs: mcp/design 文档同步 37 工具、维护工具副作用与 match_rule 支持范围；mcp8 goto 方案真机 pass 记录入已验证

#### Changelog 1.2.8-mcp8 - 04-01-2027
- fix(tailscale): Android 路由修正改 goto 影子方案。根因（真机确诊，mihomo+tproxy）：tailscaled 持续调和自己的 ip rule，手动 `ip rule del pref 5210` 成功后不到一分钟 5210/5230/5250 就被全部加回，mcp2–mcp7 的删除式 fix-rules/monitor 不持久、与 tailscaled 打架，get_health 的 ip_rules 因此 fail。mcp8 不再删除 tailscaled 的规则，改为在其前加 `pref 5200 fwmark 0x80000/0xff0000 goto 10000`（v4/v6），tailscaled 自身带标流量直跳 Android netd 的 10000+ 规则（内核 goto 落到 pref>=10000 的第一条，无需恰好有 10000），5210/5230/5250 被影子覆盖永不求值，app 流量仍走 5270 lookup 52。fix-rules 幂等、加完回读确认才报成功、失败带 ip 命令错误摘要且退出码反映成败；旧版遗留的 5270 not-fwmark 与 plain 并存时按完整规格清理旧版那条（只有 not-fwmark 时保留，仍有效）；monitor 判定改为 5200 goto 缺失/内容不对；stop（及经 stop 的卸载）清理 5200 规则
- fix(mcp): get_health 的 ip_rules 按 goto 方案判定：5200 goto 存在为 pass（5210/5230/5250 存在注明被影子覆盖、正常），5200 缺失而 5210 等存在（或 Running 时缺失）为 fail，命令不可用 warn，5270 双形式 warn 提示清理
- docs: tailscale/design/mcp 文档同步 goto 方案与真机确诊记录；tailscaled 日志路径为 /data/adb/box/run/tailscaled.log

#### Changelog 1.2.8-mcp7 - 03-01-2027
- feat(mcp): 新增只读诊断工具 get_health（工具总数 34，只读 21 + 写 13）：一次返回核心进程、controller、写权限分级、Tailscale 状态与 monitor、Android ip rule、TUN bypass 链、日志大小的结构化检查列表（每项 pass/warn/fail/skip + detail，overall 取最差项）；只读、固定 argv、单项超时与失败隔离、输出脱敏
- feat(mcp): 日志轮转。mcp-audit.log 写入时按 1MiB rename 轮转（保留 .1/.2，0600）；mcp.log/tailscaled.log 由 box-mcp 每分钟 copytruncate 轮转（保 inode，守护进程 O_APPEND fd 不失效），box.mcp/box.tailscale 启动时与 Tailscale monitor 轮询时同样轮转；核心日志维持原有 .old.log 机制
- feat(mcp): 鉴权失败限速。按来源 IP 内存计数，1 分钟内失败 20 次（坏 token/来源不在白名单/Origin 均计）后该 IP 返回 429 并拒绝 1 分钟（Retry-After），成功鉴权清零；审计只记窗口首条失败与触发限速的汇总行，不再逐条刷爆，token 不进日志
- feat(mcp): 分级写权限。新增 mcp_allow_config_write 三态 inherit（默认）/true/false：inherit 跟随 mcp_allow_write 与 mcp6 完全一致（升级不悄悄降权）；false 只保留运维写（切节点/模式、启停、清缓存、热重载等），整份配置写 update_config_file/restore_config_backup 与 redact=false 原文读拒绝、脱敏读照常；true 仍需 mcp_allow_write=true，总开关优先。留空等同 inherit，非法值按 inherit 并在 get_health/get_overview/healthz 警告；tools/list 动态标注。注意：原文读从本版起属配置级权限，只读模式（mcp_allow_write=false）下 redact=false 不再可用
- chore: module.prop 删除指向上游仓库的 updateJson（工程收口，随本包生效）。本地 fork 无自己的更新源，上游 versionCode 将来超过本版时管理器会提示更新并把 MCP/Tailscale 版覆盖成上游原版；删除后不再自动提示更新，升级靠手动刷入新包
- ci: debug/release workflow 打包前新增 go vet、go test 与 shell 语法检查（sh -n / bash -n），测试失败阻止打包；Go 测试不依赖 Tailscale 二进制下载（工程收口，随本包生效）
- docs: 新增 docs/design.md 设计活文档并更新到 mcp7 现状（架构、安全默认、34 工具、分级权限、轮转/限速、已真机验证/未验证、已知缺口与决策记录）

#### Changelog 1.2.8-mcp6 - 02-01-2027
- fix(tailscale): 自愈闭环。start 时启动轻量 monitor（未 Running 时 5 秒一查、上限 10 分钟，Running 后 60 秒一查），浏览器登录转 Running 后自动 fix-rules，网络切换后 tailscaled 重加 ip rule 5210/5230/5250 或 5270 形式被改回时自动检测并幂等修正，不再需要手动 fix-rules；stop/restart 同步清理 monitor，status 显示 monitor 状态
- fix(tailscale): 清空 tailscale_advertise_routes / tailscale_exit_node 后重启自动下发空值清除已广播路由/exit node（settings.ini 为唯一事实来源），不再需要手动 tailscale up
- fix(net): TUN 且未开大陆 IP 分流但开启 Tailscale 时强制安装 TUN bypass 链，tailnet 网段（100.64.0.0/10、fd7a:115c:a1e0::/48）、MagicDNS 与 tailscaled fwmark 在链头放行不进核心 TUN（白名单模式也不先打标），核心同步关闭 auto-route 改手动路由；auto_modify_config=false 时明确警告需手动关闭 auto-route/auto_route 或配 route-exclude。TPROXY/Redirect 链头同样提前放行 tailnet 网段
- feat(mcp): update_config_file 新增 expected_sha256（防误覆盖，不一致时校验/备份前拒绝并返回当前 sha256）与 dry_run（占位符恢复+校验+脱敏 diff，不写不备份不 reload，diff 占位符编号归一化且不泄 secret）；reload=true 健康检查增加 controller /version（写入前已坏不强制回滚，写入前健康而写入后不健康则回滚并报 rollback_reason）
- feat(mcp): 新增写工具 clear_dns_cache（POST /cache/dns/flush + /cache/fakeip/flush 逐项报告，sing-box 旧版 dns 端点 404 如实报告）与 reload_config（仅 mihomo 热重载 PUT /configs?force=true；sing-box 该接口为 no-op，明确报不支持不冒充），工具总数 33（只读 20 + 写 13）

#### Changelog 1.2.8-mcp5 - 01-01-2027
- feat(mcp): 新增 10 个诊断工具（工具总数 31，只读 20 + 写 11），补齐与 Quantumult X MCP 的差距：get_request_logs（核心日志尾部解析 time/level/message 并脱敏，可按 level 过滤）、match_rule（按规则顺序本地求值解释命中，GEOIP/GEOSITE/RULE-SET 等无法求值的规则单列并标注近似，附策略链落点）、query_dns（mihomo /dns/query）、get_dns_status（dns 段摘要，nameserver 只留 scheme://host）、get_node_detail（alive/udp/延迟历史/provider + 配置条目脱敏）、list_providers（proxy/rule provider 列表，不返回订阅 URL）、get_core_memory（controller /memory + 进程 RSS）、get_tailscale_peers（peer 明细：在线/lastSeen/直连或 relay）
- feat(mcp): 新增写工具 update_provider（立即更新 proxy/rule provider，60 秒预算）与 close_connections（按 id/域名/全部关闭连接，必须指定过滤），仍由 mcp_allow_write 控制并记审计

#### Changelog 1.2.8-mcp4 - 31-12-2026
- feat(mcp): 整份配置文件读写工具（工具总数 21）：get_config_file 读取核心配置/settings.ini 原文（默认脱敏，secret/password/uuid/token 与订阅 URL 凭据替换为 __BOX_REDACTED_n__ 占位符，redact=false 读原文并记审计）；update_config_file 整份写入（占位符由服务端从当前文件恢复原值、未知占位符拒绝，写入前内核校验、自动备份至 run/config-backups/ 保留 10 份、原子替换保权限，reload=true 重启核心且起不来自动回滚）；list_config_backups / restore_config_backup 备份列表与恢复。写工具仍由 mcp_allow_write 控制，审计只记哈希不记内容
- 本版包含 mcp3 的 controller 探测修复（WithoutCancel + 局域网 IP 先试 loopback），取代未刷入的 mcp3 修复包（1ebcf110…）

#### Changelog 1.2.8-mcp3 - 30-12-2026
- fix(tailscale): 新增 tailscale_proxy（默认 auto 自动探测本机核心 mixed/http/socks 入口），tailscaled 控制面/DERP 流量经本机代理，修复 fake-ip + 直连受限环境下解析到 fake-ip 无法登录的问题（真机反馈）
- fix(tailscale): 启用时为 mihomo fake-ip-filter 注入 controlplane/login/log.tailscale.com 与 *.tailscale.com 豁免（幂等，whitelist 模式跳过）
- fix(docs): 所有 box.tailscale/box.mcp 命令提示改为完整路径（脚本不在 PATH 中）
- fix(mcp): box-mcp 版本改为构建时由 module.prop 注入（-ldflags -X），/healthz 与 MCP serverInfo 不再报旧版本（mcp2 包内曾报 1.2.8-mcp1，真机反馈）；build.sh 增加二进制/模块版本一致性检查，旧二进制直接报错
- fix(docs): 本机验证示例改用 busybox wget（手机上通常没有 curl），curl 仅作电脑端等价命令；POST 示例改 busybox nc 手工请求（busybox wget --post-data 真机实测实际发 GET 返回 405）
- fix(mcp): controller 地址/secret 改为每次调用按 settings.ini 指向的核心配置重新推导（原为 MCP 启动时缓存一次且写死 mihomo/config.yaml，自定义端口+secret、改名配置文件时 get_overview 误报 controller_ok=false，真机反馈）；解析支持带引号/空 secret/重复键/:端口 形式，controller 请求不再走环境 http_proxy；get_overview 新增 controller_addr/controller_source/controller_error 诊断字段；收口逻辑识别带引号的默认地址与空 secret，自定义地址+secret 逐字节不改
- fix(mcp): controller 请求不再继承 MCP 请求上下文（客户端 nc 半关闭/断开曾连带取消探测，get_overview 误报 controller_ok=false + context canceled，真机反馈），改独立 6s 预算；配置为局域网 IP 时先试 127.0.0.1 同端口（避 tproxy 捕获本机 LAN IP 流量挂起）再回退配置地址；controller_error 增加 elapsed/budget 与 canceled 分类

#### Changelog 1.2.8-mcp2 - 29-12-2026
- feat(tailscale): 内置系统级 Tailscale（官方 tailscaled 1.106.6，默认关闭，tailscale_enable 开启），独立 tun 与 Box TUN/TPROXY 共存，解决 VPN 共存问题；auth key 存 tailscale.authkey（600），状态升级保留
- feat(tailscale): tailnet 网段/MagicDNS 流量绕过透明代理捕获，tailscaled 自身流量按 fwmark 豁免，Android ip rule 修正（fix-rules），*.ts.net 经核心 DNS 策略走 MagicDNS
- feat(mcp): 新增 get_tailscale_status（只读）与 restart_tailscale（需 mcp_allow_write）工具，工具总数 17

#### Changelog 1.2.8-mcp1 - 28-12-2026
- feat(mcp): 新增 MCP Server（默认关闭，mcp_enable 开启），供 AI 客户端经 Tailscale 远程诊断与维护；写操作需 mcp_allow_write 单独开启
- feat(mcp): 启用 MCP 时默认收口 mihomo/sing-box controller 到 127.0.0.1 并设置 secret（mcp_lockdown_controller）

#### Changelog 1.2.8 - 13-06-2026
- fix(log): 统一脚本日志输出 (dfa2661)
- fix(net): 修复 TUN 模式下黑白名单与 fake-ip 连接异常 (ec78ef8)
- fix(net): 移除 net.inotify 并发锁，优化日志输出与防回环规则更新 (461f767)
- 提交上一版缺失的 box.tool 修改 (f98a590)
- feat: 优化网络规则刷新 (9f615f4)
- refactor: 重构代理规则与内核配置覆写，新增性能模式与其余模式 CNIP 兼容 (ea408a1)

#### Changelog 1.2.7 - 04-04-2026
- 重构网络与 iptables 规则框架，增强 TProxy/IPv6 与网络匹配稳定性
- 新增 CNIP（ipset）分流能力，并提供 upcnip 更新命令
- 安装恢复流程补充 gid.list.cfg

#### Changelog 1.2.6 - 06-11-2025
- 优化 WebUI 不再是固定 dashboard 目录
- 为模块安装新增删除更新残留选项，新增超时自动选择
- 为更新订阅新增自动修改 mihomo 的 proxy-providers 配置内容

#### Changelog 1.2.5 - 02-10-2025
- 优化安装脚本优化 service 的 singbox 部分内容
- 增加 GitHub Token 密钥填写
- 精简优化默认 mihomo 配置

#### Changelog 1.2.4 - 23-08-2025
- 优化与重构

# Changelog

