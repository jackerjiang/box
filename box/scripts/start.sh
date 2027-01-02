#!/system/bin/sh

scripts_dir="${0%/*}"
file_settings="/data/adb/box/settings.ini"
moddir="/data/adb/modules/box_for_root"

if [ -f "$file_settings" ]; then
    . "$file_settings"
fi

# busybox Magisk/KSU/Apatch
busybox="/data/adb/magisk/busybox"
[ -f "/data/adb/ksu/bin/busybox" ] && busybox="/data/adb/ksu/bin/busybox"
[ -f "/data/adb/ap/bin/busybox" ] && busybox="/data/adb/ap/bin/busybox"

wait_for_data_ready() {
  while [ ! -f "/data/system/packages.xml" ] ; do
    sleep 1
  done
}

refresh_box() {
  if [ -f "/data/adb/box/run/box.pid" ]; then
    BOX_LOCK_TOKEN="${BOX_LOCK_TOKEN:-}" "${scripts_dir}/box.service" stop > "/dev/null" 2>&1
    BOX_LOCK_TOKEN="${BOX_LOCK_TOKEN:-}" "${scripts_dir}/box.iptables" disable > "/dev/null" 2>&1
  fi
}

start_service() {
  if [ -f "$file_settings" ]; then
    . "$file_settings"
  fi
  
  if [ "$boot_auto_start" = "false" ]; then
    log Info "开机自启已禁用，跳过启动核心服务。"
    return 0
  fi
  
  if [ ! -f "${moddir}/disable" ]; then
    BOX_LOCK_TOKEN="${BOX_LOCK_TOKEN:-}" "${scripts_dir}/box.service" start > "/dev/null" 2>&1
  fi
}

enable_iptables() {
  # pid 文件+cmdline 校验（settings.ini 的 box_any_core_alive），
  # 不按进程名猜；settings 未加载时回退 pid 文件存在性由门控兜底
  if box_any_core_alive 2>/dev/null; then
    BOX_LOCK_TOKEN="${BOX_LOCK_TOKEN:-}" "${scripts_dir}/box.iptables" enable > "/dev/null" 2>&1
  fi
}

net_inotifyd() {
  while [ ! -f /data/misc/net/rt_tables ] ; do
    sleep 1
  done

  net_dir="/data/misc/net"
  # Use inotifyd to monitor write events in the /data/misc/net directory for network changes, perhaps we have a better choice of files to monitor (the /proc filesystem is unsupported) and cyclic polling is a bad solution
  inotifyd "${scripts_dir}/net.inotify" "${net_dir}" > "/dev/null" 2>&1 &
}

start_inotifyd() {
  # cmdline 含本模块 inotify 脚本的才是旧实例
  for PID in $(box_find_pids "box.inotify" "net.inotify" 2>/dev/null); do
    kill -9 "$PID" 2>/dev/null
  done
  inotifyd "${scripts_dir}/box.inotify" "${moddir}" > "/dev/null" 2>&1 &
  net_inotifyd
}

mkdir -p /data/adb/box/run/ /data/adb/box/run/state/ >/dev/null 2>&1 || true
# settings.ini 含明文 token，存量安装开机收紧 0600（mcp33）
chmod 600 /data/adb/box/settings.ini 2>/dev/null
# 开机清理残留全局锁（mcp36）：重启后锁目录还在会让 stop/start
# 连环等待释放、服务起不来；此时无合法持有者，直接删。
box_lock_cleanup_boot 2>/dev/null || rm -rf /data/adb/box/run/box.lock 2>/dev/null
# Tailscale 独立于核心启停（同 MCP）：先于 MCP 启动，保证 MCP 经 tailnet 可达。
# 受 settings.ini 的 tailscale_enable 控制，默认关闭。
if [ -x "${moddir}/tailscale/box.tailscale" ]; then
  "${moddir}/tailscale/box.tailscale" start > "/dev/null" 2>&1
fi
# MCP 独立于核心启停：manual 模式、boot_auto_start=false、模块 disable 时仍启动，
# 以便远程诊断与恢复。受 settings.ini 的 mcp_enable 控制，默认关闭。
if [ -x "${moddir}/mcp/box.mcp" ]; then
  "${moddir}/mcp/box.mcp" start > "/dev/null" 2>&1
fi
if [ -f "/data/adb/box/manual" ]; then
  if [ -f "/data/adb/box/run/box.pid" ]; then
      rm /data/adb/box/run/box.pid
  fi
  net_inotifyd
  exit 1
fi

if [ -f "$file_settings" ] && [ -r "$file_settings" ] && [ -s "$file_settings" ]; then
  wait_for_data_ready
  refresh_box
  start_service
  enable_iptables
fi

start_inotifyd
