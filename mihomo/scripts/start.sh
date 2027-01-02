#!/system/bin/sh

scripts_dir="${0%/*}"
file_settings="/data/adb/mihomo/settings.ini"
moddir="/data/adb/modules/mihomo_for_root"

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

refresh_mihomo() {
  if [ -f "/data/adb/mihomo/run/mihomo.pid" ]; then
    "${scripts_dir}/mihomo.service" stop > "/dev/null" 2>&1
    "${scripts_dir}/mihomo.iptables" disable > "/dev/null" 2>&1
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

  if [ "${bin_name:-}" != "mihomo" ]; then
    log Error "bin_name=\"${bin_name:-}\" 已移除/不支持（sing-box/xray/v2fly/hysteria 已移除）：本版本只支持 mihomo，请将 settings.ini 的 bin_name 改回 \"mihomo\" 后再启动（未自动修改配置）。"
    return 1
  fi
  
  if [ ! -f "${moddir}/disable" ]; then
    "${scripts_dir}/mihomo.service" start > "/dev/null" 2>&1
  fi
}

enable_iptables() {
  PID=$($busybox pidof "mihomo")

  if [ -n "$PID" ]; then
    "${scripts_dir}/mihomo.iptables" enable > "/dev/null" 2>&1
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
  PIDs=($($busybox pidof inotifyd))
  for PID in "${PIDs[@]}"; do
    if grep -q -e "mihomo.inotify" -e "net.inotify" "/proc/$PID/cmdline"; then
      kill -9 "$PID"
    fi
    # if grep -q "mihomo.inotify" "/proc/$PID/cmdline"; then
      # kill -9 "$PID"
    # fi
  done
  inotifyd "${scripts_dir}/mihomo.inotify" "${moddir}" > "/dev/null" 2>&1 &
  net_inotifyd
}

mkdir -p /data/adb/mihomo/run/ /data/adb/mihomo/run/state/ >/dev/null 2>&1 || true
# Tailscale 独立于核心启停（同 MCP）：先于 MCP 启动，保证 MCP 经 tailnet 可达。
# 受 settings.ini 的 tailscale_enable 控制，默认关闭。
if [ -x "${moddir}/tailscale/mihomo.tailscale" ]; then
  "${moddir}/tailscale/mihomo.tailscale" start > "/dev/null" 2>&1
fi
# MCP 独立于核心启停：manual 模式、boot_auto_start=false、模块 disable 时仍启动，
# 以便远程诊断与恢复。受 settings.ini 的 mcp_enable 控制，默认关闭。
if [ -x "${moddir}/mcp/mihomo.mcp" ]; then
  "${moddir}/mcp/mihomo.mcp" start > "/dev/null" 2>&1
fi
if [ -f "/data/adb/mihomo/manual" ]; then
  if [ -f "/data/adb/mihomo/run/mihomo.pid" ]; then
      rm /data/adb/mihomo/run/mihomo.pid
  fi
  net_inotifyd
  exit 1
fi

if [ -f "$file_settings" ] && [ -r "$file_settings" ] && [ -s "$file_settings" ]; then
  wait_for_data_ready
  refresh_mihomo
  start_service
  enable_iptables
fi

start_inotifyd
