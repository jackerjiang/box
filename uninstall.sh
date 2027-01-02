#!/system/bin/sh

box_data_dir="/data/adb/box"

# Stop Tailscale first so tailscaled does not keep its tun/routes.
# box.tailscale stop also removes our pref-5200 goto shadow rule.
# Note: rm_data below wipes /data/adb/box including tailscale-state and
# tailscale.authkey, so reinstalling requires a fresh login.
if [ -x "/data/adb/modules/box_for_root/tailscale/box.tailscale" ]; then
  /data/adb/modules/box_for_root/tailscale/box.tailscale stop >/dev/null 2>&1
fi
if [ -f "${box_data_dir}/run/tailscaled.pid" ]; then
  ts_pid=$(cat "${box_data_dir}/run/tailscaled.pid" 2>/dev/null)
  case "${ts_pid}" in
    ''|*[!0-9]*) ;;
    *) kill "${ts_pid}" 2>/dev/null ;;
  esac
fi

# Stop the MCP server first so no process keeps the port after uninstall.
if [ -x "/data/adb/modules/box_for_root/mcp/box.mcp" ]; then
  /data/adb/modules/box_for_root/mcp/box.mcp stop >/dev/null 2>&1
fi
if [ -f "${box_data_dir}/run/mcp.pid" ]; then
  mcp_pid=$(cat "${box_data_dir}/run/mcp.pid" 2>/dev/null)
  case "${mcp_pid}" in
    ''|*[!0-9]*) ;;
    *) kill "${mcp_pid}" 2>/dev/null ;;
  esac
fi

rm_data() {
  if [ ! -d "${box_data_dir}" ]; then
    exit 1
  else
    rm -rf "${box_data_dir}"
  fi
  
  if [ -f "/data/adb/ksu/service.d/box_service.sh" ]; then
    rm -rf "/data/adb/ksu/service.d/box_service.sh"
  fi

  if [ -f "/data/adb/service.d/box_service.sh" ]; then
    rm -rf "/data/adb/service.d/box_service.sh"
  fi

}

rm_data