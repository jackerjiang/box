#!/system/bin/sh

# 变量定义
mihomo_dir="/data/adb/mihomo"
mihomo_run="${mihomo_dir}/run"
mihomo_pid="${mihomo_run}/mihomo.pid"

run_as_su() {
    su -c "$1"
}

stop_service() {
    echo "服务正在关闭..."
    run_as_su "${mihomo_dir}/scripts/mihomo.iptables disable"
    run_as_su "${mihomo_dir}/scripts/mihomo.service stop"
}

start_service() {
    echo "服务正在启动，请稍候..."
    run_as_su "${mihomo_dir}/scripts/mihomo.service start"
    run_as_su "${mihomo_dir}/scripts/mihomo.iptables enable"
}

if [ -f "${mihomo_pid}" ]; then
    PID=$(cat "${mihomo_pid}")
    if [ -e "/proc/${PID}" ]; then
        stop_service
    else
        start_service
    fi
else
    start_service
fi