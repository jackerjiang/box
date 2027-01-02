#!/system/bin/sh

(
  until [ "$(getprop init.svc.bootanim)" = "stopped" ]; do
    sleep 10
  done

  if [ -f "/data/adb/mihomo/scripts/start.sh" ]; then
    chmod 755 /data/adb/mihomo/scripts/*
    /data/adb/mihomo/scripts/start.sh
  else
    echo "未找到文件 '/data/adb/mihomo/scripts/start.sh'"
  fi
)&
