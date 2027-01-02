#!/bin/sh
set -e

# 构建脚本：自动打包 Mihomo 模块为 zip 文件
VERSION=$(grep '^version=' module.prop | cut -d= -f2 | tr -d '\r')

# MCP 二进制由 CI 或本地交叉编译生成，不提交进仓库。
# 缺失时直接报错，避免打出没有 MCP 却不自知的包；SKIP_MCP=1 可显式跳过。
if [ ! -f mcp/mihomo-mcp ]; then
  if [ "${SKIP_MCP}" = "1" ]; then
    echo "警告: SKIP_MCP=1，跳过 MCP 二进制检查，打出的包不含 MCP 服务。" >&2
  else
    echo "错误: 未找到 mcp/mihomo-mcp。请先交叉编译:" >&2
    echo "  (cd mcp-src && GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags=\"-s -w -X main.mcpVersion=$VERSION -X main.buildCommit=$(git rev-parse --short HEAD 2>/dev/null || echo dev)\" -o ../mcp/mihomo-mcp .)" >&2
    echo "或设置 SKIP_MCP=1 打不含 MCP 的包。" >&2
    exit 1
  fi
fi

# mihomo-mcp 的版本在构建时由 -ldflags -X main.mcpVersion 注入（取 module.prop
# 的 version），/healthz 与 MCP serverInfo 据此报告。若二进制里没有当前
# VERSION 字符串，说明它是旧版本构建的（曾出现 mcp2 包内 healthz 报
# 1.2.8-mcp1），直接报错要求重编，避免版本对不上。
if [ -f mcp/mihomo-mcp ] && ! grep -a -F -q "$VERSION" mcp/mihomo-mcp; then
  echo "错误: mcp/mihomo-mcp 内未找到版本 $VERSION，疑似旧版本构建。请重编:" >&2
  echo "  (cd mcp-src && GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags=\"-s -w -X main.mcpVersion=$VERSION -X main.buildCommit=$(git rev-parse --short HEAD 2>/dev/null || echo dev)\" -o ../mcp/mihomo-mcp .)" >&2
  exit 1
fi

# Tailscale 二进制为官方静态包（定版见下），不提交进仓库，CI 下载校验后放入
# tailscale/。本地打包需先自行下载解压（见 docs/tailscale.md 的构建说明）。
# 定版: tailscale 1.106.6 arm64
# SHA-256: 76acc25127c51ea02241030e996e986144d8b9e1097140bba84bd37853ed0c28
# (https://pkgs.tailscale.com/stable/tailscale_1.106.6_arm64.tgz)
if [ ! -f tailscale/tailscaled ] || [ ! -f tailscale/tailscale ]; then
  if [ "${SKIP_TAILSCALE}" = "1" ]; then
    echo "警告: SKIP_TAILSCALE=1，跳过 Tailscale 二进制检查，打出的包不含 Tailscale 服务。" >&2
  else
    echo "错误: 未找到 tailscale/tailscaled 或 tailscale/tailscale。请先下载官方静态包:" >&2
    echo "  curl -LO https://pkgs.tailscale.com/stable/tailscale_1.106.6_arm64.tgz" >&2
    echo "  echo '76acc25127c51ea02241030e996e986144d8b9e1097140bba84bd37853ed0c28  tailscale_1.106.6_arm64.tgz' | sha256sum -c" >&2
    echo "  tar xzf tailscale_1.106.6_arm64.tgz && cp tailscale_1.106.6_arm64/tailscale tailscale_1.106.6_arm64/tailscaled tailscale/" >&2
    echo "或设置 SKIP_TAILSCALE=1 打不含 Tailscale 的包。" >&2
    exit 1
  fi
fi

zip -r -o -X -ll mihomo-for-root-${VERSION}.zip ./ \
  -x '.git/*' -x 'CHANGELOG.md' -x 'update.json' -x 'build.sh' \
  -x '.github/*' -x 'mcp-src/*' -x '*.zip' -x '.gitignore'
echo "已打包 mihomo-for-root-${VERSION}.zip"