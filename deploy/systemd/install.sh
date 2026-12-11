#!/usr/bin/env bash
set -euo pipefail

# BlueGate Linux 生产服务器一键安装脚本 (适用于 CentOS / Ubuntu / Debian / 宝塔宿主机)
ARCH="$(uname -m)"
BIN_SRC="./bluegate-linux-amd64"
if [[ "$ARCH" == "aarch64" || "$ARCH" == "arm64" ]]; then
  BIN_SRC="./bluegate-linux-arm64"
fi

if [[ ! -f "$BIN_SRC" ]]; then
  echo "未找到对应架构二进制: $BIN_SRC (请先在开发机运行 deploy/build-release.sh)"
  exit 1
fi

mkdir -p /opt/bluegate /var/lib/bluegate /etc/bluegate
cp -f "$BIN_SRC" /opt/bluegate/bluegate
chmod +x /opt/bluegate/bluegate

if [[ ! -f /etc/bluegate/bluegate.env ]]; then
  RAND_TOK="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  cat > /etc/bluegate/bluegate.env <<EOF
# BlueGate 生产环境变量配置
BLUEGATE_LISTEN=127.0.0.1:18080
BLUEGATE_ADMIN=127.0.0.1:19090
BLUEGATE_ADMIN_TOKEN=${RAND_TOK}
BLUEGATE_DISPOSITION=block
# 填写本机或内网真实 Web 业务地址
BLUEGATE_UPSTREAM=http://127.0.0.1:3000
# 填写测试/预发环境地址 (严禁填写线上生产库地址！暂无测试服可留空)
BLUEGATE_STAGING=
# 可选：飞书 / 钉钉 / 企微告警机器人 Webhook
BLUEGATE_ALERT_WEBHOOK=
# 可选：DeepSeek / Qwen / OpenAI 兼容接口
OPENAI_BASE_URL=https://api.deepseek.com/v1
OPENAI_API_KEY=
OPENAI_MODEL=deepseek-chat
EOF
  chmod 600 /etc/bluegate/bluegate.env
  echo "已生成默认配置 /etc/bluegate/bluegate.env"
  echo "随机生成的管理控制台令牌 BLUEGATE_ADMIN_TOKEN=${RAND_TOK}"
fi

cp -f ./systemd/bluegate.service /etc/systemd/system/bluegate.service
systemctl daemon-reload
systemctl enable --now bluegate
systemctl status bluegate --no-pager
