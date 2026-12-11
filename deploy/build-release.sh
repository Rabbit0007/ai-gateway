#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist/bluegate-release"

rm -rf "${DIST_DIR}"
mkdir -p "${DIST_DIR}"

echo "[1/3] 交叉编译 Linux x86_64 静态生产二进制..."
cd "${ROOT_DIR}"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "${DIST_DIR}/bluegate-linux-amd64" ./cmd/bluegate

echo "[2/3] 交叉编译 Linux ARM64 静态生产二进制..."
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o "${DIST_DIR}/bluegate-linux-arm64" ./cmd/bluegate

echo "[3/3] 打包全环境生产部署配置套件..."
cp -R "${ROOT_DIR}/deploy/"* "${DIST_DIR}/"
chmod +x "${DIST_DIR}/systemd/install.sh" "${DIST_DIR}/build-release.sh"

tar -C "${ROOT_DIR}/dist" -czf "${ROOT_DIR}/dist/bluegate-release.tar.gz" bluegate-release
echo "构建完成！可直接上传至任意生产服务器的发布包："
ls -lh "${ROOT_DIR}/dist/bluegate-release.tar.gz" "${DIST_DIR}/bluegate-linux-"*
