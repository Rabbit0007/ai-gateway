#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PORTABLE_DIR="${ROOT_DIR}/dist/bluegate-portable"

rm -rf "${PORTABLE_DIR}" "${ROOT_DIR}/dist/bluegate-portable.tar.gz" "${ROOT_DIR}/dist/bluegate-portable.zip"
mkdir -p "${PORTABLE_DIR}/bin" "${PORTABLE_DIR}/deploy" "${PORTABLE_DIR}/src"

cd "${ROOT_DIR}"

echo "[1/6] 编译 Linux x86_64..."
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "${PORTABLE_DIR}/bin/bluegate-linux-amd64" ./cmd/bluegate

echo "[2/6] 编译 Linux ARM64..."
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o "${PORTABLE_DIR}/bin/bluegate-linux-arm64" ./cmd/bluegate

echo "[3/6] 编译 macOS Apple Silicon (ARM64)..."
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o "${PORTABLE_DIR}/bin/bluegate-darwin-arm64" ./cmd/bluegate

echo "[4/6] 编译 macOS Intel (x86_64)..."
CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "${PORTABLE_DIR}/bin/bluegate-darwin-amd64" ./cmd/bluegate

echo "[5/6] 编译 Windows x64 (.exe)..."
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "${PORTABLE_DIR}/bin/bluegate-windows-amd64.exe" ./cmd/bluegate

echo "[6/6] 生成跨机器一键启动脚本、部署套件与干净源码..."
cat > "${PORTABLE_DIR}/start.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

OS="$(uname -s)"
ARCH="$(uname -m)"
BIN=""

if [[ "$OS" == "Linux" ]]; then
  if [[ "$ARCH" == "aarch64" || "$ARCH" == "arm64" ]]; then
    BIN="./bin/bluegate-linux-arm64"
  else
    BIN="./bin/bluegate-linux-amd64"
  fi
elif [[ "$OS" == "Darwin" ]]; then
  if [[ "$ARCH" == "arm64" ]]; then
    BIN="./bin/bluegate-darwin-arm64"
  else
    BIN="./bin/bluegate-darwin-amd64"
  fi
else
  echo "不支持的 Unix 系统: $OS (Windows 请双击运行 start-windows.bat)"
  exit 1
fi

chmod +x "$BIN"
# macOS 复制到新机器时自动清除隔离属性，免去系统弹窗拦截
if [[ "$OS" == "Darwin" ]] && command -v xattr >/dev/null 2>&1; then
  xattr -cr "$BIN" 2>/dev/null || true
fi

echo "========================================================"
echo " 正在启动 BlueGate ($OS / $ARCH)"
echo " 可视化控制台: http://127.0.0.1:9090"
echo " 防护网关入口: http://127.0.0.1:8080"
echo " (如需保护本机指定业务端口，可传参: ./start.sh --upstream http://127.0.0.1:3000)"
echo "========================================================"
exec "$BIN" "$@"
EOF
chmod +x "${PORTABLE_DIR}/start.sh"

cat > "${PORTABLE_DIR}/start-windows.bat" <<'EOF'
@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ========================================================
echo  正在启动 BlueGate (Windows x64)
echo  可视化安全运营控制台: http://127.0.0.1:9090
echo  透传防护网关入口:     http://127.0.0.1:8080
echo ========================================================
start "" "http://127.0.0.1:9090"
.\bin\bluegate-windows-amd64.exe %*
pause
EOF

cp -R "${ROOT_DIR}/deploy/"* "${PORTABLE_DIR}/deploy/"
cp "${ROOT_DIR}/README.md" "${PORTABLE_DIR}/README.md"
cp "${ROOT_DIR}/go.mod" "${PORTABLE_DIR}/src/go.mod"
cp "${ROOT_DIR}/README.md" "${PORTABLE_DIR}/src/README.md"
cp "${ROOT_DIR}/.gitignore" "${PORTABLE_DIR}/src/.gitignore"
cp -R "${ROOT_DIR}/cmd" "${PORTABLE_DIR}/src/cmd"
cp -R "${ROOT_DIR}/internal" "${PORTABLE_DIR}/src/internal"
cp -R "${ROOT_DIR}/deploy" "${PORTABLE_DIR}/src/deploy"

# 同时同步一份 Linux 二进制到 deploy/systemd 同级方便直接跑 install.sh
cp "${PORTABLE_DIR}/bin/bluegate-linux-amd64" "${PORTABLE_DIR}/deploy/bluegate-linux-amd64"
cp "${PORTABLE_DIR}/bin/bluegate-linux-arm64" "${PORTABLE_DIR}/deploy/bluegate-linux-arm64"

tar -C "${ROOT_DIR}/dist" -czf "${ROOT_DIR}/dist/bluegate-portable.tar.gz" bluegate-portable
(cd "${ROOT_DIR}/dist" && zip -rq "bluegate-portable.zip" bluegate-portable)

echo "打包完成！"
ls -lh "${ROOT_DIR}/dist/bluegate-portable.zip" "${ROOT_DIR}/dist/bluegate-portable.tar.gz"
