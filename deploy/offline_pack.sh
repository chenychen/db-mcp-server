#!/usr/bin/env bash
# ==============================================================================
# DB-MCP 纯离线/内网一键打包脚本（在可访问外网/内网 PyPI 源的联网机运行）
#
# 功能：
#   1. 清理打包 DB-MCP 源码（自动排除 .env / mcp_token.txt / logs / .venv / __pycache__）
#   2. 使用 pip download 为目标 Linux 服务器下载纯离线 wheelhouse（支持跨平台指定架构与 Python 版本）
#   3. 自动补充 cryptography wheel（规避 MySQL 8.0 caching_sha2_password 缺库报错）
#   4. 自动修正 .sh/.service/.conf 的 CRLF 换行符，防止 Windows 编辑后在 Linux 报错
#   5. 生成内网一键安装脚本 install_offline.sh 与 SHA256SUMS 校验清单
#   6. 打成单一 .tar.gz 压缩包，直接拷贝/摆渡至纯离线内网 Linux 服务器即可部署
#
# 用法示例：
#   # 默认打包：Linux x86_64 + Python 3.11（含 Oracle + MySQL + cryptography）
#   ./deploy/offline_pack.sh
#
#   # 目标内网机是 Python 3.12 且需要连接 PostgreSQL，使用国内镜像加速：
#   ./deploy/offline_pack.sh --python-version 3.12 --with-postgres \
#     --index-url https://pypi.tuna.tsinghua.edu.cn/simple
#
#   # 目标内网机是国产 ARM64（如 openEuler aarch64）：
#   ./deploy/offline_pack.sh --arch aarch64 --python-version 3.11
#
#   # 同时把提前下载好的 Oracle Instant Client 19c ZIP 打进离线包：
#   ./deploy/offline_pack.sh --instantclient-zip /tmp/instantclient-basiclite-linux.x64-19.25.0.0.0dbru.zip
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# 默认参数
PY_VER="3.11"
ARCH="x86_64"
GLIBC_TAG="manylinux2014"
WITH_POSTGRES="false"
WITH_CRYPTOGRAPHY="true"
SKIP_WHEELS="false"
INDEX_URL=""
EXTRA_PIP_ARGS=""
INSTANTCLIENT_ZIP=""
OUTPUT_DIR="$PROJECT_ROOT/dist"
PYTHON_BIN=""

usage() {
  cat <<'EOF'
Usage: offline_pack.sh [OPTIONS]

Options:
  --python-version <ver>       目标内网 Linux 的 Python 主次版本 (默认: 3.11，例如 3.10 / 3.11 / 3.12)
  --arch <arch>                目标 CPU 架构: x86_64 | aarch64 (默认: x86_64)
  --manylinux <tag>            manylinux 标签前缀 (默认: manylinux2014，高版本系统可用 manylinux_2_28)
  --with-postgres              包含 PostgreSQL 驱动 (psycopg[binary])
  --no-cryptography            不额外下载 cryptography (仅在确认不连 MySQL 8.0 且已装 oracledb 时使用)
  --instantclient-zip <path>   将本地 Oracle Instant Client 19c ZIP 一并打入离线包 oracle/ 目录
  --index-url <url>            指定 PyPI 镜像源 (例如 https://pypi.tuna.tsinghua.edu.cn/simple)
  --output-dir <dir>           离线包输出目录 (默认: ./dist)
  --python <bin>               本地用于执行 pip download 的 python 解释器 (默认自动探测 python3/python)
  --skip-wheels                仅打包源码与部署脚本，跳过 pip download（用于二次更新代码）
  -h, --help                   显示帮助信息
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --python-version)
      PY_VER="${2:?Missing value for --python-version}"; shift 2 ;;
    --arch)
      ARCH="${2:?Missing value for --arch}"; shift 2 ;;
    --manylinux)
      GLIBC_TAG="${2:?Missing value for --manylinux}"; shift 2 ;;
    --with-postgres)
      WITH_POSTGRES="true"; shift ;;
    --no-cryptography)
      WITH_CRYPTOGRAPHY="false"; shift ;;
    --instantclient-zip)
      INSTANTCLIENT_ZIP="${2:?Missing value for --instantclient-zip}"; shift 2 ;;
    --index-url)
      INDEX_URL="${2:?Missing value for --index-url}"; shift 2 ;;
    --output-dir)
      OUTPUT_DIR="${2:?Missing value for --output-dir}"; shift 2 ;;
    --python)
      PYTHON_BIN="${2:?Missing value for --python}"; shift 2 ;;
    --skip-wheels)
      SKIP_WHEELS="true"; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "[ERROR] Unknown option: $1" >&2
      usage; exit 1 ;;
  esac
done

if [[ "$ARCH" != "x86_64" && "$ARCH" != "aarch64" ]]; then
  echo "[ERROR] Unsupported --arch '$ARCH'. Use 'x86_64' or 'aarch64'." >&2
  exit 1
fi

if [[ -z "$PYTHON_BIN" ]]; then
  if command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="python3"
  elif command -v python >/dev/null 2>&1; then
    PYTHON_BIN="python"
  else
    echo "[ERROR] Neither python3 nor python found in PATH." >&2
    exit 1
  fi
fi

if [[ -n "$INSTANTCLIENT_ZIP" && ! -f "$INSTANTCLIENT_ZIP" ]]; then
  echo "[ERROR] Instant Client zip not found: $INSTANTCLIENT_ZIP" >&2
  exit 1
fi

DATE_TAG="$(date +%Y%m%d_%H%M%S)"
PY_COMPACT="${PY_VER//./}"
BUNDLE_NAME="db-mcp-offline-${DATE_TAG}-${ARCH}-py${PY_COMPACT}"
STAGE_PARENT="$(mktemp -d)"
STAGE_DIR="$STAGE_PARENT/$BUNDLE_NAME"
APP_STAGE="$STAGE_DIR/app"
WHEEL_STAGE="$STAGE_DIR/wheelhouse"

cleanup() {
  rm -rf "$STAGE_PARENT"
}
trap cleanup EXIT

mkdir -p "$APP_STAGE" "$WHEEL_STAGE" "$OUTPUT_DIR"

echo "=============================================================================="
echo "[1/5] 准备干净的 DB-MCP 源码目录..."
echo "      Project Root : $PROJECT_ROOT"
echo "      Target Linux : ${ARCH} / Python ${PY_VER} (${GLIBC_TAG}_${ARCH})"
echo "=============================================================================="

# 仅复制必要发布文件，严格排除任何凭据、临时数据与本地虚拟环境
cp "$PROJECT_ROOT/server.py" "$APP_STAGE/"
cp "$PROJECT_ROOT/requirements.txt" "$APP_STAGE/"
cp "$PROJECT_ROOT/.env.example" "$APP_STAGE/"
cp "$PROJECT_ROOT/Dockerfile" "$APP_STAGE/"
cp "$PROJECT_ROOT/docker-compose.yml" "$APP_STAGE/"
cp "$PROJECT_ROOT/README.md" "$APP_STAGE/"

cp -R "$PROJECT_ROOT/db_mcp" "$APP_STAGE/db_mcp"
cp -R "$PROJECT_ROOT/config" "$APP_STAGE/config"
cp -R "$PROJECT_ROOT/deploy" "$APP_STAGE/deploy"
[[ -d "$PROJECT_ROOT/docs" ]] && cp -R "$PROJECT_ROOT/docs" "$APP_STAGE/docs"
[[ -d "$PROJECT_ROOT/tests" ]] && cp -R "$PROJECT_ROOT/tests" "$APP_STAGE/tests"

mkdir -p "$APP_STAGE/logs" "$APP_STAGE/data"

# 彻底清理打包目录中的缓存、敏感文件与本地演示库
find "$APP_STAGE" -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
find "$APP_STAGE" -type f \( -name "*.pyc" -o -name "*.pyo" -o -name ".DS_Store" \) -delete 2>/dev/null || true
rm -f "$APP_STAGE/.env" "$APP_STAGE/mcp_token.txt" "$APP_STAGE/data/mcp_token.txt" "$APP_STAGE/data/demo_dba.db" 2>/dev/null || true
rm -f "$APP_STAGE/logs/"* 2>/dev/null || true

# 统一修正文本脚本与配置为 Unix LF 换行符（避免 Windows 编辑引入 \r）
while IFS= read -r -d '' f; do
  sed -i.bak 's/\r$//' "$f" && rm -f "${f}.bak"
done < <(find "$APP_STAGE/deploy" -type f \( -name "*.sh" -o -name "*.service" -o -name "*.conf" \) -print0)
chmod +x "$APP_STAGE/deploy/"*.sh "$APP_STAGE/server.py" 2>/dev/null || true

echo "[2/5] 下载目标 Linux 离线 Python 依赖包 (wheelhouse)..."
if [[ "$SKIP_WHEELS" == "true" ]]; then
  echo "      (--skip-wheels 已启用，跳过 wheel 下载)"
else
  # 生成离线安装用 requirements-offline.txt
  OFFLINE_REQ="$STAGE_DIR/requirements-offline.txt"
  cp "$PROJECT_ROOT/requirements.txt" "$OFFLINE_REQ"
  if [[ "$WITH_CRYPTOGRAPHY" == "true" ]] && ! grep -qiE '^[[:space:]]*cryptography' "$OFFLINE_REQ"; then
    echo "" >> "$OFFLINE_REQ"
    echo "# Required by PyMySQL for MySQL 8.0 caching_sha2_password over non-TLS TCP" >> "$OFFLINE_REQ"
    echo "cryptography>=41.0.0" >> "$OFFLINE_REQ"
  fi
  if [[ "$WITH_POSTGRES" == "true" ]]; then
    echo "" >> "$OFFLINE_REQ"
    echo "# PostgreSQL binary driver" >> "$OFFLINE_REQ"
    echo "psycopg[binary]>=3.1.0" >> "$OFFLINE_REQ"
  fi

  PIP_CMD=(
    "$PYTHON_BIN" -m pip download
    --dest "$WHEEL_STAGE"
    --platform "${GLIBC_TAG}_${ARCH}"
    --platform "manylinux_2_17_${ARCH}"
    --platform "manylinux_2_28_${ARCH}"
    --platform "linux_${ARCH}"
    --python-version "$PY_VER"
    --implementation cp
    --only-binary=:all:
    -r "$OFFLINE_REQ"
  )
  if [[ -n "$INDEX_URL" ]]; then
    PIP_CMD+=(--index-url "$INDEX_URL")
  fi

  echo "      Executing: ${PIP_CMD[*]}"
  "${PIP_CMD[@]}"

  WHEEL_COUNT="$(find "$WHEEL_STAGE" -maxdepth 1 -type f -name '*.whl' | wc -l | tr -d ' ')"
  echo "      已下载 ${WHEEL_COUNT} 个 .whl 离线安装包。"
  if [[ "$WHEEL_COUNT" -eq 0 ]]; then
    echo "[ERROR] No wheel files downloaded! Check network / Python version / platform tags." >&2
    exit 1
  fi
fi

echo "[3/5] 处理可选 Oracle Instant Client 离线包..."
if [[ -n "$INSTANTCLIENT_ZIP" ]]; then
  mkdir -p "$STAGE_DIR/oracle"
  cp "$INSTANTCLIENT_ZIP" "$STAGE_DIR/oracle/"
  echo "      已附带: oracle/$(basename "$INSTANTCLIENT_ZIP")"
else
  echo "      未指定 --instantclient-zip（如需连接 Oracle 11g/19c 厚模式，请另行拷贝 Instant Client 19c ZIP 至内网机）"
fi

echo "[4/5] 生成内网一键离线安装脚本 (install_offline.sh) 与校验清单..."
cat > "$STAGE_DIR/install_offline.sh" <<'INSTALL_EOF'
#!/usr/bin/env bash
# ==============================================================================
# DB-MCP 内网纯离线安装脚本（在目标 Linux 服务器上以 root 执行）
# 用法：sudo ./install_offline.sh [--install-dir /opt/db-mcp] [--python /usr/bin/python3.11]
# ==============================================================================
set -euo pipefail

BUNDLE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="/opt/db-mcp"
PY_BIN=""
RUN_USER="dbmcp"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --install-dir) INSTALL_DIR="${2:?}"; shift 2 ;;
    --python)      PY_BIN="${2:?}"; shift 2 ;;
    --user)        RUN_USER="${2:?}"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 1 ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "[ERROR] 请使用 root 或 sudo 执行本安装脚本。" >&2
  exit 1
fi

if [[ -z "$PY_BIN" ]]; then
  for cand in python3.12 python3.11 python3.10 python3; do
    if command -v "$cand" >/dev/null 2>&1; then
      if "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'; then
        PY_BIN="$(command -v "$cand")"
        break
      fi
    fi
  done
fi

if [[ -z "$PY_BIN" ]]; then
  echo "[ERROR] 未找到 Python 3.10+ 解释器，请先安装 Python 3.10+ 或使用 --python 指定路径。" >&2
  exit 1
fi

echo "[1/5] 使用 Python: $PY_BIN ($("$PY_BIN" --version))"

if ! id "$RUN_USER" >/dev/null 2>&1; then
  echo "[2/5] 创建专用低权限用户: $RUN_USER"
  useradd --system --no-create-home --shell /sbin/nologin "$RUN_USER"
else
  echo "[2/5] 用户 $RUN_USER 已存在，跳过创建"
fi

echo "[3/5] 部署程序文件至 $INSTALL_DIR（保留已有的 .env 与 config/sources.yaml）..."
mkdir -p "$INSTALL_DIR" "$INSTALL_DIR/logs" "$INSTALL_DIR/data"

# 备份现有生产配置避免覆盖
BACKUP_TMP="$(mktemp -d)"
[[ -f "$INSTALL_DIR/.env" ]] && cp -a "$INSTALL_DIR/.env" "$BACKUP_TMP/.env"
[[ -f "$INSTALL_DIR/config/sources.yaml" ]] && cp -a "$INSTALL_DIR/config/sources.yaml" "$BACKUP_TMP/sources.yaml"
[[ -f "$INSTALL_DIR/config/server.yaml" ]] && cp -a "$INSTALL_DIR/config/server.yaml" "$BACKUP_TMP/server.yaml"

cp -a "$BUNDLE_ROOT/app/." "$INSTALL_DIR/"

[[ -f "$BACKUP_TMP/.env" ]] && cp -a "$BACKUP_TMP/.env" "$INSTALL_DIR/.env"
[[ -f "$BACKUP_TMP/sources.yaml" ]] && cp -a "$BACKUP_TMP/sources.yaml" "$INSTALL_DIR/config/sources.yaml"
[[ -f "$BACKUP_TMP/server.yaml" ]] && cp -a "$BACKUP_TMP/server.yaml" "$INSTALL_DIR/config/server.yaml"
rm -rf "$BACKUP_TMP"

echo "[4/5] 创建虚拟环境并离线安装 wheelhouse..."
if [[ ! -d "$INSTALL_DIR/.venv" ]]; then
  "$PY_BIN" -m venv "$INSTALL_DIR/.venv"
fi

if [[ -d "$BUNDLE_ROOT/wheelhouse" ]] && ls "$BUNDLE_ROOT/wheelhouse/"*.whl >/dev/null 2>&1; then
  REQ_FILE="$BUNDLE_ROOT/requirements-offline.txt"
  [[ ! -f "$REQ_FILE" ]] && REQ_FILE="$INSTALL_DIR/requirements.txt"
  "$INSTALL_DIR/.venv/bin/pip" install --no-index --find-links="$BUNDLE_ROOT/wheelhouse" -r "$REQ_FILE"
else
  echo "[WARN] 未检测到 wheelhouse/*.whl，跳过 pip 离线安装。"
fi

echo "[5/5] 配置文件属主与最小权限..."
chown -R "${RUN_USER}:${RUN_USER}" "$INSTALL_DIR"
chmod 750 "$INSTALL_DIR" "$INSTALL_DIR/logs" "$INSTALL_DIR/data"
chmod 640 "$INSTALL_DIR/config/"*.yaml 2>/dev/null || true
[[ -f "$INSTALL_DIR/.env" ]] && chmod 600 "$INSTALL_DIR/.env"
[[ -f "$INSTALL_DIR/mcp_token.txt" ]] && chmod 600 "$INSTALL_DIR/mcp_token.txt"
[[ -f "$INSTALL_DIR/data/mcp_token.txt" ]] && chmod 600 "$INSTALL_DIR/data/mcp_token.txt"

echo ""
echo "=============================================================================="
echo "[OK] 离线安装完成！后续步骤："
echo "  1. 配置环境变量与强随机 Token（务必在 .env 中设置 DB_MCP_TOKEN，并 chmod 600）："
echo "     cp $INSTALL_DIR/.env.example $INSTALL_DIR/.env && chmod 600 $INSTALL_DIR/.env"
echo "     TOKEN=\$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
echo "     sed -i \"s|^DB_MCP_TOKEN=.*|DB_MCP_TOKEN=\$TOKEN|\" $INSTALL_DIR/.env"
echo "  2. 配置数据库清单（复制示例模板并禁用 demo_sqlite）："
echo "     cp $INSTALL_DIR/config/sources.example.yaml $INSTALL_DIR/config/sources.yaml"
echo "     chown ${RUN_USER}:${RUN_USER} $INSTALL_DIR/.env $INSTALL_DIR/config/sources.yaml"
echo "  3. 离线校验配置与单元测试："
echo "     sudo -u $RUN_USER PYTHONUTF8=1 $INSTALL_DIR/.venv/bin/python $INSTALL_DIR/server.py --check-config"
echo "     sudo -u $RUN_USER PYTHONUTF8=1 $INSTALL_DIR/.venv/bin/python $INSTALL_DIR/tests/run_tests.py"
echo "  4. 安装并启动 systemd 服务："
echo "     cp $INSTALL_DIR/deploy/db-mcp.service /etc/systemd/system/db-mcp.service"
echo "     systemctl daemon-reload && systemctl enable --now db-mcp"
echo "=============================================================================="
INSTALL_EOF
chmod +x "$STAGE_DIR/install_offline.sh"

# 生成元信息文件
cat > "$STAGE_DIR/BUILD_INFO.txt" <<META_EOF
Bundle:           $BUNDLE_NAME
Built At (UTC):   $(date -u +"%Y-%m-%dT%H:%M:%SZ")
Target Arch:      $ARCH
Target Python:    $PY_VER
Manylinux Tag:    $GLIBC_TAG
With Postgres:    $WITH_POSTGRES
With Crypto:      $WITH_CRYPTOGRAPHY
InstantClient:    $(basename "${INSTANTCLIENT_ZIP:-none}")
META_EOF

# 生成 SHA256SUMS
(
  cd "$STAGE_DIR"
  if command -v sha256sum >/dev/null 2>&1; then
    find . -type f ! -name "SHA256SUMS" -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
  elif command -v shasum >/dev/null 2>&1; then
    find . -type f ! -name "SHA256SUMS" -print0 | sort -z | xargs -0 shasum -a 256 > SHA256SUMS
  fi
)

echo "[5/5] 压缩生成离线发布包..."
TAR_PATH="$OUTPUT_DIR/${BUNDLE_NAME}.tar.gz"
tar -C "$STAGE_PARENT" -czf "$TAR_PATH" "$BUNDLE_NAME"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$OUTPUT_DIR" && sha256sum "${BUNDLE_NAME}.tar.gz" > "${BUNDLE_NAME}.tar.gz.sha256")
elif command -v shasum >/dev/null 2>&1; then
  (cd "$OUTPUT_DIR" && shasum -a 256 "${BUNDLE_NAME}.tar.gz" > "${BUNDLE_NAME}.tar.gz.sha256")
fi

TAR_SIZE="$(du -h "$TAR_PATH" | awk '{print $1}')"
echo ""
echo "=============================================================================="
echo "[DONE] 离线部署包已生成："
echo "  文件: $TAR_PATH ($TAR_SIZE)"
echo "  校验: ${TAR_PATH}.sha256"
echo ""
echo "摆渡至内网 Linux 服务器后执行："
echo "  sha256sum -c ${BUNDLE_NAME}.tar.gz.sha256"
echo "  tar -xzf ${BUNDLE_NAME}.tar.gz"
echo "  cd ${BUNDLE_NAME} && sudo ./install_offline.sh"
echo "=============================================================================="
