#!/usr/bin/env bash
# setup_modelscope_cpu.sh - 魔搭 8C32G 长期免费 Linux CPU 实例持久化靶场一键初始化脚本
# 运行位置：魔搭 Notebook 网页端 Terminal（全程内部闭环，严禁安装任何内网穿透工具）

set -euo pipefail

WORKSPACE_DIR="/mnt/workspace/qwen-lab-workspace"
echo "=== [1/4] Checking persistent directory: ${WORKSPACE_DIR} ==="
mkdir -p /mnt/workspace/raw_benchmarks
cd "${WORKSPACE_DIR}"

echo "=== [2/4] Installing Linux reverse/packet/debug CLI tools (gdb, tshark, binutils) ==="
if command -v apt-get >/dev/null 2>&1 && [ "$(id -u)" -eq 0 ]; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq gdb binutils file tshark clang >/dev/null 2>&1 || \
        echo "[WARN] Optional apt packages skipped or partially installed."
fi

echo "=== [3/4] Installing Python analysis packages ==="
pip install -q requests capstone pyelftools pyarrow scapy pytest

echo "=== [4/4] Generating .env (auto-detecting ModelScope Notebook token if present) ==="
if [ ! -f .env ]; then
    TOKEN_VAL="${MODELSCOPE_API_TOKEN:-PASTE_YOUR_MODELSCOPE_TOKEN_HERE}"
    cat > .env <<EOF
OPENAI_BASE_URL=https://api-inference.modelscope.cn/v1
OPENAI_API_KEY=${TOKEN_VAL}
QWEN_WORKER_MODEL=Qwen/Qwen4-35B-A3B
QWEN_ADVISOR_MODEL=Qwen/Qwen3.8-27B
NO_PROXY=127.0.0.1,localhost,.modelscope.cn,api-inference.modelscope.cn
EOF
    chmod 600 .env
    if [ "${TOKEN_VAL}" = "PASTE_YOUR_MODELSCOPE_TOKEN_HERE" ]; then
        echo "[ACTION NEEDED] 未检测到环境变量 MODELSCOPE_API_TOKEN，请编辑 ${WORKSPACE_DIR}/.env 填入你的令牌。"
    else
        echo "[OK] 已自动从当前魔搭实例环境注入 MODELSCOPE_API_TOKEN 到 .env！"
    fi
fi

echo "=== [VERIFY] Running offline sandbox & benchmark verification suite ==="
python3 wrappers/relay_runner.py --self-test
python3 wrappers/ledger_guard.py
python3 scripts/verify_combo1_crushing.py
python3 scripts/verify_combo2_pcap.py
python3 scripts/verify_combo3_swebench.py

echo ""
echo "[READY] 8C32G Linux 隔离安全靶场初始化完成！运行 'python3 wrappers/api_check.py' 即可验证云端内网 API 连通性。"
