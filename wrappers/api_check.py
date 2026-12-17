#!/usr/bin/env python3
"""
api_check.py - 校验 .env 中的 OpenAI 兼容接口（如魔搭 ModelScope）连通性与 Tool Calling 支持

安全保证：绝不在控制台打印 API Key 明文。
"""

import json
import os
from pathlib import Path
import sys
import requests


def load_dotenv(env_path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    if not env_path.is_file():
        return env
    for raw in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
    if "NO_PROXY" in env:
        os.environ["NO_PROXY"] = env["NO_PROXY"]
        os.environ["no_proxy"] = env["NO_PROXY"]
    return env


def post_json(url: str, key: str, body: dict) -> tuple[int, dict | str]:
    try:
        resp = requests.post(
            url,
            json=body,
            headers={
                "Authorization": f"Bearer {key}",
                "Content-Type": "application/json",
                "User-Agent": "qwen-lab-workspace/1.0",
            },
            timeout=45,
        )
        if resp.status_code == 200:
            return 200, resp.json()
        return resp.status_code, resp.text[:600]
    except Exception as e:
        return 0, repr(e)


def get_json(url: str, key: str) -> tuple[int, dict | str]:
    try:
        resp = requests.get(
            url,
            headers={
                "Authorization": f"Bearer {key}",
                "User-Agent": "qwen-lab-workspace/1.0",
            },
            timeout=30,
        )
        if resp.status_code == 200:
            return 200, resp.json()
        return resp.status_code, resp.text[:600]
    except Exception as e:
        return 0, repr(e)


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    env = load_dotenv(root / ".env")
    base = env.get("OPENAI_BASE_URL", "").rstrip("/")
    key = env.get("OPENAI_API_KEY", "")
    model = env.get("QWEN_WORKER_MODEL", "Qwen/Qwen3-Coder-30B-A3B-Instruct")

    print(f"Base URL     : {base}")
    print(f"Key Loaded   : {bool(key) and key != 'PASTE_YOUR_MODELSCOPE_TOKEN_HERE'} (len={len(key)})")
    print(f"Worker Model : {model}")

    if not base or not key or key == "PASTE_YOUR_MODELSCOPE_TOKEN_HERE":
        print("[ERROR] .env 中的 OPENAI_API_KEY 尚未正确配置。")
        return 1

    test_models = [model, "Qwen/Qwen3.8-Flash-Next", "Qwen/Qwen3.8-27B"]
    seen = []
    for m in test_models:
        if m not in seen:
            seen.append(m)

    for idx, candidate in enumerate(seen):
        for attempt in range(2):
            status, res = post_json(
                f"{base}/chat/completions",
                key,
                {
                    "model": candidate,
                    "messages": [{"role": "user", "content": "Reply with READY only."}],
                    "max_tokens": 24,
                    "temperature": 0.0,
                    "tools": [
                        {
                            "type": "function",
                            "function": {
                                "name": "ping_tool",
                                "description": "No-op ping tool",
                                "parameters": {"type": "object", "properties": {}},
                            },
                        }
                    ],
                },
            )
            if status == 200 and isinstance(res, dict):
                msg = res["choices"][0]["message"]
                tag = "Primary" if idx == 0 else f"Failover-Pool ({candidate})"
                print(
                    f"[OK] {tag} Connected! Content={msg.get('content')!r}, ToolCalls={bool(msg.get('tool_calls'))}"
                )
                print(f"     Usage={res.get('usage')}")
                return 0
            if status == 429:
                import time

                time.sleep(3)
                continue
            break

    print(f"[WARN] Chat request returned status={status}: {res}")
    print("Querying /models to inspect exact Qwen3 Coder model IDs...")
    m_status, m_res = get_json(f"{base}/models", key)
    if m_status == 200 and isinstance(m_res, dict):
        ids = [item.get("id", "") for item in m_res.get("data", [])]
        qwen_coder = [i for i in ids if "qwen" in i.lower() and ("coder" in i.lower() or "30b" in i.lower())]
        print("Matching Qwen Coder / 30B models on server:", qwen_coder[:20])
    else:
        print(f"/models returned status={m_status}: {m_res}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
