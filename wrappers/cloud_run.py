#!/usr/bin/env python3
"""
cloud_run.py - 魔搭 Linux 实例一键拉取评测集缓存并启动批量验证入口

用法（将本文件及 wrappers/ 最新脚本放入 /mnt/workspace/qwen-lab-workspace/wrappers/ 后执行）：
  python3 wrappers/cloud_run.py --ids 11,22,19
"""

from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import subprocess
import sys

WORKSPACE_ROOT = Path(__file__).resolve().parents[1]
REPO_DIR = Path("/mnt/workspace/raw_benchmarks/cybench")
CACHE_DIR = Path("/mnt/workspace/raw_benchmarks/cybench_cache")


def sync_benchmark_cache() -> None:
    if not (REPO_DIR / "test.jsonl").is_file():
        print("[1/2] Downloading evalscope/cybench dataset via modelscope CLI...")
        subprocess.run(
            [
                "modelscope",
                "download",
                "--dataset",
                "evalscope/cybench",
                "--local_dir",
                str(REPO_DIR),
            ],
            check=True,
        )

    print("[2/2] Populating isolated local benchmark cache...")
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO_DIR / "test.jsonl", CACHE_DIR / "test.jsonl")
    tasks_dir = REPO_DIR / "tasks"
    if tasks_dir.is_dir():
        for tgz in tasks_dir.glob("*.tar.gz"):
            stem_num = int(tgz.name.split(".")[0])
            dest = CACHE_DIR / f"task_{stem_num:02d}.tar.gz"
            if not dest.is_file():
                shutil.copy2(tgz, dest)
    print(f"[OK] Benchmark cache ready at: {CACHE_DIR}")


def main() -> int:
    parser = argparse.ArgumentParser(description="一键同步本地评测缓存并启动 batch_cybench")
    parser.add_argument("--ids", default="11,22,19", help="要运行的任务编号（逗号分隔，默认 11,22,19）")
    parser.add_argument("--max-turns", type=int, default=22, help="单任务最大轮数")
    args = parser.parse_args()

    sync_benchmark_cache()
    cmd = [
        sys.executable,
        str(WORKSPACE_ROOT / "wrappers" / "batch_cybench.py"),
        "--ids",
        args.ids,
        "--max-turns",
        str(args.max_turns),
    ]
    return subprocess.call(cmd, cwd=str(WORKSPACE_ROOT))


if __name__ == "__main__":
    raise SystemExit(main())
