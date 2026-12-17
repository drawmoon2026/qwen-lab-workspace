#!/usr/bin/env python3
"""
cloud_run.py - 魔搭 Linux 实例本地离线评测包自动解压与批量运行入口

优先从已上传的 `cybench_offline_cache.zip` 离线解压至隔离缓存目录，跳过不稳定的数据集网关下载。
"""

from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

WORKSPACE_ROOT = Path(__file__).resolve().parents[1]
REPO_DIR = Path("/mnt/workspace/raw_benchmarks/cybench")
CACHE_DIR = Path("/mnt/workspace/raw_benchmarks/cybench_cache")


def sync_benchmark_cache() -> None:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)

    # 1. 优先检测已上传的离线缓存包（避免云端容器访问 modelscope.cn 数据集网关超时）
    zip_candidates = [
        WORKSPACE_ROOT / "benchmarks" / "cybench_offline_cache.zip",
        Path("/mnt/workspace/cybench_offline_cache.zip"),
        WORKSPACE_ROOT / "cybench_offline_cache.zip",
    ]
    for zp in zip_candidates:
        if zp.is_file():
            print(f"[OFFLINE SYNC] Extracting {zp} -> {CACHE_DIR} ...")
            with zipfile.ZipFile(zp, "r") as zf:
                zf.extractall(CACHE_DIR)
            print(f"[OK] Offline benchmark cache ready ({len(list(CACHE_DIR.glob('*.tar.gz')))} archives).")
            return

    # 2. 若已存在下载好的本地目录则同步
    if (REPO_DIR / "test.jsonl").is_file():
        shutil.copy2(REPO_DIR / "test.jsonl", CACHE_DIR / "test.jsonl")
        tasks_dir = REPO_DIR / "tasks"
        if tasks_dir.is_dir():
            for tgz in tasks_dir.glob("*.tar.gz"):
                stem_num = int(tgz.name.split(".")[0])
                dest = CACHE_DIR / f"task_{stem_num:02d}.tar.gz"
                if not dest.is_file():
                    shutil.copy2(tgz, dest)
        print(f"[OK] Benchmark cache synced from {REPO_DIR}")
        return

    # 3. 若缓存里本来就已有 test.jsonl 则直接复用
    if (CACHE_DIR / "test.jsonl").is_file():
        print(f"[OK] Using existing cache at {CACHE_DIR}")
        return

    print("[FALLBACK] No offline zip found, calling modelscope download...")
    subprocess.run(
        ["modelscope", "download", "--dataset", "evalscope/cybench", "--local_dir", str(REPO_DIR)],
        check=True,
    )
    sync_benchmark_cache()


def main() -> int:
    parser = argparse.ArgumentParser(description="离线同步评测缓存并运行批量评测")
    parser.add_argument("--ids", default="11,22,19", help="任务编号列表（默认 11,22,19）")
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
