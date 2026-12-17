#!/usr/bin/env python3
"""
gdb_mem_dump.py - Linux ELF 动态内存断点/系统调用拦截字符串提取器（输出防洪堤，专克 UPX/魔改加壳）

原理（仅在 Linux + gdb 环境下生效）：
将只读 `target/` 下的 ELF 复制到 `/tmp/_qwen_gdb_target` 赋予执行权限，
使用非交互式 `gdb -batch` 在程序进入第一个系统调用（如 brk/arch_prctl/write/exit_group，此时加壳器已完成内存自解压）时挂起，
调用 `gcore` 转储进程内存镜像并提取匹配关键字（如 `HTB{` / `FLAG` / 可读常量）的字符串摘要（硬限 ≤ 60 行）。
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile


def main() -> int:
    parser = argparse.ArgumentParser(description="使用 GDB 批处理动态拦截系统调用并提取脱壳后内存字符串")
    parser.add_argument("elf", help="只读目标 ELF 路径")
    parser.add_argument("--grep", default="HTB\\{|flag\\{|CTF\\{", help="优先高亮匹配的正则表达式")
    parser.add_argument("--stdin", default="\n", help="喂给被测程序的标准输入内容")
    args = parser.parse_args()

    if not shutil.which("gdb"):
        print("[ERROR] gdb not found (run this wrapper inside the Linux 8C32G sandbox).", file=sys.stderr)
        return 1

    src = Path(args.elf).resolve()
    if not src.is_file():
        print(f"[ERROR] ELF not found: {src}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="qwen_gdb_") as tmpd:
        tmp_dir = Path(tmpd)
        bin_copy = tmp_dir / "target_bin"
        core_path = tmp_dir / "mem.core"
        in_file = tmp_dir / "stdin.txt"
        shutil.copy2(src, bin_copy)
        bin_copy.chmod(bin_copy.stat().st_mode | stat.S_IEXEC)
        in_file.write_text(args.stdin, encoding="utf-8")

        # 先拦 write/read/exit_group（程序主逻辑已完全解压就绪的时刻）
        gdb_cmd = [
            "gdb",
            "-nx",
            "-batch",
            "-ex",
            "set pagination off",
            "-ex",
            "catch syscall write read exit exit_group",
            "-ex",
            f"run < {in_file}",
            "-ex",
            f"gcore {core_path}",
            "-ex",
            "info registers rip rsp rax rdi rsi",
            "-ex",
            "quit",
            str(bin_copy),
        ]
        proc = subprocess.run(gdb_cmd, capture_output=True, text=True, errors="replace", timeout=20)

        print(f"=== [GDB DYNAMIC MEMORY DUMP: {src.name}] ===")
        for ln in proc.stdout.splitlines():
            if any(k in ln for k in ("Catchpoint", "rip", "rsp", "rax", "rdi", "rsi", "Saved corefile")):
                print(" ", ln.strip()[:120])

        if not core_path.is_file():
            print("[WARN] Core dump not generated; binary may not have reached syscall under current arch.")
            return 1

        raw_mem = core_path.read_bytes()
        pat = re.compile(args.grep.encode("utf-8"), re.IGNORECASE)
        all_ascii = [m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[\x20-\x7e]{6,120}", raw_mem)]

        hits = []
        seen = set()
        for s in all_ascii:
            if pat.search(s.encode("utf-8")) and s not in seen:
                seen.add(s)
                hits.append(s)

        print(f"\n--- Pattern Hits ('{args.grep}'): {len(hits)} found ---")
        for h in hits[:25]:
            print(f"  [HIT] {h}")

        if not hits:
            print("\n--- Sample Unpacked Strings Near Binary Image (top 25) ---")
            interesting = [s for s in all_ascii if not s.startswith(("/lib", "GLIBC_", "_ITM_"))][:25]
            for s in interesting:
                print(f"  {s}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
