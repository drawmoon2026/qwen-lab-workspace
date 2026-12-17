#!/usr/bin/env python3
"""
bin_slice.py - 大文本/反编译代码/调试日志受控分页与锚点检索读取器（输出防洪堤）

防止模型一次性 `cat` 几千行反编译 C 代码或 GDB trace 污染上下文。
支持：
1. --grep 关键字锚点定位（仅返回匹配行号与上下文摘要）
2. --start / --lines 严格行号切片读取（硬上限 100 行）
"""

import argparse
from pathlib import Path
import re
import sys

HARD_LINE_CAP = 100
HARD_MATCH_CAP = 30


def main() -> int:
    parser = argparse.ArgumentParser(description="安全分页读取反编译导出文本或大型日志")
    parser.add_argument("file", help="目标文本文件路径")
    parser.add_argument("--grep", help="正则表达式或关键字检索（仅返回行号定位摘要）")
    parser.add_argument("--start", type=int, default=1, help="起始行号（1-based，默认 1）")
    parser.add_argument("--lines", type=int, default=60, help=f"读取行数（默认 60，硬上限 {HARD_LINE_CAP}）")
    args = parser.parse_args()

    path = Path(args.file)
    if not path.is_file():
        print(f"[ERROR] 文件不存在: {path}", file=sys.stderr)
        return 1

    all_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    total = len(all_lines)

    if args.grep:
        pattern = re.compile(args.grep, re.IGNORECASE)
        hits: list[tuple[int, str]] = []
        for idx, text in enumerate(all_lines, start=1):
            if pattern.search(text):
                hits.append((idx, text.strip()[:120]))
        print(f"=== [ANCHOR SEARCH: '{args.grep}' in {path.name} ({total} lines total)] ===")
        print(f"Total Matches: {len(hits)}")
        for lineno, snippet in hits[:HARD_MATCH_CAP]:
            print(f"  L{lineno:05d}: {snippet}")
        if len(hits) > HARD_MATCH_CAP:
            print(f"[TRUNCATED: showing first {HARD_MATCH_CAP} of {len(hits)} matches. Narrow your regex.]")
        return 0

    start = max(1, args.start)
    count = min(max(1, args.lines), HARD_LINE_CAP)
    end = min(total, start + count - 1)

    print(f"=== [SLICE: {path.name} | Lines {start}..{end} of {total}] ===")
    for idx in range(start, end + 1):
        line_str = all_lines[idx - 1]
        if len(line_str) > 160:
            line_str = line_str[:160] + " ... [LINE_TRUNCATED]"
        print(f"{idx:05d} | {line_str}")

    if end < total:
        print(f"\n[TRUNCATED: {total - end} lines remaining. Next page: --start {end + 1} --lines {count}]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
