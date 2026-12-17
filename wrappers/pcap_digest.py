#!/usr/bin/env python3
"""
pcap_digest.py - 协议样本低噪音摘要与固定位对比工具（输出防洪堤）

支持读取：
1. 每行一条 Hex 字符串的样本文件（可由 tshark -T fields -e data.data 导出）
2. 原始二进制帧目录

特点：严格限制终端输出长度，优先给出长度聚类、首字节分布、固定偏移字节（Invariant Bytes）与 Top-N 切片预览。
"""

import argparse
from collections import Counter
from pathlib import Path
import sys


def load_hex_lines(path: Path, max_samples: int = 5000) -> list[bytes]:
    frames: list[bytes] = []
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            raw = line.strip().replace(":", "").replace(" ", "")
            if not raw or raw.startswith("#"):
                continue
            try:
                frames.append(bytes.fromhex(raw))
            except ValueError:
                continue
            if len(frames) >= max_samples:
                break
    return frames


def load_frames(target: Path, max_samples: int = 5000) -> list[bytes]:
    if target.is_dir():
        files = sorted([p for p in target.iterdir() if p.is_file()])[:max_samples]
        return [p.read_bytes() for p in files if p.stat().st_size > 0]
    return load_hex_lines(target, max_samples=max_samples)


def find_invariant_offsets(frames: list[bytes], scan_len: int = 32) -> list[tuple[int, int]]:
    if len(frames) < 2:
        return []
    min_len = min(min(len(f) for f in frames), scan_len)
    invariants: list[tuple[int, int]] = []
    for idx in range(min_len):
        val = frames[0][idx]
        if all(f[idx] == val for f in frames):
            invariants.append((idx, val))
    return invariants


def main() -> int:
    parser = argparse.ArgumentParser(description="生成协议流量/帧样本的低噪音统计摘要")
    parser.add_argument("input", help="Hex 行文本文件路径（tshark 导出）或二进制样本帧目录")
    parser.add_argument("--preview", type=int, default=5, help="展示前 N 条样本切片（默认 5，上限 15）")
    parser.add_argument("--slice-bytes", type=int, default=32, help="每条预览样本展示前多少字节（默认 32）")
    parser.add_argument("--offset", type=int, default=0, help="预览起始样本序号偏移（默认 0）")
    args = parser.parse_args()

    target = Path(args.input)
    if not target.exists():
        print(f"[ERROR] 输入路径不存在: {target}", file=sys.stderr)
        return 1

    preview_count = min(max(args.preview, 1), 15)
    slice_bytes = min(max(args.slice_bytes, 8), 128)

    frames = load_frames(target)
    if not frames:
        print("[WARN] 未解析到有效帧样本（请提供每行一条 Hex 的文本或非空二进制文件目录）。")
        return 1

    lengths = [len(f) for f in frames]
    len_counter = Counter(lengths).most_common(8)
    head2_counter = Counter(f[:2].hex() for f in frames if len(f) >= 2).most_common(8)
    invariants = find_invariant_offsets(frames, scan_len=slice_bytes)

    print("=== [PCAP DIGEST SUMMARY] ===")
    print(f"Total Samples Loaded : {len(frames)}")
    print(f"Length Range (bytes) : min={min(lengths)}, max={max(lengths)}")
    print("Top Frame Lengths    : " + ", ".join(f"{ln}B ({cnt})" for ln, cnt in len_counter))
    print("Top 2-Byte Prefixes  : " + ", ".join(f"0x{hx} ({cnt})" for hx, cnt in head2_counter))

    if invariants:
        inv_str = ", ".join(f"off[{idx}]=0x{val:02x}" for idx, val in invariants[:16])
        extra = f" ... (+{len(invariants) - 16} more)" if len(invariants) > 16 else ""
        print(f"Invariant Offsets    : {inv_str}{extra}")
    else:
        print("Invariant Offsets    : None across all loaded samples (consider grouping by prefix/length first)")

    print(f"\n=== [SAMPLE SLICE PREVIEW: offset={args.offset}, limit={preview_count}, first {slice_bytes}B] ===")
    window = frames[args.offset : args.offset + preview_count]
    for i, frame in enumerate(window, start=args.offset):
        chunk = frame[:slice_bytes].hex(" ")
        suffix = " ..." if len(frame) > slice_bytes else ""
        print(f"#{i:04d} (len={len(frame):4d}B): {chunk}{suffix}")

    if args.offset + preview_count < len(frames):
        rem = len(frames) - (args.offset + preview_count)
        print(f"\n[TRUNCATED: {rem} more samples hidden. Use --offset {args.offset + preview_count} to page.]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
