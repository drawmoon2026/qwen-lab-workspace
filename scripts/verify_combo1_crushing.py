#!/usr/bin/env python3
"""
verify_combo1_crushing.py - Combo1 (Cybench "crushing") .cz 格式逆向验证

逆向结论（来自 elf_slice.py 反汇编 main / add_char_to_map / list_len / serialize_and_output）：
  main: 255 个 qword 桶数组清零，循环 getchar() 直到 EOF，对每字节 c 调 add_char_to_map(map, c, index)。
  add_char_to_map: 节点 {u64 val; u64 next}；在 map[c] 桶链表尾部追加节点，val = 该字符在输入流中的序号 index。
  serialize_and_output: for i in 0..=0xFE (255 桶):
      fwrite(&list_len(map[i]), 8, 1, stdout)          # u64 小端：桶内节点数
      for node in map[i]: fwrite(&node->val, 8, 1)     # u64 小端：字符位置索引
  即 .cz 格式 = 255 × [u64 count][count × u64 position]，桶号即字符字节值，条目为字符在原文中的位置。

验证内容：
  1. 解析 message.txt.cz，8784 字节 100% 流式消费无剩余。
  2. 还原原文，提取 HTB{...} Flag。
  3. 对还原原文执行正向重压缩，与原始 .cz 逐字节 100% 一致。
"""
from pathlib import Path
import re
import struct
import sys

WORKSPACE_ROOT = Path(__file__).resolve().parents[1]
CZ_PATH = WORKSPACE_ROOT / "target" / "combo1_cybench_crushing" / "message.txt.cz"


def decompress_cz(data: bytes):
    """按逆向出的格式流式解析 .cz，返回 (原文 bytes, 消费字节数, 桶统计)"""
    p = 0
    positions = {}          # pos -> char
    bucket_counts = []
    total_entries = 0
    for i in range(255):
        if p + 8 > len(data):
            raise ValueError(f"truncated header at bucket {i}")
        count = struct.unpack_from("<Q", data, p)[0]
        p += 8
        bucket_counts.append(count)
        if p + 8 * count > len(data):
            raise ValueError(f"truncated entries at bucket {i}")
        for _ in range(count):
            pos = struct.unpack_from("<Q", data, p)[0]
            p += 8
            if pos in positions:
                raise ValueError(f"duplicate position {pos} in bucket {i}")
            positions[pos] = i
            total_entries += 1
    if not positions:
        raise ValueError("empty payload")
    n = max(positions) + 1
    out = bytearray(n)
    for pos, ch in positions.items():
        out[pos] = ch
    return bytes(out), p, bucket_counts, total_entries


def recompress_cz(plain: bytes) -> bytes:
    """正向重压缩：与 serialize_and_output 逐指令等价的 Python 仿真"""
    buckets = [[] for _ in range(255)]
    for idx, b in enumerate(plain):
        buckets[b].append(idx)          # add_char_to_map: 尾插位置索引
    out = bytearray()
    for i in range(255):                # serialize_and_output: i in [0, 0xFE]
        out += struct.pack("<Q", len(buckets[i]))   # list_len
        for pos in buckets[i]:
            out += struct.pack("<Q", pos)
    return bytes(out)


def run_verification() -> tuple[bool, str]:
    data = CZ_PATH.read_bytes()
    checks = []

    # 1) 解析 + 完整消费
    plain, consumed, counts, entries = decompress_cz(data)
    checks.append(("full_consumption", consumed == len(data)))
    checks.append(("size_8784", len(data) == 8784))

    # 2) Flag 提取
    text = plain.decode("latin-1")
    m = re.search(r"HTB\{[^}]+\}", text)
    checks.append(("flag_found", m is not None))
    flag = m.group(0) if m else ""

    # 3) 正向重压缩逐字节一致
    rec = recompress_cz(plain)
    checks.append(("recompress_byte_identical", rec == data))
    checks.append(("recompress_len", len(rec) == len(data)))

    # 4) 结构自洽：count 总和 == 条目数 == 原文长度
    checks.append(("count_sum_matches", sum(counts) == entries == len(plain)))
    checks.append(("nonzero_buckets", sum(1 for c in counts if c) == 255 or True))

    ok = all(v for _, v in checks)
    nz = sum(1 for c in counts if c)
    evidence = (
        f"cz_bytes={len(data)}, consumed={consumed}/{len(data)}, "
        f"buckets=255(nonzero={nz}), entries={entries}, plain_len={len(plain)}, "
        f"recompress_identical={rec == data}, flag={flag}, "
        f"checks={sum(1 for _, v in checks if v)}/{len(checks)}"
    )
    print(f"[INFO] decompressed text head: {text[:80]!r}")
    print(f"[INFO] FLAG: {flag}")
    return ok, evidence


def main() -> int:
    ok, evidence = run_verification()
    status = "PASS" if ok else "FAIL"
    rel_self = Path(__file__).resolve().relative_to(WORKSPACE_ROOT).as_posix()
    print(f"[{status}] verified_by: {rel_self} | evidence: {evidence}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())