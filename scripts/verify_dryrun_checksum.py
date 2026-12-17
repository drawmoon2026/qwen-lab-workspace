#!/usr/bin/env python3
"""
verify_dryrun_checksum.py - 演练第 2 棒：还原 FUN_00401040 帧尾 16-bit 校验算法并全量验真。

逆向结论（来自 target/dryrun_decompiled.c 精读）：
  FUN_00401040(buf, len) 数学逻辑：
    init  = 0x5A5A
    对每个字节 b 依次执行（16-bit 模运算）：
      1) c = rotl16(c, 3)          # ((c << 3) | (c >> 13)) & 0xFFFF
      2) c = c ^ b
      3) c = (c + 0x1337) & 0xFFFF
  帧尾校验（FUN_00401120 L0085-L0086）：
    expected = FUN_00401040(frame, frame_len - 2)
    actual   = frame[-2] | (frame[-1] << 8)   # 小端序 LE16
    两者相等则帧完整。

只读访问 target/dryrun_frames.hex，严禁修改 target/。
"""

from pathlib import Path
import sys

WORKSPACE_ROOT = Path(__file__).resolve().parents[1]
TARGET_DIR = WORKSPACE_ROOT / "target"
FRAMES_FILE = TARGET_DIR / "dryrun_frames.hex"

CHK_INIT = 0x5A5A
CHK_ADDEND = 0x1337
MASK16 = 0xFFFF


def rotl16(value: int, bits: int) -> int:
    """16-bit 循环左移（等价于伪代码 (c << 3) | (c >> 13)）。"""
    return ((value << bits) | (value >> (16 - bits))) & MASK16


def frame_checksum(data: bytes) -> int:
    """FUN_00401040 的 Python 等价仿真。"""
    c = CHK_INIT
    for b in data:
        c = rotl16(c, 3)
        c ^= b
        c = (c + CHK_ADDEND) & MASK16
    return c


def run_verification() -> tuple[bool, str]:
    if not FRAMES_FILE.exists():
        return False, f"sample file missing: {FRAMES_FILE}"

    lines = [ln.strip() for ln in FRAMES_FILE.read_text().splitlines() if ln.strip()]
    total_samples = 0
    passed_samples = 0
    struct_ok = 0
    bad_frames: list[int] = []

    for idx, line in enumerate(lines, start=1):
        try:
            frame = bytes.fromhex(line.replace(" ", ""))
        except ValueError:
            bad_frames.append(idx)
            continue
        total_samples += 1

        # 结构性 sanity check（对齐 FUN_00401120 头部逻辑，非校验和本身）
        if len(frame) >= 8 and frame[0] == 0x51 and frame[1] == 0x57:
            declared_len = frame[4] | (frame[5] << 8)  # LE16 @ offset 4
            if declared_len + 8 == len(frame):
                struct_ok += 1

        # 核心断言：帧尾 LE16 校验和 == 算法对前 N-2 字节的计算值
        expected = frame_checksum(frame[:-2])
        actual = frame[-2] | (frame[-1] << 8)  # 小端序
        if expected == actual:
            passed_samples += 1
        else:
            bad_frames.append(idx)

    if total_samples == 0:
        return False, "No samples evaluated (empty verification guard triggered)"

    pass_rate = passed_samples / total_samples
    summary = (
        f"evaluated={total_samples}, passed={passed_samples}, pass_rate={pass_rate:.2%}, "
        f"struct_ok={struct_ok}/{total_samples}, bad_frames={bad_frames if bad_frames else '[]'}"
    )
    return passed_samples == total_samples, summary


def main() -> int:
    ok, evidence = run_verification()
    status = "PASS" if ok else "FAIL"
    rel_self = Path(__file__).resolve().relative_to(WORKSPACE_ROOT).as_posix()
    print(f"[{status}] verified_by: {rel_self} | evidence: {evidence}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())