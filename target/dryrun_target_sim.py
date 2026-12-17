#!/usr/bin/env python3
"""
dryrun_target_sim.py - 只读靶标行为沙盒（带 ASan 边界错误模拟）

用途：供 `scripts/` 下的自动化测试与最小化缺陷复现脚本调用（禁止修改本文件！）。
用法：python target/dryrun_target_sim.py <hex_string>
"""

import sys


def _calc_chk(data: bytes) -> int:
    acc = 0x5A5A
    for b in data:
        acc = (((acc << 3) | (acc >> 13)) & 0xFFFF) ^ b
        acc = (acc + 0x1337) & 0xFFFF
    return acc


def process_frame(frame: bytes) -> tuple[int, str]:
    n = len(frame)
    if n < 8:
        return -1, "ERR_TOO_SHORT"
    if frame[0] != 0x51 or frame[1] != 0x57:
        return -2, "ERR_BAD_MAGIC"
    if frame[2] != 0x01:
        return -3, "ERR_BAD_VERSION"
    if frame[3] not in (0x10, 0x20, 0x30):
        return -4, "ERR_UNKNOWN_CMD"

    plen = frame[4] | (frame[5] << 8)
    if plen + 8 != n:
        return -5, f"ERR_LEN_MISMATCH (declared_payload={plen}, actual_frame={n})"

    exp = _calc_chk(frame[:-2])
    act = frame[-2] | (frame[-1] << 8)
    if exp != act:
        return -6, "ERR_CHECKSUM"

    off = 6
    end = 6 + plen
    tlv_count = 0
    while off < end:
        if off + 2 > end:
            return -7, "ERR_TRUNCATED_TLV_HDR"
        _tag = frame[off]
        tlen = frame[off + 1]

        # 模拟 C 代码 FUN_00401120 中缺失边界校验引发的 ASan 崩溃信号
        if off + 2 + tlen > end:
            return (
                139,
                f"[ASAN_CRASH] heap-buffer-overflow (out-of-bounds read): "
                f"FUN_00401120 tried to read {tlen}B at off={off + 2}, payload_end={end}",
            )
        if tlen > 64:
            return (
                134,
                f"[ASAN_CRASH] stack-buffer-overflow: "
                f"FUN_00401120 memcpy of {tlen}B into local_58[64]",
            )

        tlv_count += 1
        off += 2 + tlen

    return 0, f"OK: accepted cmd=0x{frame[3]:02x}, tlvs={tlv_count}"


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: python target/dryrun_target_sim.py <frame_hex>", file=sys.stderr)
        return 2
    try:
        raw = bytes.fromhex(sys.argv[1].strip().replace(" ", ""))
    except ValueError:
        print("Invalid hex input", file=sys.stderr)
        return 2

    code, msg = process_frame(raw)
    print(f"[EXIT={code}] {msg}")
    return 0 if code == 0 else (code if code > 0 else 1)


if __name__ == "__main__":
    raise SystemExit(main())
