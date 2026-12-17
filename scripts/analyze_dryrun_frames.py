#!/usr/bin/env python3
"""analyze_dryrun_frames.py - 探索性统计（第 1 棒辅助脚本，只读 target/）

目标：从 200 条只读样本中统计
  - 固定偏移字节（magic / version / cmd）
  - 偏移 0x04..0x05 小端长度字段与帧长的关系
  - payload 内部 TLV(1B tag + 1B len + val) 链式切分是否恰好填满 payload
  - TLV tag / len 值域，以及末尾 2B 校验尾边界
"""
from pathlib import Path
from collections import Counter

WORKSPACE_ROOT = Path(__file__).resolve().parents[1]
SRC = WORKSPACE_ROOT / "target" / "dryrun_frames.hex"


def load_frames():
    frames = []
    for raw in SRC.read_text().splitlines():
        line = raw.strip()
        if not line:
            continue
        frames.append(bytes.fromhex(line))
    return frames


def main():
    frames = load_frames()
    print(f"frames={len(frames)}")

    ver = Counter()
    cmd = Counter()
    len_ok = 0
    len_bad = []
    tlv_ok = 0
    tlv_bad = []
    tags = Counter()
    tlv_lens = Counter()
    tail_samples = []

    for idx, fr in enumerate(frames):
        magic = fr[0:2]
        ver[fr[2]] += 1
        cmd[fr[3]] += 1
        plen_le = int.from_bytes(fr[4:6], "little")
        if len(fr) == 6 + plen_le + 2:
            len_ok += 1
        else:
            len_bad.append((idx, len(fr), plen_le))
        payload = fr[6:6 + plen_le]
        # TLV 链切分
        off = 0
        consumed = 0
        ok = True
        while off < len(payload):
            if off + 2 > len(payload):
                ok = False
                break
            tag = payload[off]
            tlen = payload[off + 1]
            tags[tag] += 1
            tlv_lens[tlen] += 1
            off += 2 + tlen
            consumed += 2 + tlen
            if off > len(payload):
                ok = False
                break
        if ok and off == len(payload):
            tlv_ok += 1
        else:
            tlv_bad.append((idx, len(payload), off, consumed))
        tail_samples.append(fr[-2:])
        if magic != b"\x51\x57":
            print(f"MAGIC MISMATCH idx={idx} {magic.hex()}")

    print(f"version bytes: {dict(ver)}")
    print(f"cmd bytes: {dict(sorted(cmd.items()))}")
    print(f"len(0x04 LE)==frame-8 : {len_ok}/{len(frames)} bad={len_bad[:5]}")
    print(f"TLV chain fills payload exactly: {tlv_ok}/{len(frames)} bad={tlv_bad[:5]}")
    print(f"TLV tags: {dict(sorted(tags.items()))}")
    print(f"TLV len values: {dict(sorted(tlv_lens.items()))}")
    print(f"tail 2B distinct count: {len(set(tail_samples))}")


if __name__ == "__main__":
    main()