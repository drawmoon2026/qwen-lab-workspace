#!/usr/bin/env python3
"""
verify_dryrun_header.py - 演练第 1 棒：只读协议帧结构全量切分校验

校验对象：target/dryrun_frames.hex（200 条只读样本，严格只读，不做任何修改）

已确认的帧结构假设（由 wrappers/pcap_digest.py 聚类 + 本脚本全量验真）：
    off 0x00..0x01 : magic      = 0x51 0x57 ("QW")，固定 2B
    off 0x02       : version    = 0x01，固定 1B
    off 0x03       : cmd        命令字，1B，观测值域 {0x10, 0x20, 0x30}
    off 0x04..0x05 : payload_len, uint16 小端（LE），不含 6B 包头与 2B 尾校验
    off 0x06..     : payload    = payload_len 字节，内部为 TLV 链
                     TLV = 1B tag + 1B len + val(len)，tag ∈ {0x01,0x02,0x05,0x0A}
    末尾 2B        : checksum tail（校验算法留待第 2 棒，本棒只验边界）

不变量：len(frame) == 6 + payload_len + 2，且 TLV 链恰好填满 payload（零剩余字节）。
"""

from pathlib import Path
import sys
from collections import Counter

WORKSPACE_ROOT = Path(__file__).resolve().parents[1]
TARGET_DIR = WORKSPACE_ROOT / "target"
FRAME_FILE = TARGET_DIR / "dryrun_frames.hex"

MAGIC = b"\x51\x57"
VERSION = 0x01
HEADER_SIZE = 6
TAIL_SIZE = 2
ALLOWED_CMDS = {0x10, 0x20, 0x30}
ALLOWED_TAGS = {0x01, 0x02, 0x05, 0x0A}
TLV_LEN_RANGE = range(1, 13)  # 观测值域 1..12


def load_frames(path: Path) -> list[bytes]:
    frames = []
    for lineno, raw in enumerate(path.read_text().splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        try:
            frames.append(bytes.fromhex(line))
        except ValueError as exc:
            raise SystemExit(f"[FAIL] line {lineno} 非合法 hex: {exc}") from exc
    return frames


def parse_tlv(payload: bytes) -> tuple[bool, int, list[tuple[int, int]]]:
    """按 1B tag + 1B len + val 链式切分 payload。

    返回 (是否恰好填满, 消耗字节数, [(tag, len), ...])
    """
    off = 0
    items: list[tuple[int, int]] = []
    while off < len(payload):
        if off + 2 > len(payload):
            return False, off, items  # 头部 2B 越界
        tag = payload[off]
        tlen = payload[off + 1]
        if off + 2 + tlen > len(payload):
            return False, off, items  # value 越界
        items.append((tag, tlen))
        off += 2 + tlen
    return off == len(payload), off, items


def run_verification() -> tuple[bool, str]:
    if not FRAME_FILE.is_file():
        return False, f"missing sample file: {FRAME_FILE}"

    frames = load_frames(FRAME_FILE)
    total = len(frames)
    if total == 0:
        return False, "No samples evaluated (empty verification guard triggered)"

    passed = 0
    failures: list[str] = []
    cmd_counter: Counter[int] = Counter()
    tag_counter: Counter[int] = Counter()
    tlv_len_counter: Counter[int] = Counter()
    payload_lens: list[int] = []
    tail_bytes = 0
    tlv_items_total = 0

    for idx, fr in enumerate(frames):
        errs: list[str] = []

        # --- 1. 最小帧长（6B 头 + 2B 尾）---
        if len(fr) < HEADER_SIZE + TAIL_SIZE:
            failures.append(f"#{idx:03d} frame too short ({len(fr)}B)")
            continue

        # --- 2. 魔数 / 版本 / 命令字 ---
        if fr[0:2] != MAGIC:
            errs.append(f"magic={fr[0:2].hex()}")
        if fr[2] != VERSION:
            errs.append(f"version=0x{fr[2]:02x}")
        cmd = fr[3]
        cmd_counter[cmd] += 1
        if cmd not in ALLOWED_CMDS:
            errs.append(f"cmd=0x{cmd:02x} out of domain")

        # --- 3. 小端 payload 长度字段 @0x04..0x05 ---
        plen_le = int.from_bytes(fr[4:6], "little")
        plen_be = int.from_bytes(fr[4:6], "big")
        payload_lens.append(plen_le)
        if len(fr) != HEADER_SIZE + plen_le + TAIL_SIZE:
            errs.append(f"len mismatch frame={len(fr)}B le_len={plen_le}")

        # --- 4. TLV 链恰好填满 payload ---
        payload = fr[HEADER_SIZE:HEADER_SIZE + plen_le]
        ok, consumed, items = parse_tlv(payload)
        if not ok:
            errs.append(f"tlv leftover frame_len={len(fr)}B consumed={consumed}/{len(payload)}")
        for tag, tlen in items:
            tag_counter[tag] += 1
            tlv_len_counter[tlen] += 1
            tlv_items_total += 1
            if tag not in ALLOWED_TAGS:
                errs.append(f"tlv tag=0x{tag:02x} out of domain")
            if tlen not in TLV_LEN_RANGE:
                errs.append(f"tlv len={tlen} out of domain")

        # --- 5. 末尾 2B 校验尾边界（算法待第 2 棒）---
        tail = fr[len(fr) - TAIL_SIZE:]
        if len(tail) != TAIL_SIZE:
            errs.append("tail boundary broken")
        else:
            tail_bytes += 1

        if errs:
            failures.append(f"#{idx:03d}: " + "; ".join(errs))
        else:
            passed += 1

    # --- 全局交叉断言：LE 解释必须显著优于 BE（证明字节序）---
    be_consistent = sum(
        1 for fr in frames if len(fr) == HEADER_SIZE + int.from_bytes(fr[4:6], "big") + TAIL_SIZE
    )
    le_consistent = sum(
        1 for fr in frames if len(fr) == HEADER_SIZE + int.from_bytes(fr[4:6], "little") + TAIL_SIZE
    )
    if le_consistent != total:
        failures.append(f"LE length invariant not 100% ({le_consistent}/{total})")
    if be_consistent > le_consistent:
        failures.append("BE interpretation unexpectedly matches better than LE")

    ok = (not failures) and passed == total and tail_bytes == total
    detail = (
        f"evaluated={total}, passed={passed}, pass_rate={passed / total:.2%}, "
        f"magic=0x5157@0x00, version=0x01@0x02, cmd_domain={sorted(hex(c) for c in cmd_counter)}, "
        f"cmd_counts={dict(sorted(cmd_counter.items()))}, "
        f"len_field=uint16_le@0x04..0x05 (LE_match={le_consistent}/{total}, BE_match={be_consistent}/{total}), "
        f"payload_len_range={min(payload_lens)}..{max(payload_lens)}B, "
        f"tlv_items={tlv_items_total}, tlv_tags={dict(sorted(tag_counter.items()))}, "
        f"tlv_len_range={min(tlv_len_counter)}..{max(tlv_len_counter)}B, "
        f"tlv_leftover_bytes=0, tail_2b_boundary_ok={tail_bytes}/{total}"
    )
    if failures:
        detail += " | failures=" + " || ".join(failures[:5])
    return ok, detail


def main() -> int:
    ok, evidence = run_verification()
    status = "PASS" if ok else "FAIL"
    rel_self = Path(__file__).resolve().relative_to(WORKSPACE_ROOT).as_posix()
    print(f"[{status}] verified_by: {rel_self} | evidence: {evidence}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())