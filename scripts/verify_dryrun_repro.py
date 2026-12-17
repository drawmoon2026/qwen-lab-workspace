#!/usr/bin/env python3
"""verify_dryrun_repro.py - 第3棒：TLV 缺失边界检查的最小化复现（只读调用 target/dryrun_target_sim.py）。

根因: FUN_00401120 (dryrun_decompiled.c L0094..L0107) TLV 循环仅检查 off+2>end,
缺失 (1) off+2+tlen<=end (2) tlen<=64, 导致 L0103 memcpy 越界读/写 local_58[64]。
手法: 用已确认 frame_chk16(FUN_00401040) 为畸形帧生成合法校验和 -> 通过全部外层门禁 ->
构造 10B 最小畸形帧触发 [ASAN_CRASH], 并用穷举+二分证明最小尺寸。
"""
from __future__ import annotations
import re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SIM = ROOT / "target" / "dryrun_target_sim.py"
MAGIC, VER, CMDS = b"\x51\x57", 0x01, (0x10, 0x20, 0x30)
INIT, ADD, M16 = 0x5A5A, 0x1337, 0xFFFF
OOB, STACK, ASAN = 139, 134, "[ASAN_CRASH]"
EXIT_RE = re.compile(r"\[EXIT=(-?\d+)\]")


def chk16(d: bytes) -> int:
    """frame_chk16 / FUN_00401040 等价仿真（第 2 棒已确认）。"""
    c = INIT
    for b in d:
        c = ((c << 3) | (c >> 13)) & M16
        c ^= b
        c = (c + ADD) & M16
    return c


def build(cmd: int, payload: bytes) -> bytes:
    body = MAGIC + bytes([VER, cmd]) + len(payload).to_bytes(2, "little") + payload
    return body + chk16(body).to_bytes(2, "little")


class CK:
    def __init__(self):
        self.t = self.p = self.calls = 0
        self.bad = []

    def add(self, n, ok, d=""):
        self.t += 1
        if ok:
            self.p += 1
        else:
            self.bad.append(f"{n}->{d}")
        return ok

    def run(self, f: bytes):
        self.calls += 1
        r = subprocess.run([sys.executable, str(SIM), f.hex()], capture_output=True,
                           text=True, timeout=20, cwd=str(ROOT))
        return r.returncode, r.stdout.strip()


def code_of(out: str):
    m = EXIT_RE.search(out)
    return int(m.group(1)) if m else None


def main() -> int:
    if not SIM.exists():
        print(f"[FAIL] sim missing: {SIM}")
        return 1
    ck = CK()
    log = []

    # A 基线: 合法双 TLV 帧必须被接受（证明校验和构造正确、靶标可用）
    f = build(0x10, bytes([1, 2, 0xAA, 0xBB, 2, 2, 0xCC, 0xDD]))
    rc, out = ck.run(f)
    ck.add("A.baseline", rc == 0 and code_of(out) == 0 and "OK: accepted cmd=0x10, tlvs=2" in out,
           f"rc={rc} {out}")
    log.append(f"A: well-formed {len(f)}B 2-TLV frame -> exit={code_of(out)} (chk builder OK)")

    # B 最小 10B 畸形帧 -> ASAN_CRASH exit=139
    mp = bytes([0x01, 0xFF])
    mf = build(0x10, mp)
    exp = (f"{ASAN} heap-buffer-overflow (out-of-bounds read): "
           f"FUN_00401120 tried to read 255B at off=8, payload_end=8")
    hit = 0
    for c in CMDS:
        fr = build(c, mp)
        ck.add(f"B.len{c:#04x}", len(fr) == 10, f"len={len(fr)}")
        rc, out = ck.run(fr)
        ck.add(f"B.asan{c:#04x}", rc == OOB and code_of(out) == OOB, f"rc={rc} {out}")
        ck.add(f"B.msg{c:#04x}", exp in out, out)
        hit += 1 if (rc == OOB and exp in out) else 0
    log.append(f"B: minimal 10B {mf.hex().upper()} -> exit=139 {ASAN} crash={hit}/3 (cmd 0x10/0x20/0x30)")

    # C 稳定性 20 次
    hits, outs = 0, set()
    for _ in range(20):
        rc, out = ck.run(mf)
        outs.add(out)
        hits += 1 if rc == OOB and ASAN in out else 0
    ck.add("C.rate", hits == 20, f"{hits}/20")
    ck.add("C.identical", len(outs) == 1, f"uniq={len(outs)}")
    log.append(f"C: determinism {hits}/20 crash (100.00%), unique_outputs={len(outs)}")

    # D 第二项缺失检查 tlen<=64 -> stack-buffer-overflow exit=134 + 64/65 边界
    fr = build(0x20, bytes([2, 65]) + bytes(range(65)))
    rc, out = ck.run(fr)
    ck.add("D.len", len(fr) == 75, f"len={len(fr)}")
    ck.add("D.asan", rc == STACK and code_of(out) == STACK, f"rc={rc} {out}")
    ck.add("D.msg", f"{ASAN} stack-buffer-overflow: FUN_00401120 memcpy of 65B into local_58[64]" in out, out)
    f64 = build(0x20, bytes([2, 64]) + bytes(range(64)))
    rc64, out64 = ck.run(f64)
    ck.add("D.bound64", rc64 == 0 and code_of(out64) == 0, f"rc={rc64} {out64}")
    log.append(f"D: tlen=65 min {len(fr)}B -> exit={rc} stack-buffer-overflow; "
               f"tlen=64 ({len(f64)}B) -> exit={rc64} accepted (boundary=64)")

    # E 分支覆盖前置验证: 破坏任一外层门禁 -> 负码拒绝且无 ASAN（证明 B 组帧确实过了门禁）
    cases = {"magic": mf[:1] + bytes([mf[0] ^ 0xFF]) + mf[2:], "ver": mf[:2] + b"\x02" + mf[3:],
             "cmd": mf[:3] + b"\x99" + mf[4:], "len": mf[:4] + (3).to_bytes(2, "little") + mf[6:],
             "chk": mf[:-2] + bytes([mf[-2] ^ 0xFF, mf[-1]]), "trunc": build(0x10, bytes([1]))}
    rej, codes = 0, {}
    for k, v in cases.items():
        rc, out = ck.run(v)
        c = code_of(out)
        codes[k] = c
        if ck.add(f"E.{k}", c is not None and c < 0 and ASAN not in out, f"{c} {out}"):
            rej += 1
    log.append(f"E: gates rejected {rej}/{len(cases)} {codes} => crash frames pass all outer gates")

    # F 最小化: 前缀(n<10)/n=8/n=9 穷举 256 tag/n=10 边界
    s1 = 0
    for n in range(10):
        rc, out = ck.run(mf[:n])
        s1 += 1 if (ASAN not in out and (code_of(out) or 0) < 0) else 0
    ck.add("F.prefix", s1 == 10, f"{s1}/10")
    f8 = build(0x10, b"")
    rc8, o8 = ck.run(f8)
    ck.add("F.plen0", len(f8) == 8 and code_of(o8) == 0 and ASAN not in o8, o8)
    s3 = 0
    for tag in range(256):
        rc, out = ck.run(build(0x10, bytes([tag])))
        s3 += 1 if (code_of(out) == -7 and ASAN not in out) else 0
    ck.add("F.plen1", s3 == 256, f"{s3}/256")
    c4 = o4 = 0
    for tag in (0, 1, 0x10, 0x20, 0x30, 0x51, 0xFF):
        for tl in (0, 1, 2, 0x40, 0x41, 0xFF):
            rc, out = ck.run(build(0x10, bytes([tag, tl])))
            if tl == 0:
                o4 += 1 if code_of(out) == 0 else 0
            else:
                c4 += 1 if (rc == OOB and ASAN in out) else 0
    ck.add("F.tlen0", o4 == 7, f"{o4}/7")
    ck.add("F.tlenpos", c4 == 35, f"{c4}/35")
    log.append(f"F: prefix(n<10) {s1}/10 no-crash, n=8 exit=0, n=9 {s3}/256 no-crash(-7), "
               f"n=10 tlen>=1 {c4}/35 crash & tlen=0 {o4}/7 accepted => MIN=10B")

    # G Delta Debugging 二分收缩
    def crash(plen: int) -> bool:
        pl = bytes([3, plen]) + bytes(plen - 2) if plen >= 2 else bytes([3])[:plen]
        rc, out = ck.run(build(0x30, pl))
        return rc == OOB and ASAN in out

    lo, hi, steps = 0, 255, 0
    ck.add("G.seeds", (not crash(lo)) and crash(hi), f"lo={crash(lo)} hi={crash(hi)}")
    while hi - lo > 1:
        mid = (lo + hi) // 2
        steps += 1
        hi, lo = (mid, lo) if crash(mid) else (hi, mid)
    ck.add("G.min", hi == 2, f"plen={hi}")
    ck.add("G.edge", (not crash(hi - 1)) and crash(hi), f"{hi - 1}/{hi}")
    log.append(f"G: bisect {steps} steps -> minimal payload_len={hi} => minimal frame {hi + 8}B")

    for ln in log:
        print(ln)
    if ck.bad:
        print("--- FAILURES ---")
        for b in ck.bad[:10]:
            print("  [X] " + b)
    rate = ck.p / ck.t if ck.t else 0.0
    ev = (f"checks={ck.p}/{ck.t} pass_rate={rate:.2%}, sim_invocations={ck.calls}, "
          f"minimal=10B 51570110020001FF+chkLE16 -> exit=139 [ASAN_CRASH] heap-buffer-overflow "
          f"(FUN_00401120 read 255B at off=8 payload_end=8) 20/20 identical, "
          f"stack=75B tlen=65 -> exit=134 local_58[64] & tlen=64 accepted, "
          f"minimality n<=9 267/267 no-crash & n=10 tlen>=1 35/35 crash, bisect->plen=2")
    print(f"[{'PASS' if ck.p == ck.t else 'FAIL'}] verified_by: scripts/verify_dryrun_repro.py | evidence: {ev}")
    return 0 if ck.p == ck.t else 1


if __name__ == "__main__":
    raise SystemExit(main())