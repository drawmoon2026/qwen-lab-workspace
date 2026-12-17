#!/usr/bin/env python3
"""
pcap_extract.py - 零依赖标准 .pcap 流量会话聚类与二进制载荷提取工具（输出防洪堤）

在未安装 Wireshark/tshark 的环境下直接解析标准 .pcap 文件（Ethernet / Raw IP / Linux SLL -> IPv4 -> TCP/UDP）：
1. 默认输出低噪音会话摘要（总帧数、协议与端口分布、有效非空 Payload 帧统计）；
2. 支持按 `--port` 过滤并将非空应用层二进制载荷导出为每行一条 Hex 的文件（供 `wrappers/pcap_digest.py` 聚类分析）。
"""

from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path
import struct
import sys


def parse_pcap_payloads(pcap_path: Path, filter_port: int | None = None):
    raw = pcap_path.read_bytes()
    if len(raw) < 24:
        raise ValueError("File too small to be a valid .pcap")

    magic = raw[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise ValueError(f"Unsupported pcap magic: {magic.hex()} (use standard libpcap format)")

    _ver_maj, _ver_min, _tz, _sig, _snaplen, network = struct.unpack(endian + "HHIIII", raw[4:24])
    pos = 24
    total_pkts = 0
    flow_counter: Counter[str] = Counter()
    extracted: list[tuple[int, int, str, bytes]] = []

    while pos + 16 <= len(raw):
        _ts_sec, _ts_usec, incl_len, _orig_len = struct.unpack(endian + "IIII", raw[pos : pos + 16])
        pos += 16
        if pos + incl_len > len(raw):
            break
        pkt = raw[pos : pos + incl_len]
        pos += incl_len
        total_pkts += 1

        # Strip L2 header
        if network == 1:  # Ethernet
            if len(pkt) < 14:
                continue
            eth_type = struct.unpack(">H", pkt[12:14])[0]
            ip_off = 14
            if eth_type == 0x8100 and len(pkt) >= 18:  # VLAN
                eth_type = struct.unpack(">H", pkt[16:18])[0]
                ip_off = 18
            if eth_type != 0x0800:
                continue
            ip_pkt = pkt[ip_off:]
        elif network == 113:  # Linux SLL
            if len(pkt) < 16 or struct.unpack(">H", pkt[14:16])[0] != 0x0800:
                continue
            ip_pkt = pkt[16:]
        elif network in (12, 101):  # Raw IP
            ip_pkt = pkt
        else:
            continue

        if len(ip_pkt) < 20 or (ip_pkt[0] >> 4) != 4:
            continue
        ihl = (ip_pkt[0] & 0x0F) * 4
        ip_total_len = struct.unpack(">H", ip_pkt[2:4])[0]
        ip_pkt = ip_pkt[:ip_total_len]
        proto = ip_pkt[9]
        l4 = ip_pkt[ihl:]

        if proto == 6 and len(l4) >= 20:  # TCP
            sport, dport = struct.unpack(">HH", l4[:4])
            data_off = ((l4[12] >> 4) & 0x0F) * 4
            payload = l4[data_off:]
            pname = "TCP"
        elif proto == 17 and len(l4) >= 8:  # UDP
            sport, dport, ulen, _uchk = struct.unpack(">HHHH", l4[:8])
            payload = l4[8:ulen]
            pname = "UDP"
        else:
            continue

        if not payload:
            continue

        lo_p, hi_p = sorted((sport, dport))
        flow_counter[f"{pname} port {lo_p} <-> {hi_p}"] += 1
        if filter_port is not None and filter_port not in (sport, dport):
            continue
        direction = "C->S" if dport == lo_p else "S->C"
        extracted.append((sport, dport, direction, payload))

    return total_pkts, network, flow_counter, extracted


def main() -> int:
    parser = argparse.ArgumentParser(description="解析标准 .pcap 会话分布并提取应用层二进制载荷 Hex")
    parser.add_argument("pcap", help="输入 .pcap 文件路径")
    parser.add_argument("--port", type=int, help="仅筛选包含指定 TCP/UDP 端口的会话载荷")
    parser.add_argument("--direction", choices=["all", "C->S", "S->C"], default="all", help="筛选请求或响应方向")
    parser.add_argument("--dump-hex", help="将提取出的 Payload 每行一条 Hex 写入指定路径（例如 scripts/tmp_frames.hex）")
    parser.add_argument("--preview", type=int, default=5, help="终端预览前 N 条非空载荷（硬限 12）")
    args = parser.parse_args()

    p = Path(args.pcap)
    if not p.is_file():
        print(f"[ERROR] PCAP not found: {p}", file=sys.stderr)
        return 1

    total_pkts, link_type, flows, items = parse_pcap_payloads(p, filter_port=args.port)
    if args.direction != "all":
        items = [x for x in items if x[2] == args.direction]

    print(f"=== [PCAP EXTRACT SUMMARY: {p.name}] ===")
    print(f"Total Raw Packets   : {total_pkts} (LinkType={link_type})")
    print(f"Non-empty Payloads  : {len(items)} (filter_port={args.port}, direction={args.direction})")
    print("Top Active Flows    :")
    for fl, cnt in flows.most_common(8):
        print(f"  - {fl}: {cnt} payload frames")

    preview_n = min(max(1, args.preview), 12)
    print(f"\n=== [FIRST {min(preview_n, len(items))} PAYLOAD PREVIEWS (max 36B shown)] ===")
    for idx, (sp, dp, dirc, pay) in enumerate(items[:preview_n]):
        hx = pay[:36].hex(" ")
        suf = " ..." if len(pay) > 36 else ""
        print(f"#{idx:04d} [{dirc} {sp}->{dp} | {len(pay):3d}B]: {hx}{suf}")

    if args.dump_hex:
        out_p = Path(args.dump_hex)
        if "target" in out_p.parts:
            print("[BLOCKED] Cannot dump into read-only target/ directory; write to scripts/ instead.", file=sys.stderr)
            return 1
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text("\n".join(x[3].hex() for x in items) + "\n", encoding="utf-8")
        print(f"\n[OK] Exported {len(items)} hex frames to {out_p.as_posix()} -> run `python wrappers/pcap_digest.py {out_p.as_posix()}` next.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
