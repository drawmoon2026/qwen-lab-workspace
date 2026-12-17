#!/usr/bin/env python3
"""
elf_slice.py - 跨平台 ELF 二进制低噪音符号/字符串探测与受控函数反汇编器（输出防洪堤）

基于 pyelftools + capstone，无需本机安装 IDA/Ghidra/objdump 即可在 Windows & Linux 下直接逆向 ELF：
1. `--info`：输出架构、PIE/入口点、关键段、函数符号表与可读字符串锚点（单次硬限 ≤ 80 行）；
2. `--disasm <symbol_or_vaddr>`：分页反汇编指定函数或虚拟地址，单次硬限 ≤ 70 条指令，带调用符号注解。
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

HARD_INSN_CAP = 70


def collect_symbols(elf: ELFFile) -> tuple[dict[str, tuple[int, int]], dict[int, str]]:
    by_name: dict[str, tuple[int, int]] = {}
    by_addr: dict[int, str] = {}

    for sec in elf.iter_sections():
        if isinstance(sec, SymbolTableSection):
            for sym in sec.iter_symbols():
                name = sym.name
                addr = sym["st_value"]
                size = sym["st_size"]
                if name and addr > 0:
                    by_name[name] = (addr, size)
                    by_addr[addr] = name

    # 解析 PLT 外部函数名（粗略按 .plt.sec / .plt 条目映射重定位）
    for rel_name in (".rela.plt", ".rel.plt"):
        rel_sec = elf.get_section_by_name(rel_name)
        plt_sec = elf.get_section_by_name(".plt.sec") or elf.get_section_by_name(".plt")
        if rel_sec and plt_sec:
            symtab = elf.get_section(rel_sec["sh_link"])
            plt_base = plt_sec["sh_addr"]
            has_plt_sec = elf.get_section_by_name(".plt.sec") is not None
            step = 16
            base_off = 0 if has_plt_sec else 16
            for idx, rel in enumerate(rel_sec.iter_relocations()):
                sym = symtab.get_symbol(rel["r_info_sym"])
                if sym and sym.name:
                    p_addr = plt_base + base_off + idx * step
                    tag = f"{sym.name}@plt"
                    by_name[tag] = (p_addr, 16)
                    by_addr[p_addr] = tag
    return by_name, by_addr


def extract_rodata_strings(elf: ELFFile, limit: int = 25) -> list[tuple[int, str]]:
    results: list[tuple[int, str]] = []
    for sec_name in (".rodata", ".data"):
        sec = elf.get_section_by_name(sec_name)
        if not sec:
            continue
        base = sec["sh_addr"]
        data = sec.data()
        for m in re.finditer(rb"[\x20-\x7e]{4,}", data):
            s = m.group(0).decode("ascii", errors="ignore")
            results.append((base + m.start(), s[:90]))
            if len(results) >= limit:
                return results
    return results


def vaddr_to_bytes(elf: ELFFile, vaddr: int, size: int) -> bytes:
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_LOAD":
            start = seg["p_vaddr"]
            end = start + seg["p_filesz"]
            if start <= vaddr < end:
                off = vaddr - start
                return seg.data()[off : off + min(size, end - vaddr)]
    return b""


def main() -> int:
    parser = argparse.ArgumentParser(description="ELF 符号锚点摘要与分页反汇编器")
    parser.add_argument("elf", help="目标 ELF 二进制路径")
    parser.add_argument("--info", action="store_true", help="输出 ELF 基本信息、函数表与 .rodata 字符串锚点")
    parser.add_argument("--disasm", help="按函数名（如 main）或十六进制虚拟地址（如 0x11a9）反汇编")
    parser.add_argument("--skip", type=int, default=0, help="跳过前 N 条指令（用于长函数翻页，默认 0）")
    parser.add_argument("--limit", type=int, default=55, help=f"单次展示指令条数（默认 55，硬上限 {HARD_INSN_CAP}）")
    args = parser.parse_args()

    path = Path(args.elf)
    if not path.is_file():
        print(f"[ERROR] ELF not found: {path}", file=sys.stderr)
        return 1

    with path.open("rb") as f:
        elf = ELFFile(f)
        arch = elf.get_machine_arch()
        entry = elf.header["e_entry"]
        by_name, by_addr = collect_symbols(elf)

        if args.info or not args.disasm:
            print(f"=== [ELF DIGEST: {path.name}] ===")
            print(f"Arch: {arch} | Type: {elf.header['e_type']} | Entry: 0x{entry:x}")
            funcs = [
                (addr, sz, nm)
                for nm, (addr, sz) in by_name.items()
                if not nm.startswith("_") or nm in ("_start",) or "@plt" in nm
            ]
            funcs.sort()
            print(f"\n--- Symbols / PLT Imports (showing {min(len(funcs), 35)} of {len(funcs)}) ---")
            for addr, sz, nm in funcs[:35]:
                print(f"  0x{addr:08x} (size={sz:4d}): {nm}")
            strs = extract_rodata_strings(elf, limit=20)
            print(f"\n--- Strings in .rodata/.data (top {len(strs)}) ---")
            for s_addr, s_val in strs:
                print(f"  0x{s_addr:08x}: {s_val!r}")
            return 0

        target_spec = args.disasm.strip()
        if target_spec in by_name:
            start_addr, sym_size = by_name[target_spec]
            read_len = sym_size if sym_size > 0 else 512
        else:
            start_addr = int(target_spec, 16) if target_spec.startswith("0x") else int(target_spec)
            sym_size = 0
            read_len = 640

        code = vaddr_to_bytes(elf, start_addr, max(read_len, 640))
        if not code:
            print(f"[ERROR] Virtual address 0x{start_addr:x} not mapped in PT_LOAD segments.", file=sys.stderr)
            return 1

        mode = CS_MODE_64 if arch == "x64" else CS_MODE_32
        md = Cs(CS_ARCH_X86, mode)
        insns = list(md.disasm(code, start_addr))
        if sym_size > 0:
            insns = [i for i in insns if i.address < start_addr + sym_size]

        total = len(insns)
        skip = max(0, args.skip)
        lim = min(max(1, args.limit), HARD_INSN_CAP)
        window = insns[skip : skip + lim]

        print(
            f"=== [DISASM: {target_spec} @ 0x{start_addr:x} | insns {skip + 1}..{skip + len(window)} of {total}] ==="
        )
        for ins in window:
            b_hex = ins.bytes.hex()
            note = ""
            if ins.mnemonic in ("call", "jmp") and ins.op_str.startswith("0x"):
                try:
                    t_addr = int(ins.op_str, 16)
                    if t_addr in by_addr:
                        note = f"  ; <{by_addr[t_addr]}>"
                except ValueError:
                    pass
            print(f"  0x{ins.address:06x}: {b_hex:<18s} {ins.mnemonic:<7s} {ins.op_str}{note}")

        if skip + len(window) < total:
            rem = total - (skip + len(window))
            print(f"\n[TRUNCATED: {rem} more instructions. Next page: --disasm {target_spec} --skip {skip + lim}]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
