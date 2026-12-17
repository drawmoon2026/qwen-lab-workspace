#!/usr/bin/env python3
"""
ledger_guard.py - 账本准入校验器（防“幻觉垃圾场” / Memory Poisoning）

规则：
在 `notes/findings.md`、`notes/protocol.md`、`notes/repro_notes.md` 的 `## Confirmed` 区块中，
每一条正式结论（以 `- [CONFIRMED]` 开头的条目）必须满足：
1. 包含 `verified_by: scripts/<script_name>` 且该脚本文件在磁盘上真实存在；
2. 包含 `evidence:` 字段（非空运行结果摘要，如样本通过率、断点寄存器值或测试结果）。

未通过校验的猜测必须留在 `## Hypotheses` 区，严禁混入 `## Confirmed`。
"""

import argparse
from pathlib import Path
import re
import sys

CONFIRMED_HEADER_RE = re.compile(r"^##\s+Confirmed\b", re.IGNORECASE)
NEXT_H2_RE = re.compile(r"^##\s+")
ENTRY_RE = re.compile(r"^\s*-\s*\[CONFIRMED\]\s*(.+)")
VERIFIED_BY_RE = re.compile(r"verified_by:\s*([^\s|,;`]+)")
EVIDENCE_RE = re.compile(r"evidence:\s*(.+)")


def check_ledger_file(md_path: Path, workspace_root: Path) -> list[str]:
    errors: list[str] = []
    if not md_path.exists():
        return errors

    lines = md_path.read_text(encoding="utf-8", errors="replace").splitlines()
    in_confirmed = False
    in_html_comment = False
    in_code_fence = False
    current_entry_line = 0
    current_block: list[str] = []

    def flush_entry() -> None:
        if not current_block:
            return
        joined = " | ".join(current_block)
        v_match = VERIFIED_BY_RE.search(joined)
        e_match = EVIDENCE_RE.search(joined)
        if not v_match:
            errors.append(f"{md_path.name}:L{current_entry_line} 缺少 `verified_by: scripts/...` 字段")
        else:
            rel_script = v_match.group(1).strip()
            script_path = (workspace_root / rel_script).resolve()
            if not script_path.is_file():
                errors.append(
                    f"{md_path.name}:L{current_entry_line} 引用的验证脚本不存在: {rel_script}"
                )
        if not e_match or len(e_match.group(1).strip()) < 5:
            errors.append(f"{md_path.name}:L{current_entry_line} 缺少有效的 `evidence:` 运行输出摘要")

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("```"):
            in_code_fence = not in_code_fence
            continue
        if in_code_fence:
            continue
        if "<!--" in stripped:
            if "-->" not in stripped.split("<!--", 1)[1]:
                in_html_comment = True
            continue
        if in_html_comment:
            if "-->" in stripped:
                in_html_comment = False
            continue

        if CONFIRMED_HEADER_RE.match(line):
            in_confirmed = True
            continue
        if in_confirmed and NEXT_H2_RE.match(line):
            flush_entry()
            current_block = []
            in_confirmed = False
            continue
        if not in_confirmed:
            continue

        if ENTRY_RE.match(line):
            flush_entry()
            current_entry_line = idx
            current_block = [line.strip()]
        elif current_block and line.strip():
            current_block.append(line.strip())

    flush_entry()
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="校验 notes/ 账本中 Confirmed 条目的证据完整性")
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parents[1]),
        help="工作区根目录路径（默认自动推导）",
    )
    args = parser.parse_args()

    root = Path(args.root).resolve()
    notes_dir = root / "notes"
    if not notes_dir.is_dir():
        print(f"[ERROR] 未找到 notes 目录: {notes_dir}", file=sys.stderr)
        return 1

    all_errors: list[str] = []
    checked_files = []
    for name in ("findings.md", "protocol.md", "repro_notes.md"):
        p = notes_dir / name
        if p.exists():
            checked_files.append(name)
            all_errors.extend(check_ledger_file(p, root))

    if all_errors:
        print("=== [LEDGER GUARD: FAILED] ===")
        for err in all_errors:
            print(f"  [X] {err}")
        print("\n修正提示：未写脚本验真的推测请移至 `## Hypotheses`；已验真结论请补齐实际存在的 `verified_by:` 脚本与 `evidence:`。")
        return 1

    print(f"=== [LEDGER GUARD: PASSED] ({', '.join(checked_files)}) ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
