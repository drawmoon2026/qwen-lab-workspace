#!/usr/bin/env python3
"""
_template_verify.py - 验证脚本标准骨架（复制到 scripts/verify_<topic>.py 后修改）

要求：
1. 只读访问 `target/` 下的样本或被测对象，严禁修改 `target/`。
2. 必须包含实质性的断言/统计校验（防止空壳 sys.exit(0) 假阳性）。
3. 结束时打印单行 `[EVIDENCE]` 摘要，直接粘贴入 `notes/*.md` 的 `Confirmed` 区。
"""

from pathlib import Path
import sys

WORKSPACE_ROOT = Path(__file__).resolve().parents[1]
TARGET_DIR = WORKSPACE_ROOT / "target"


def run_verification() -> tuple[bool, str]:
    # TODO: 在此编写针对协议样本、状态机边界或调试导出的确定性校验逻辑
    total_samples = 0
    passed_samples = 0

    if total_samples == 0:
        return False, "No samples evaluated (empty verification guard triggered)"

    pass_rate = passed_samples / total_samples
    summary = f"evaluated={total_samples}, passed={passed_samples}, pass_rate={pass_rate:.2%}"
    return passed_samples == total_samples, summary


def main() -> int:
    ok, evidence = run_verification()
    status = "PASS" if ok else "FAIL"
    rel_self = Path(__file__).resolve().relative_to(WORKSPACE_ROOT).as_posix()
    print(f"[{status}] verified_by: {rel_self} | evidence: {evidence}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
