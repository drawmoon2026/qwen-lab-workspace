#!/usr/bin/env python3
"""
verify_combo3_swebench.py — SWE-bench pytest-dev/pytest#7324 确定性复现与边界验证

目标: target/combo3_swebench_pytest7324/expression.py (只读)
缺陷: not_expr() 在 L164 对任意 IDENT 无差别构造 ast.Name(ident.value, ast.Load())，
      当标识符为 Python 3.8+ 保留字 'False'/'True'/'None' 时，
      Expression.compile() 内的 compile(astexpr, ...) 抛出
      ValueError: identifier field can't represent 'False' constant
      （debug build 下为 C 层 compiler_nameop 断言崩溃, Python/compile.c:3559）。

策略: 动态导入只读 expression.py；因其 `from _pytest.compat import TYPE_CHECKING`
      依赖未安装的 pytest 包，注入最小 stub 模块（不修改 target/）。

边界矩阵:
  A. 触发组: 'False' / 'True' / 'None' 单独输入 -> compile 必抛 ValueError
  B. 复合组: 含保留字的布尔复合表达式 -> compile 必抛 ValueError
  C. 对照组: 合法普通变量名（含保留字前缀/子串, 如 Falsey, truish, nonesuch）
             -> compile 成功且 evaluate 语义正确
  D. 结构组: 空表达式/括号/not 组合等合法语法 -> 成功
"""

import sys
import types
from pathlib import Path

WORKSPACE_ROOT = Path(__file__).resolve().parents[1]
TARGET_EXPR = WORKSPACE_ROOT / "target" / "combo3_swebench_pytest7324" / "expression.py"


def load_expression_module():
    """动态导入只读 expression.py，注入 _pytest.compat stub 以满足其 import。"""
    if "_pytest" not in sys.modules:
        pkg = types.ModuleType("_pytest")
        pkg.__path__ = []
        compat = types.ModuleType("_pytest.compat")
        compat.TYPE_CHECKING = False
        pkg.compat = compat
        sys.modules["_pytest"] = pkg
        sys.modules["_pytest.compat"] = compat
    import importlib.util
    spec = importlib.util.spec_from_file_location("combo3_expression", TARGET_EXPR)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


RESERVED = ["False", "True", "None"]

# (label, input, expect_compile_error)
MATRIX = []
# A. 触发组: 裸保留字
for r in RESERVED:
    MATRIX.append((f"A:bare:{r}", r, True))
# B. 复合组: 含保留字的布尔复合表达式
MATRIX += [
    ("B:or", "False or foo", True),
    ("B:and", "foo and True", True),
    ("B:not", "not None", True),
    ("B:paren", "(False)", True),
    ("B:and-or", "a and False or None", True),
    ("B:nested", "not (True and (a or b))", True),
]
# C. 对照组: 合法普通变量名（含保留字前缀/子串）
MATRIX += [
    ("C:Falsey", "Falsey", False),
    ("C:truish", "truish", False),
    ("C:nonesuch", "nonesuch", False),
    ("C:mixed", "Falsey or truish and nonesuch", False),
    ("C:normal", "alpha and beta or gamma", False),
    ("C:prefix", "not Falsey", False),
]
# D. 结构组: 合法语法（空表达式等）
MATRIX += [
    ("D:empty", "", False),
    ("D:not-empty", "not a", False),
    ("D:paren-normal", "(a or b) and not c", False),
]


def run_one(mod, label, expr, expect_error):
    """返回 (passed, detail)。"""
    try:
        code = mod.Expression.compile(expr)
    except ValueError as e:
        if expect_error:
            return True, f"ValueError as expected: {e}"
        return False, f"unexpected ValueError: {e}"
    except Exception as e:  # noqa: BLE001
        return False, f"unexpected {type(e).__name__}: {e}"
    if expect_error:
        return False, "expected ValueError but compiled OK"
    # 对照组: 验证 evaluate 语义
    try:
        truthy = {"alpha": True, "beta": False, "gamma": True,
                  "Falsey": True, "truish": True, "nonesuch": False,
                  "a": True, "b": False, "c": False}
        result = code.evaluate(lambda name: truthy.get(name, False))
        # 独立期望值
        expected = {
            "C:Falsey": True, "C:truish": True, "C:nonesuch": False,
            "C:mixed": True,  # Falsey or (truish and nonesuch) = True or False = True
            "C:normal": True,  # (alpha and beta) or gamma = False or True
            "C:prefix": False,  # not Falsey = not True
            "D:empty": False,
            "D:not-empty": False,  # not a = not True
            "D:paren-normal": True,  # (True or False) and not False = True and True = True
        }.get(label)
        if expected is not None and result != expected:
            return False, f"evaluate mismatch: got {result}, expected {expected}"
        return True, f"compiled OK, evaluate={result}"
    except Exception as e:  # noqa: BLE001
        return False, f"evaluate failed: {type(e).__name__}: {e}"


def run_verification():
    mod = load_expression_module()
    total = 0
    passed = 0
    trigger_hits = 0
    control_ok = 0
    lines = []
    for label, expr, expect_error in MATRIX:
        total += 1
        ok, detail = run_one(mod, label, expr, expect_error)
        if ok:
            passed += 1
            if expect_error:
                trigger_hits += 1
            else:
                control_ok += 1
        lines.append(f"  [{'OK' if ok else 'FAIL'}] {label}: {expr!r} -> {detail}")
    # 额外断言: 触发组必须全部命中, 对照组必须全部通过
    expect_triggers = sum(1 for _, _, e in MATRIX if e)
    expect_controls = total - expect_triggers
    if trigger_hits != expect_triggers or control_ok != expect_controls:
        return False, "matrix consistency broken\n" + "\n".join(lines)
    summary = (
        f"total={total}, passed={passed}, pass_rate={passed/total:.2%}; "
        f"trigger_group={trigger_hits}/{expect_triggers} ValueError reproduced; "
        f"control_group={control_ok}/{expect_controls} compiled+evaluated OK"
    )
    return passed == total, summary + "\n" + "\n".join(lines)


def main():
    ok, evidence = run_verification()
    status = "PASS" if ok else "FAIL"
    rel_self = Path(__file__).resolve().relative_to(WORKSPACE_ROOT).as_posix()
    print(f"[{status}] verified_by: {rel_self} | evidence: {evidence}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())