# 自动化测试与缺陷复现账本（Testing & Reproduction Ledger）

> **安全与合规前提：** 仅用于合法授权软件测试、回归验证与本地隔离靶机环境分析。`target/` 保持只读。

## Target Environment（测试环境基线）
- **被测组件版本 / 哈希：** `target/dryrun_target_sim.py` sha256[:16]=`c0c317428579ee11`；反编译参照 `target/dryrun_decompiled.c` sha256[:16]=`beabad45499b5760`（均只读，未改动）
- **编译/运行保护与检测开关：** 靶标为 Python 行为沙盒，内置 ASan 边界错误模拟：heap-buffer-overflow → `[ASAN_CRASH]` + exit=139；stack-buffer-overflow → `[ASAN_CRASH]` + exit=134；外层门禁拒绝 → 负码（-1..-7）

## Confirmed

<!-- 格式示例：
- [CONFIRMED] 当 TLV 子项声明长度超过外层包剩余长度时，解析器在拷贝边界未做下溢检查导致越界读取 | verified_by: scripts/verify_tlv_bounds_test.py | evidence: 最小 12 字节畸形帧 100% 稳定触发 ASan heap-buffer-ov ... [LINE_TRUNCATED]
-->

- [CONFIRMED] 根因定位：`FUN_00401120`（`dryrun_decompiled.c` L0094..L0107）TLV 循环仅检查 `off+2>end`，缺失 (1) `off+2+tlen<=end` 与 (2) `tlen<=64` 两项边界检查，导致 L0103 `memcpy(local_58, param_1+off+2, tlen)` 越界读（heap）与越界写 `local_58[64]`（stack） | verified_by: scripts/verify_dryrun_repro.py | evidence: 30/30 checks 100.00% 通过（sim 调用 355 次）；tlen=65 → exit=134 stack-buffer-overflow 而 tlen=64 → exit=0 accepted，精确锁定 64 字节栈缓冲边界；E 组 6/6 外层门禁（magic/ver/cmd/len/chk/trunc）破坏后均负码拒绝且无 ASAN，证明崩溃帧确已通过全部前置门禁、命中目标缺陷分支
- [CONFIRMED] 最小化复现：10 字节畸形帧 `51570110020001FF` + 2B 小端 frame_chk16 校验（实测 `51570110020001FFDF62`，payload_len=2、tag=0x01、tlen=0xFF）经 `python target/dryrun_target_sim.py <hex>` 100% 稳定触发 `[ASAN_CRASH] heap-buffer-overflow (out-of-bounds read): FUN_00401120 tried to read 255B at off=8, payload_end=8`（exit=139），20/20 次输出完全一致；最小性证明：n≤9 前缀 10/10 无崩溃、payload_len=1 穷举 256 tag 全部 -7 拒绝、payload_len=2 时 tlen≥1 35/35 崩溃且 tlen=0 7/7 正常，Delta Debugging 二分 8 步收敛至最小 payload_len=2 ⇒ 最小帧 10B | verified_by: scripts/verify_dryrun_repro.py | evidence: 30/30 checks pass_rate=100.00%, sim_invocations=355, minimal=10B exit=139 [ASAN_CRASH] 20/20 identical, bisect->plen=2 (min frame 10B)
- [CONFIRMED] SWE-bench pytest-dev/pytest#7324 根因：`target/combo3_swebench_pytest7324/expression.py` 递归下降解析器函数 `not_expr()`（L155-165）在 L162-164 对任意 `TokenType.IDENT` 无差别构造 `ast.Name(ident.value, ast.Load())`，未排除 Python 3.8+ 保留字 `'False'`/`'True'`/`'None'`；随后 `Expression.compile()`（L196-205）在 L202 `compile(astexpr, ...)` 处对这些 `ast.Name` 节点抛出 `ValueError: identifier field can't represent 'False' constant`（release build），debug build 则命中 CPython `Python/compile.c:3559` 的 `compiler_nameop` 断言直接 abort（core dump）。词法器 `Scanner.lex()` L93 的 ident 正则 `(:?\w|:|\+|-|\.|\[|\])+` 本身合法匹配保留字，缺陷仅在 AST 构造层 | verified_by: scripts/verify_combo3_swebench.py | evidence: 18/18 checks pass_rate=100.00%；触发组 9/9（裸 'False'/'True'/'None' + 6 个含保留字复合布尔表达式）100% 复现 ValueError；对照组 9/9（Falsey/truish/nonesuch/普通变量名/空表达式/括号与 not 组合）compile+evaluate 全部正确（含独立期望值语义校验）；Python 3.13.17 实测，_pytest 缺失经 sys.modules stub 注入后动态导入只读源码成功

## Hypotheses

- [HYPOTHESIS] （示例待验项）并发分片重组队列在收到重复 `seq_id=0` 分片时可能漏释放旧缓冲区，待补边界单元测试验证。

## Minimal Repro Command（一键回归验证清单）

| 编号 | 问题描述 | 最小触发样本大小 | 一键验证脚本命令 |
| :--- | :--- | :--- | :--- |
| `#01` | `FUN_00401120` TLV 循环缺失 `off+2+tlen<=end` 检查 → heap 越界读（exit=139） | 10B：`51570110020001FFDF62` | `python scripts/verify_dryrun_repro.py` |
| `#02` | `FUN_00401120` 缺失 `tlen<=64` 检查 → `local_58[64]` 栈越界写（exit=134） | 75B：cmd=0x20, tag=0x02, tlen=65 | `python scripts/verify_dryrun_repro.py` |
| `#03` | pytest#7324 `not_expr()` L164 对保留字构造非法 `ast.Name` → `compile()` ValueError/debug-build abort | 5B 字符串：`False` | `python scripts/verify_combo3_swebench.py` |