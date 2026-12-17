# 逆向分析与内存调试账本（Findings Ledger）

> **准入铁律：** 任何未附带可运行验证脚本与实测输出的推测，一律只能放在 `## Hypotheses`！写入 `## Confirmed` 后必须执行 `python wrappers/ledger_guard.py`。

## Confirmed

<!-- 格式规范（单行或多行缩进均可，必须含 verified_by 与 evidence）：
- [CONFIRMED] <函数/地址/结构体结论> | verified_by: scripts/verify_crc.py | evidence: 200/200 组样本校验和 100% 匹配 CRC16-CCITT (poly=0x1021, init=0xFFFF)
-->

- [CONFIRMED] `FUN_00401040` 已还原为帧尾 16-bit 校验算法（建议重命名 `frame_chk16`）：初值 `0x5A5A`，对每字节依次执行 `c = rotl16(c,3)` → `c ^= b` → `c = (c + 0x1337) & 0xFFFF`（16-bit 模运算，纯字节序无关的顺序处理）；帧尾 2 字节按小端序 `frame[-2] | (frame[-1] << 8)` 与对前 N-2 字节的计算值比对（对应 `FUN_00401120` L0085-L0086） | verified_by: scripts/verify_dryrun_checksum.py | evidence: evaluated=200, passed=200, pass_rate=100.00%, struct_ok=200/200, bad_frames=[]

## Hypotheses

- [HYPOTHESIS] （示例待验项）函数 `sub_4012A0` 包含 `0x9E3779B9` 魔数常量，疑似 TEA/XTEA 变体轮运算，待提取输入输出向量用脚本核对轮数与字节序。

## Symbol & Offset Map（符号与偏移速查表）

| 原始地址 / 偏移 | 建议重命名 | 状态 (`Hyp`/`Conf`) | 作用简述与关联验证脚本 |
| :--- | :--- | :--- | :--- |
| `0x00401040` | `frame_chk16` | `Conf` | 帧尾 16-bit 校验：init=0x5A5A，逐字节 rotl16(3)→XOR→+0x1337；scripts/verify_dryrun_checksum.py 200/200 通过 |
| `0x00401120` | `frame_ingress_dispatcher` | `Hyp` | 核心入帧分发器：magic 0x5157 / ver 0x01 / cmd∈{0x10,0x20,0x30} / LE16 len@off4 / TLV 循环（含 L0101 越界写缺陷）；待独立 fuzz 验证 |
| `0x00401090` | `cmd_filter` | `Hyp` | 命令白名单过滤（0x10/0x20/0x30）；待验证 |
| `0x00401020` | `telemetry_accum` | `Hyp` | 遥测累加器（DAT_00404004 += param）；待验证 |