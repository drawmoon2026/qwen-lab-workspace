# 当前任务接力单（Session Relay State）

> **用法：** 每次跑完一个原子子任务、更新账本后，更新本文件并**清空/新开会话（Session Reset）**，让 `Qwen3-Coder-30B-A3B` 始终保持在 < 16K Token 的敏锐上下文内。

## 1. 当前活跃子目标（Active Sub-goal）
- **场景类别：** `[x] 逆向分析  [ ] 协议解析  [ ] 内存调试  [ ] 自动化测试  [ ] 缺陷复现`
- **本轮唯一目标（演练第 2 棒 / 共 3 棒）：** ✅ **已完成** — 分页精读 `target/dryrun_decompiled.c`，还原 `FUN_00401040` 帧尾 16-bit 校验算法与字节序，`scripts/verify_dryrun_checksum.py` 在 200 条样本上 100% 匹配，结论已落 `notes/findings.md` 的 `## Confirmed`。
- **成功退出判据：** ✅ 200/200 pass_rate=100.00%（struct_ok=200/200, bad_frames=[]）；✅ `python wrappers/ledger_guard.py` 返回 `PASSED`；✅ 重命名结论 `FUN_00401040 → frame_chk16` 已入账。

## 2. 上一轮已锁定锚点（Handover Anchors）
- 关联靶标（只读）：`target/dryrun_frames.hex`、`target/dryrun_decompiled.c`、`target/dryrun_target_sim.py`
- 关联账本：`notes/findings.md`（checksum 已转 `Conf`）、`notes/protocol.md`（帧结构全 `Conf`）
- 最新验证脚本：`scripts/verify_dryrun_checksum.py`（正式验真）
- **已锁定帧结构：** `0x00..0x01` magic=`0x5157` | `0x02` version=`0x01` | `0x03` cmd∈{0x10,0x20,0x30} | `0x04..0x05` payload_len=uint16_le | TLV@off6 | 帧尾 2B 校验=uint16_le
- **已锁定校验算法（frame_chk16 / 原 FUN_00401040）：** `init=0x5A5A`；逐字节 `c=rotl16(c,3) → c^=b → c=(c+0x1337)&0xFFFF`；覆盖范围=除末 2 字节外全帧；比对方式=`frame[-2] | frame[-1]<<8`（小端）
- **第 3 棒入口锚点：** `target/dryrun_decompiled.c` L0094..L0107（TLV 循环缺 `off+2+tlen<=end` 与 `tlen<=64` 边界检查 → `local_58[64]` 栈溢出）

## 3. 卡点与脱敏外援队列（Blocked / Escalation）
- **当前连续失败轮数：** `0 / 3`
- **待破局问题摘要：** 无

## 4. 下一步候选队列（Backlog — 供后续会话接力）
1. [ ] **演练第 3 棒（自动化测试与缺陷最小化复现）：** 利用已还原的 `frame_chk16` 为畸形 TLV 帧生成合法校验和，构造最小字节数溢出帧打向 `target/dryrun_target_sim.py`，按 Delta Debugging 二分定位最小触发输入，证据落 `notes/repro_notes.md`。
2. [ ] 归档本次「算法还原 → 全量验真」黄金轨迹至 `traces/`。
