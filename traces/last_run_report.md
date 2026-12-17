# 短会话接力闭环实测报告（Relay Execution Report）

- **主力模型：** `Qwen/Qwen4-35B-A3B`（魔搭免费在线池 3B 激活 MoE，高峰期自动平滑借道同平台 `Qwen/Qwen3.8-Flash-Next`）
- **全部接力完成：** `YES (3 / 3 棒 100% 闭环通过)`
- **账本守卫终验：** `=== [LEDGER GUARD: PASSED] (findings.md, protocol.md, repro_notes.md) ===`
- **只读现场完整性：** `target/` 原始样本与沙盒零修改（SHA256 完整一致）
- **总计消耗 API 调用次数：** `53` 次（仅占每日 `2,000` 次免费额度的 **`2.65%`**！）

## 分棒执行明细（每棒结束均已强制 Session Reset 清空上下文）

| 棒次 ID | 场景 | 状态 | 验证脚本 | 实测核心成果与证据摘要 |
| :--- | :--- | :---: | :--- | :--- |
| `relay-1-packet-header` | 协议抓包解析 | `PASS` | `scripts/verify_dryrun_header.py` | 200/200 样本 100% 解码；用统计消歧确认 `uint16_le` 长度（LE 200/200 vs BE 20/200），370 个 TLV 零残留切分 |
| `relay-2-reverse-checksum` | 逆向伪代码还原 | `PASS` | `scripts/verify_dryrun_checksum.py` | `bin_slice.py` 分页定位 `FUN_00401040`（重命名 `frame_chk16`），还原 `rotl16(3)->XOR->+0x1337` 算法，200/200 抓包帧校验 100% 命中 |
| `relay-3-defect-repro` | 自动化测试与缺陷复现 | `PASS` | `scripts/verify_dryrun_repro.py` | 30/30 检查项 100% 通过（355 次沙盒实测）：同时找出 **10B 最小堆越界读帧**（`51570110020001FFDF62`, exit=139）与 **75B 栈溢出边界帧**（`tlen=65` vs `64`, exit=134），并用二分法严格证明 10B 最小性 |
