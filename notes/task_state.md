# 当前任务接力单（Session Relay State）

## 1. 当前活跃子目标（Active Sub-goal）
- **立即落账指令（无需重复跑 pcap_extract）：** `scripts/verify_combo2_pcap.py` 已 100% 验证通过！请第 1 步直接运行 `python scripts/verify_combo2_pcap.py` 获取 `[PASS]` 证据输出并读取 `notes/protocol.md`；第 2 步立即在 `notes/protocol.md` 的 `## Confirmed` 区追加写入 Modbus/TCP（端口 502）7B MBAP 结构与 50/50 帧分类结论（保留已有 Confirmed 条目），完成 `ledger_guard.py` 交卷。
