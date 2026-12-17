# 黄金轨迹范例：二进制私有协议包头与 TLV 边界拆解（Few-Shot Reference）

- **Trace ID:** `trace-001-tlv-protocol`
- **适用场景：** `packet_analysis`（未知二进制流量的帧头长度与校验推导）

## 标准动作示范（供 `Qwen3-Coder-30B-A3B` 对齐节奏）

1. **Step 1 — 低噪音统计（不裸读全文件）：**
   - 执行：`python wrappers/pcap_digest.py target/demo_frames.hex --preview 5 --slice-bytes 24`
   - 观测摘要：共 600 条样本，帧长 `14B ~ 96B`；`off[0]=0xaa, off[1]=0x55` 在 100% 样本中恒定。

2. **Step 2 — 提出假设并首轮脚本实测：**
   - 假设 H1：`off[2..3]` 为 `uint16_le` 整包总长度。
   - 动作：编写 `scripts/verify_header_len.py` 遍历 600 条样本断言 `val == len(frame)`。
   - 实测纠偏：600 条全部差恒定常数 `6`（`len(frame) - val == 6`）。

3. **Step 3 — 修正假设并二次全量验真（有效试错闭环）：**
   - 修正假设 H1'：`off[2..3]` 为 `uint16_le` **Payload 长度**（扣除 `4B` 头部 + `2B` 尾部校验，恰好 `6B`）。
   - 动作：更新 `scripts/verify_header_len.py` 断言 `4 + payload_len + 2 == len(frame)` 并校验内部 TLV 长度累加等于 `payload_len`。
   - 输出：`[PASS] verified_by: scripts/verify_header_len.py | evidence: evaluated=600, passed=600, pass_rate=100.00%`

4. **Step 4 — 证据落账与校验收尾：**
   - 将输出写入 `notes/protocol.md` 的 `## Confirmed` 区。
   - 执行 `python wrappers/ledger_guard.py` -> `PASSED`。
   - 更新 `notes/task_state.md` 下一棒目标为“推导末尾 2B 校验算法”，执行 **Session Reset**。
