# 短会话接力闭环实测报告（Relay Execution Report）

- **主力模型：** `Qwen/Qwen4-35B-A3B`
- **全部接力完成：** `YES (100%)`
- **总计消耗 API 调用次数：** `6` 次（占 2,000 次/天免费额度比例：`0.30%`）
- **累计 Token 消耗：** Prompt `32735` + Completion `3313`

## 分棒执行明细（每棒结束均已强制 Session Reset）

| 棒次 ID | 状态 | API 调用次数 | 归档轨迹 | 写入账本的 Confirmed 证据条目 |
| :--- | :--- | :---: | :--- | :--- |
| `relay-custom-single` | `PASS` | `6` | `traces/runs/relay-custom-single.json` | - [CONFIRMED] 该 pcap 50 帧 Modbus 流量三分类互斥且全覆盖（classified == total == 50）：A 类合规标准帧 30（MBAP 自洽且请求/响应语义正确）；B 类异常响应帧 14（S->C 且 FC&0x80，ExcCode 域 {5:5, 6:5, 11:4}，其中 B1 标准变体 FC=0x88/ExcCode=0x0B 共 4 帧、B2 非标准变体 FC=0x81/ExcCode=0x06+尾随 0x00 共 10 帧）；C 类畸形 Fuzz 探测帧 6（C1 长度溢出 2：451B=11B 块重复 41 次且声明 lf=0x8804>>451、C2 proto_id 伪造 0x0010 共 2、C3 响应侧长度截断 2：len=14 但 lf=5），另有 4 条 C->S 畸形帧被服务端丢弃（c2s_malformed_dropped=4），C 类全部零响应 | verified_by: scripts/verify_combo2_pcap.py | evidence: evaluated=50, classified=50/50 (100%), cat_A_standard=30, cat_B_exception_resp=14 (codes={5: 5, 6: 5, 11: 4}), cat_C_fuzz={'len_overflow': 2, 'proto_id_fuzz': 2, 'len_mismatch': 2} (total=6), c2s_malformed_dropped=4 |
