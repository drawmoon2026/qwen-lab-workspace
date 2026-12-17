# 协议抓包解析与状态机账本（Protocol Ledger）

> **准入铁律：** 严禁凭单条报文肉眼猜测直接定稿字段。必须经全量样本解析脚本统计通过率后，方可写入 `## Confirmed`。

## Frame Layout Draft（当前报文结构视图）

> 样本源：`target/dryrun_frames.hex`（200 条只读帧，帧长 8B..46B）
> 探测入口：`python wrappers/pcap_digest.py target/dryrun_frames.hex`
> 全量验真：`python scripts/verify_dryrun_header.py`（辅助探索脚本：`scripts/analyze_dryrun_frames.py`）

| Offset (Byte) | Size | Field Name | Endian | 状态 (`Hyp`/`Conf`) | 取值范围 / 说明 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0x00` | `2B` | `magic` | 固定序 `51 57` | `Conf` | 全 200 条恒为 `0x5157`（ASCII "QW"），无例外 |
| `0x02` | `1B` | `version` | - | `Conf` | 全 200 条恒为 `0x01` |
| `0x03` | `1B` | `cmd` | - | `Conf` | 命令字集合 `{0x10, 0x20, 0x30}`；实测计数 0x10=65 / 0x20=69 / 0x30=66 |
| `0x04` | `2B` | `payload_len` | **LE** | `Conf` | `uint16_le`，语义 = 帧长 − 8（不含 6B 包头 + 2B 尾校验）；实测域 0..38B；LE 解释 200/200 命中，BE 解释仅 20/200（即高字节恒 0 的退化子集），字节序判定明确 |
| `0x06` | `payload_len` | `payload` | - | `Conf` | 内部为 TLV 链，见下 |
| `0x06+n` | `1B` | `tlv.tag` | - | `Conf` | 观测集合 `{0x01, 0x02, 0x05, 0x0A}`（计数 92/99/102/77，共 370 个 TLV） |
| `0x07+n` | `1B` | `tlv.len` | - | `Conf` | value 长度，观测域 1..12B；`tag+len+val` 紧密排布，无对齐填充 |
| `0x09+n` | `tlv.len` | `tlv.val` | - | `Conf` | 原样字节，本棒不解析语义 |
| `len-2` | `2B` | `checksum_tail` | LE（待证） | `Hyp` | 边界已确认：位于帧末 2B，`len(frame) == 6 + payload_len + 2`；200 条中出现 180 种不同取值，**校验算法留待第 2 棒**（对照 `target/dryrun_decompiled.c` 中 `FUN_00401040`） |

**边界关系结论：** 包头固定 6B（magic 2B + version 1B + cmd 1B + payload_len 2B LE），payload 紧随其后且长度由 `0x04..0x05` 声明，TLV 链从 `0x06` 起严格首尾相接并**恰好填满** payload（剩余未解析字节 = 0），帧末 2B 为校验尾，不参与 payload 长度计数。

## Confirmed

- [CONFIRMED] 偏移 0x00..0x01 为固定魔数 0x5157（ASCII "QW"），偏移 0x02 为版本字节恒 0x01，偏移 0x03 为命令字且值域收敛于 {0x10, 0x20, 0x30} | verified_by: scripts/verify_dryrun_header.py | evidence: evaluated=200, passed=200, pass_rate=100.00%, magic=0x5157@0x00, version=0x01@0x02, cmd_domain=['0x10','0x20','0x30'], cmd_counts={16:65, 32:69, 48:66}
- [CONFIRMED] 偏移 0x04..0x05 为小端 uint16 payload 长度字段，语义满足 len(frame) == 6 + payload_len + 2（不含 6B 包头与 2B 尾校验），实测 payload 长度域 0..38B | verified_by: scripts/verify_dryrun_header.py | evidence: evaluated=200, passed=200, pass_rate=100.00%, len_field=uint16_le@0x04..0x05 (LE_match=200/200, BE_match=20/200), payload_len_range=0..38B
- [CONFIRMED] payload 内部为 1B tag + 1B len + val 的紧密 TLV 链，自偏移 0x06 起恰好填满 payload（零剩余字节），tag 集合 {0x01,0x02,0x05,0x0A}、len 域 1..12B；帧末 2B 为独立校验尾且边界恒成立（校验算法待第 2 棒） | verified_by: scripts/verify_dryrun_header.py | evidence: evaluated=200, passed=200, pass_rate=100.00%, tlv_items=370, tlv_tags={1:92, 2:99, 5:102, 10:77}, tlv_len_range=1..12B, tlv_leftover_bytes=0, tail_2b_boundary_ok=200/200
- [CONFIRMED] `target/combo2_real_traffic/mystery_industrial.pcap` 中端口 502 流量为 Modbus/TCP：MBAP 头 7B 全大端 —— tx_id@0x00(BE16)、proto_id@0x02(BE16)、length@0x04(BE16, 语义 len(frame)-6 == UnitID(1B)+PDU)、unit_id@0x06(1B)；PDU 首字节为 Function Code，异常响应 FC |= 0x80 且后随 1B Exception Code；实测 len 字段 BE 解释 46/50 命中、LE 仅 0 命中（其余 4 为 S->C 长度溢出畸形帧），proto_id 域 {0x0000:48, 0x0010:2（fuzz 伪造）}，unit_id 域 {10:48, 5:2（fuzz）} | verified_by: scripts/verify_combo2_pcap.py | evidence: evaluated=50, classified=50/50 (100%), protocol=Modbus/TCP port=502, total_raw_pkts=118, mbap: tx_id@0x00(BE16), proto_id@0x02(BE16), length@0x04(BE16, len-6), unit_id@0x06, len_field_be_ok=46/50, len_field_le_only=0, proto_id_counts={0: 48, 16: 2}, unit_ids={5: 2, 10: 48}, fc_counts={1:6, 3:2, 5:4, 6:2, 7:2, 8:12, 17:4, 42:2, 43:2, 129:10, 136:4}, tx_pairing_ok=2/2
- [CONFIRMED] 该 pcap 50 帧 Modbus 流量三分类互斥且全覆盖（classified == total == 50）：A 类合规标准帧 30（MBAP 自洽且请求/响应语义正确）；B 类异常响应帧 14（S->C 且 FC&0x80，ExcCode 域 {5:5, 6:5, 11:4}，其中 B1 标准变体 FC=0x88/ExcCode=0x0B 共 4 帧、B2 非标准变体 FC=0x81/ExcCode=0x06+尾随 0x00 共 10 帧）；C 类畸形 Fuzz 探测帧 6（C1 长度溢出 2：451B=11B 块重复 41 次且声明 lf=0x8804>>451、C2 proto_id 伪造 0x0010 共 2、C3 响应侧长度截断 2：len=14 但 lf=5），另有 4 条 C->S 畸形帧被服务端丢弃（c2s_malformed_dropped=4），C 类全部零响应 | verified_by: scripts/verify_combo2_pcap.py | evidence: evaluated=50, classified=50/50 (100%), cat_A_standard=30, cat_B_exception_resp=14 (codes={5: 5, 6: 5, 11: 4}), cat_C_fuzz={'len_overflow': 2, 'proto_id_fuzz': 2, 'len_mismatch': 2} (total=6), c2s_malformed_dropped=4

## Hypotheses

- [HYPOTHESIS] （示例待验项）末尾 2 字节随负载单比特变化剧烈跳变，疑似 CRC16 而非简单累加和。
- [HYPOTHESIS] 末尾 2B 校验尾按小端组装（对照 `target/dryrun_decompiled.c` L0086：`chk = f[len-2] | f[len-1]<<8`），待第 2 棒用等价校验器在 200 条样本上验真。
- [HYPOTHESIS] 反编译源 L0101 提示 TLV 循环缺少 `off + 2 + tlen <= end` 与 `tlen <= 64` 边界检查，疑为第 3 棒畸形帧最小复现的入口。

## State Machine（交互状态机与时序约束）

- 待补充请求/响应配对关系与心跳帧周期规律。
- 已观测：命令字 0x10/0x20/0x30 三类帧在样本中近似均匀分布（65/69/66），暂无明显时序配对证据。
- combo2 实测：tx_id 请求/响应配对 2/2 成功（tx_pairing_ok=2/2），可作为后续时序配对基线。