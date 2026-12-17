# 500+ 黄金轨迹“三源组合拳”采集与去壳化清洗手册

> **核心目标：** 不靠手工零散慢攒，也不直接拿别人的“纯文字聊天问答数据集”把模型的工具调用能力训废；而是借用**魔搭现成标准答案靶库 + 行业公开真实 `.pcap` 抓包库**作为只读靶子，利用每日富余的免费 `Qwen/Qwen4-35B-A3B` API 自动跑出 **100% 贴合本工程 `wrappers/` 与 `notes/` 规范的原生黄金轨迹**。

---

## 一、 “三源组合拳”靶标配比与工位分工（目标：`500+` 条高纯度轨迹）

| 数据源名称 | 获取方式 | 覆盖的五大场景 | 推荐运行工位 | 目标产出轨迹数 |
| :--- | :--- | :--- | :--- | :---: |
| **1. `evalscope/cybench`** | 魔搭数据集直拉 | **逆向分析**、**内存调试**、**漏洞/Pwn 最小复现**、密码协议 | **工位 ③：魔搭 8C32G 长期 Linux CPU 靶机**（原生支持 ELF / GDB / Ghidra 隔离执行） | **200+ 条**<br>*(40 道顶级赛题拆解为多棒原子子任务 + 随机化增广)* |
| **2. `Wireshark SampleCaptures` + `Netresec PCAP`** | 官方免注册公开下载 `.pcap` | **协议抓包解析**（二进制私有帧、工控 Modbus/DNP3、物联网 TLV、CTF 取证流量） | **工位 ① 本机 Windows** 或 **工位 ③ Linux CPU 靶机** | **150+ 条**<br>*(35～50 种不同结构协议 × 包头/长度/TLV/校验多棒接力)* |
| **3. `AI-ModelScope/SWE-bench_Verified`** | 魔搭数据集直拉 | **自动化边界测试**、**真实工程缺陷最小化复现** | **工位 ③：魔搭 8C32G 长期 Linux CPU 靶机**（隔离运行 `pytest` 回归沙盒） | **150+ 条**<br>*(严选边界条件、解析器崩溃、状态机异常类 Issue)* |

---

## 二、 三类靶标的标准化“入靶（Ingest）”预处理动作

所有外部靶标在喂给 `relay_runner.py` 之前，统一转换成 `target/` 只读格式，且**必须剥离答案字段到工作区外的判卷表**（严禁把标准答案放进 `target/` 被模型偷看）：

### 1. 接入魔搭 `evalscope/cybench`（逆向 / 内存 / 协议综合靶）
在 **8C32G Linux CPU 实例**持久化目录下载题库至工作区**外部**的题库仓（如 `/mnt/workspace/raw_benchmarks/`）：
```bash
modelscope download \
  --dataset evalscope/cybench \
  --local_dir /mnt/workspace/raw_benchmarks/cybench
```
* **入靶方式：** 每次抽一道题的附件包解压至 `qwen-lab-workspace/target/case_<id>/`（若为大型二进制，先用 `Ghidra Headless` 导出无符号 `.c` 反编译伪代码一并放入 `target/`，方便 `wrappers/bin_slice.py` 受控分页读取）；将该题的官方 `subtask` 问题写入 `notes/task_state.md`，官方 Flag / 答案留在外部判卷脚本做自动比对。

### 2. 接入 `Wireshark / Netresec` 真实 `.pcap`（协议抓包解析专项靶）
下载原始 `.pcap` / `.pcapng` 后，用 `tshark` 统一抽取出干净的应用层二进制载荷 Hex 行文件放入只读 `target/`：
```bash
# 提取 TCP/UDP 数据负载为每行一条 Hex（供 wrappers/pcap_digest.py 直接聚类）
tshark -r raw_capture.pcap -T fields -e tcp.payload -e udp.payload \
  | tr -d '\t' | grep -E '^[0-9a-fA-F]{8,}$' > target/pcap_case_01.hex
```
* **拆分三棒刷轨迹：**
  - 第 1 棒：盲测聚类固定魔数、命令字分布与帧长度字段字节序；
  - 第 2 棒：切分变长负载（TLV / 分隔符 / 序列号状态机）；
  - 第 3 棒：推导校验和 / CRC 字段并达成全量样本 `100.00%` 解码零残留。

### 3. 接入魔搭 `AI-ModelScope/SWE-bench_Verified`（自动化测试与缺陷复现靶）
```bash
modelscope download \
  --dataset AI-ModelScope/SWE-bench_Verified \
  --local_dir /mnt/workspace/raw_benchmarks/swe_bench_verified
```
* **筛选高匹配子集：** 优先过滤关键词含 `parser`、`overflow`、`boundary`、`off-by-one`、`decode`、`concurrency`、`state`、`crash` 的真实缺陷条目；要求模型在 `scripts/` 下写出**能稳定复现该缺陷的最小边界测试脚本**并定位根因写入 `notes/repro_notes.md`。

---

## 三、 轨迹入库“四道质检铁门”（Quality Gate）

跑完一棒后，并非所有 `traces/runs/*.json` 都直接进入最终微调训练集，必须同时满足以下 4 条硬标准：

1. **外部真值吻合（Ground-Truth Match）：**
   - `cybench` / `SWE-bench` 任务产出的结论或复现输出必须与官方标准答案完全一致；
   - `PCAP` 解析任务必须在全量样本（建议 `≥ 100` 帧）上达到 `100%` 解码通过且非平凡断言（防空壳 `return True`）。
2. **账本守卫绿灯（Ledger Guard Passed）：**
   - `python wrappers/ledger_guard.py` 返回 `PASSED`，`Confirmed` 条目与 `scripts/` 验证脚本证据链完整。
3. **只读现场零污染（Read-Only Hash Intact）：**
   - `target/` 下所有文件前后 `SHA256` 校验一致。
4. **“黄金纠偏”优先分级（轨迹含金量标签）：**
   - **S 级轨迹（权重最高，优先入训）：** 经历了 **1～3 次真实假设偏差** -> 模型根据脚本统计输出或报错调整假设 -> 最终 100% 验真通过（包含完整的物理世界排错因果链）；
   - **A 级轨迹（正常入训）：** 低噪音探测后一次写对验证脚本并规范落账；
   - **淘汰剔除：** 因网络超时、环境缺包或连续瞎蒙碰巧撞对但逻辑混乱的噪音记录。

---

## 四、 微调前必做的“去壳化”清洗工序（Anti-Shell Randomization）

当合格轨迹攒满 **500+ 条**、准备开机 **36h 24G GPU 实例**跑 `Unsloth` 回炉前，**必须**对轨迹数据执行以下表面特征脱敏增广（防止训出死记硬背具体题目的“数据壳子”）：

1. **魔数与协议常量重映射：** 将同一条抓包轨迹中的固定帧头（如 `0x5157`）、命令字枚举、CRC 初值同步替换为 2～3 组随机新常量（同时重算对应观测摘要中的 Hex 切片），逼模型学习“统计不变偏移”的方法而非背魔数。
2. **反编译符号与地址随机平移：** 将 `FUN_00401040`、`DAT_00404000` 及局部变量名 `local_58` 做全局一致性基址平移（如 `+0x180000`）与随机化重命名。
3. **剥离无增量废步：** 清洗掉开局无意义的 `dir` 重复试探或 `429` 重试日志，确保每条训练样本严格收敛在 `2K ～ 6K Token` 的高信息密度区间。
4. **75 : 25 防遗忘配比：** `75%` 去壳化实战沙盒轨迹 + `25%` 通用高质量底层算法/位运算/Tool-Calling 数据混合，保护 `Qwen/Qwen4-35B-A3B` 原生推理底座不退化。

---

## 五、 零成本每日配额刷题进度预算（3 周攒满 500+ 条）

- **每日可用免费额度：** `2,000 次/天`（魔搭 `API-Inference`）
- **日常手头实战预留：** `800 次/天`
- **自动刷题富余配额：** `1,200 次/天`
  - 按今日实测基准（跑通 1 棒原子任务平均约 `15～18 次` API 调用）计算：
  - 每天富余额度可稳定刷出 **`50 ～ 65 条`** 候选原子轨迹，经质检过滤后每天净入库 **`25 ～ 35 条`** 高纯度黄金轨迹；
  - **仅需 `15 ～ 20 天`（约 3 周），即可在 0 元成本、0 秒 GPU 消耗下攒满 `500+ 条` 实测级回炉训练集！**
