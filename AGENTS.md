# AGENTS.md — `Qwen4-35B-A3B` 工具驱动与账本闭环作战规范

> **适用引擎：** `Qwen/Qwen4-35B-A3B`（原厂推理回炉 3B 激活 MoE，搭配 `relay_runner.py` / Codex CLI / Claude Code / Agy Harness）
> **核心铁律：** 不靠上下文硬猜、不吃海量原始输出、不写无证据结论、不拖超长会话。

---

## 0. 开工必读顺序（Session Boot Protocol）

每次开启新会话时，严格按以下 4 步启动，禁止直接盲扫 `target/`：
1. 读取 `notes/task_state.md`：明确**当前唯一子目标**（Single Sub-goal）与上一步遗留锚点。
2. 读取对应账本（`notes/findings.md` / `notes/protocol.md` / `notes/repro_notes.md`）：只把 `## Confirmed` 区当作既定事实。
3. 查阅 `traces/index.json`：若存在同类任务黄金轨迹（如 TLV 解析、Hook 脚本），读取 1 份最匹配的范例对齐手法。
4. 锁定本次会话退出条件：跑通验证脚本 -> 写入账本 -> 运行 `python wrappers/ledger_guard.py` 通过 -> 更新 `notes/task_state.md` 并提示用户**重置会话（Session Reset）**。

---

## 1. 四条红线纪律（Hard Guardrails）

1. **只读保护现场：** `target/` 目录绝对只读！严禁修改原始二进制、原始抓包、被测源码或已有测试断言。所有脚本一律写在 `scripts/`。
2. **输出防洪堤（防 Context Pollution）：**
   - **禁止**裸跑未加行数/字段过滤的 `tshark`、`cat`、`objdump` 或一次性读取整份大型反编译文件。
   - 读流量先跑 `python wrappers/pcap_digest.py <input>`；读大文本/反编译导出先跑 `python wrappers/bin_slice.py <file> --grep <anchor>`，再按 `--start` / `--lines`（单次 ≤ 100 行）分页精读。
   - 任何外部命令若预计输出超过 80 行，必须先落临时文件或用 Wrapper 截断摘要。
3. **账本防投毒（Evidence-Gated Ledger）：**
   - 未经脚本实测的推论，**只能**写入 `notes/*.md` 的 `## Hypotheses` 区。
   - 晋升到 `## Confirmed` 区的每一条 `- [CONFIRMED]` 结论，**必须**附带 `verified_by: scripts/<name>.py` 与 `evidence: <运行统计/关键寄存器或通过率>`，且必须通过 `python wrappers/ledger_guard.py` 校验。
4. **短会话接力（Session Reset Discipline）：**
   - 单个会话只解决 **1 个原子子目标**（例如：“定位包头长度字段并 100% 切分样本”）。
   - 若连续 3 轮脚本试错未果，立即停止盲猜：将卡点按 `docs/ESCALATION_TEMPLATE.md` 脱敏总结写入 `notes/task_state.md` 的 `Blocked / Escalation` 栏，请求外部破局或重置上下文。

---

## 2. 五大场景标准化作战 SOP

### 2.1 逆向分析（Reverse Engineering）
* **禁令：** 禁止从头到尾硬啃整段大函数反编译伪代码。
* **标准动作：**
  1. **锚点先行：** 先查导入表、字符串、魔数常量、交叉引用（xrefs）与调用图，锁定核心目标函数地址。
  2. **分页核对：** 用 `wrappers/bin_slice.py` 对导出的反编译/汇编文件按锚点定位，每次只读 ≤ 80 行。
  3. **假设 -> 脚本验真：** 列出编码/校验/状态转换假设 -> 在 `scripts/` 写独立 Python 等价仿真或提取测试向量比对 -> 验证一致后将符号重命名映射与证据写入 `notes/findings.md`。

### 2.2 协议抓包解析（Packet Analysis）
* **禁令：** 禁止靠肉眼看 1～2 条完整 Hex 报文就直接敲定协议格式。
* **标准动作：**
  1. **先聚类切片：** 用 `tshark` 提取 payload hex 后，先跑 `python wrappers/pcap_digest.py` 看帧长分布、前 2 字节聚类与固定偏移字节（Invariant Offsets）。
  2. **全量样本检验：** 提出 `Magic / Length / Cmd / TLV / Checksum` 假设 -> 基于 `scripts/_template_verify.py` 写独立解析器跑**全量样本** -> 统计解码通过率、剩余未解析字节与字段值域合理性 -> 达标后写入 `notes/protocol.md`。

### 2.3 内存调试（Memory Debugging）
* **禁令：** 禁止纯手工交互式反复敲单步命令而不留自动化脚本。
* **标准动作：**
  1. **定锚点下断：** 明确基址、偏移或符号入口，规划断点/观察点要采集的寄存器、栈参数与内存切片大小。
  2. **脚本化采集：** 编写非交互式 `GDB` 批处理脚本（`-batch -x scripts/gdb_*.cmd`）或 `Frida` 脚本自动采集并输出精简结构化摘要（≤ 80 行），确认偏移规律后落账 `notes/findings.md`。

### 2.4 自动化测试（Automated Testing）
* **禁令：** 禁止为了凑通过率去弱化断言或修改被测预期基准。
* **标准动作：**
  1. **先锁边界再补用例：** 围绕状态机非法迁移、空指针/零长度、整数上下界、粘包/半包与并发时序构造独立测试脚本。
  2. **先验覆盖再看结果：** 确认测试用例确实命中了目标代码分支（而非在入口前置校验就被静默拦回），记录分支覆盖与边界表现。

### 2.5 缺陷与漏洞复现（Defect & Vulnerability Reproduction）
* **禁令：** 禁止使用耦合大量无关环境噪音的庞大输入直接定性根因。（仅限合法授权目标与本地靶机沙盒）
* **标准动作：**
  1. **输入最小化：** 对触发异常的样本做二分裁剪（Delta Debugging），构造最小可触发输入写入 `scripts/`。
  2. **根因与确定性校验：** 结合 ASan / 调试器日志确认准确崩溃位置、异常类型与触发前置条件 -> 封装成一键可重复执行的回归/复现验证脚本，将复现命令与证据落入 `notes/repro_notes.md`。

---

## 3. 子任务收尾检查清单（Definition of Done）

在向用户宣告当前子任务完成前，必须逐项打钩：
- [ ] `scripts/` 下已留存可一键重跑的验证脚本，且未改动 `target/` 任何文件。
- [ ] 结论已写入 `notes/*.md` 的 `## Confirmed` 区，运行 `python wrappers/ledger_guard.py` 返回 `PASSED`。
- [ ] `notes/task_state.md` 已更新“已完成项”与“下一会话建议子目标”。
- [ ] 若本次经历了“报错 -> 修正 -> 验真通过”的高价值过程，提醒归档至 `traces/`。
