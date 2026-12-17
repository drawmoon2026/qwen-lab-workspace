# Qwen-Lab-Workspace：`Qwen4-35B-A3B` 零成本四工位实战工程系统

本项目是一套围绕原厂最新回炉基座 **`Qwen/Qwen4-35B-A3B`**（Apache 2.0 开源 MoE，单次仅激活约 3B 参数）构建的**“防洪工具驱动 + 证据准入账本 + 短会话接力 + 双级脱敏破局 + 去壳化回炉飞轮”**实战系统，覆盖**逆向分析、协议抓包解析、内存调试、自动化测试、缺陷/漏洞复现**五大硬核场景。

---

## 一、 核心理念：拒绝“二手数据壳子”，用物理验证闭环放大原厂新底座

1. **底座锁定原厂纯血回炉版 `Qwen/Qwen4-35B-A3B`：**
   放弃盲目堆砌社区二手缝合蒸馏模型。日常直接调用魔搭免费 `API-Inference` 上的 **70GB+ BF16 满精度原版母盘**；绝密离线任务使用 **`unsloth/Qwen4-35B-A3B-GGUF`** 动态混合量化包；后期微调回炉统一基于原版 `.safetensors` 格式。
2. **工具输出防洪堤（`wrappers/`）：**
   原生 `tshark` / `Ghidra` / `GDB` 输出严禁裸塞上下文。先聚合统计、后分页切片，单次返回硬限 **≤ 80～100 行**，根治 3B 激活注意力的 Context Pollution。
3. **防高仿幻觉账本（`notes/` + `ledger_guard.py`）：**
   物理隔离 `## Hypotheses`（待验假设）与 `## Confirmed`（已验事实）。任何写入 `Confirmed` 的结论必须绑定 `scripts/` 下真实存在的验证脚本与 100% 实测输出证据，由 `ledger_guard.py` 自动拦截“嘴炮落盘”。
4. **短会话原子接力（Session Reset `< 16K`）：**
   一棒只解决一个原子子目标，落账即清空历史上下文（且自动剥离历史 `<think>` 内部草稿防膨胀），让模型永远在最敏锐的短窗口内全速运转。

---

## 二、 零成本“四工位”算力排兵布阵

充分利用现有本机与魔搭免费资源，各司其职、零算力浪费：

| 工位 | 硬件 / 资源规格 | 核心职责定位 | 成本与额度策略 |
| :--- | :--- | :--- | :--- |
| **① 本机主控台** | Windows (`RTX 3070 8G` + `16G RAM`) | 日常主控、Windows PE / `x64dbg` / `Frida` 分析、运行 `relay_runner.py` 编排器 | **0 显存负担**（不在 8G 卡上硬塞大模型） |
| **② 云端满血推理池** | 魔搭免费 `API-Inference`<br>(`Qwen/Qwen4-35B-A3B`) | 承担 **95%+** 高频探测、解析脚本编写、沙盒打靶与账本维护（后台为 BF16 无损母盘，配同系热备防 429） | **2,000 次/天免费**<br>*(实测跑通完整三棒案例仅耗 ~53 次，占 2.65%)* |
| **③ Linux 隔离靶场** | 魔搭免费 **CPU 实例**<br>(`8核 32GB RAM`，**长期有效**) | 挂载 `/mnt/workspace` 常驻运行吃内存的 `Ghidra Headless`、Linux ELF、`GDB`、`ASan` 崩溃沙盒；不出网样本可离线跑 `Qwen4-35B-A3B-GGUF` | **长期免费**，不消耗一秒钟 GPU 额度 |
| **④ 专属回炉训练舱** | 魔搭免费 **GPU 实例**<br>(`8核 32GB + 24G 显存`，**共 36 小时**) | **平时严禁开机！** 100% 留给后期满 500+ 脱敏轨迹后跑 `Unsloth` QLoRA 回炉训练（每次 1 小时即停机，够迭代 20+ 轮） | **36h 黄金储备**，好钢全用在权重进化刀刃上 |

*(双级破局外援层 `<5%` 调用：连续 3 次脚本验证不过时，第一级免费调同平台超大底座如 `DeepSeek-V4-Pro` / `Kimi-K3.1-Pro` / `Qwen3.8-27B`；终极硬骨头再按 `.env` 独立端点调真·`Claude Opus 5.5`。)*

---

## 三、 目录结构全景

```text
qwen-lab-workspace/
├── README.md                        # 项目总览与四工位实战指南（本文件）
├── AGENTS.md                        # Harness 核心作战指令（五大场景 SOP + 四条红线纪律）
├── CLAUDE.md                        # Claude Code 兼容指令入口
├── .env.example                     # 跨网双引擎配置模板（国内魔搭直连 + 可选海外 Opus 5.5 破局端点）
├── run_dryrun.bat                   # Windows 一键连通性自检与三棒演练启动脚本
├── docs/
│   ├── ARCHITECTURE_AND_ROADMAP.md        # 升级版五层总体架构、双级破局与“去壳化”回炉路线图
│   ├── TRAJECTORY_HARVESTING_PLAYBOOK.md  # “三源组合拳”刷满 500+ 黄金轨迹与去壳化清洗手册
│   ├── CLOUD_INSTANCES_PLAYBOOK.md        # 魔搭双实例（32G 长期 CPU 靶机 + 24G 36h GPU 训练舱）实操手册
│   ├── SESSION_RELAY_GUIDE.md             # 短会话原子接力（Session Reset）实操手册
│   └── ESCALATION_TEMPLATE.md             # 连续 3 轮卡壳后的“脱敏外援破局”标准提问模板
├── wrappers/                        # 低噪音工具防洪堤与自动化接力引擎
│   ├── README.md                    # Wrapper 输出限流设计规范
│   ├── api_check.py                 # 接口连通性与 Tool-Calling 自检器（零明文泄露）
│   ├── relay_runner.py              # 全自动短会话接力驱动器（只读护栏 + <think> 折叠 + 429 故障转移 + 账本守卫）
│   ├── pcap_digest.py               # 协议报文长度聚类、不变偏移检测与受控切片预览
│   ├── bin_slice.py                 # 大型反编译代码/日志锚点检索与受控分页读取器
│   └── ledger_guard.py              # 账本 Confirmed 区脚本与证据链完整性校验器
├── target/                          # 原始样本、抓包文件、二进制或被测代码（物理级只读保护区）
├── scripts/                         # 模型编写的解析器、GDB/Frida 批处理与自动化验证脚本
├── notes/                           # 外挂记忆账本层（task_state / findings / protocol / repro_notes）
└── traces/                          # 动态 Few-Shot 黄金范例库与后期 Unsloth 回炉原料仓
    ├── index.json                   # 已收录今日实测通关的三大场景黄金轨迹
    ├── last_run_report.md           # 最新三棒闭环实测成绩单（3/3 PASS，53 次调用）
    └── runs/                        # 真实跑通的工具调用与实测证据轨迹 JSON
```

---

## 四、 常用操作速查

1. **校验 API 连通性：**
   ```powershell
   python wrappers/api_check.py
   ```
2. **执行当前 `notes/task_state.md` 里的单棒实战任务：**
   ```powershell
   python wrappers/relay_runner.py --mode single
   ```
3. **重跑三棒标准考卷（用于盲测新模型或回归验证）：**
   ```powershell
   python wrappers/relay_runner.py --mode dryrun3
   ```
4. **单独运行账本证据守卫：**
   ```powershell
   python wrappers/ledger_guard.py
   ```
