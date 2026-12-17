# 魔搭双免费实例（8C32G 长期 CPU 靶机 + 24G 36h GPU 回炉舱）实操手册

> **合规铁律：** 魔搭免费 Notebook 为共享开发资源，**严禁在实例内安装 frp / ngrok / Tunnel 等内网穿透工具向外网暴露端口远程调用**。所有工具执行、本地模型服务（仅绑 `127.0.0.1`）与训练任务均在网页 WebIDE / JupyterLab 终端内部闭环完成。

---

## 一、 实例 1：长期有效 `8核 32GB CPU` 实例 —— 永久免费的 Linux 隔离安全靶场

### 1. 为什么日常重活放这里？
- 你本机 Windows 为 `16G 内存 + RTX 3070 (8G)`，跑大型二进制 `Ghidra Headless` 反编译或编译 `ASan` 工程吃紧，且直接跑可疑样本有环境污染风险；
- 这台 **8核 32G Linux 实例长期免费**，且 **`/mnt/workspace` 目录持久化保存（关机重启不丢文件）**。

### 2. 初始化持久化靶场（仅需在 WebIDE Terminal 执行一次）

```bash
mkdir -p /mnt/workspace/qwen-lab-workspace
# 将本地 qwen-lab-workspace 上传解压至此目录后，安装常用开源逆向/抓包/调试套件：
apt-get update && apt-get install -y tshark gdb binutils clang llvm python3-pip
pip install requests scapy pytest
```

### 3. 两种推理连接模式
* **模式 A（日常默认，最快）：** 直接复用与本机相同的 `.env`（调魔搭 `https://api-inference.modelscope.cn/v1` 免费满血 `Qwen/Qwen4-35B-A3B`），在实例终端内运行 `python3 wrappers/relay_runner.py --mode single`。
* **模式 B（绝密样本 100% 离线不出实例）：** 利用 32G 大内存直接内网秒拉 Unsloth 动态量化 GGUF 运行包（**注意：运行推理用 `.gguf`**）：
  ```bash
  modelscope download \
    --model unsloth/Qwen4-35B-A3B-GGUF \
    --include "*UD-IQ4_XS*" \
    --local_dir /mnt/workspace/models/qwen4-a3b-gguf

  # 仅绑定实例内部回环 127.0.0.1，供同实例内 relay_runner.py 调用
  llama-server \
    -m /mnt/workspace/models/qwen4-a3b-gguf/UD-IQ4_XS/*.gguf \
    --host 127.0.0.1 --port 8080 -c 16384 --jinja
  ```

---

## 二、 实例 2：珍贵 `36 小时` `8核 32GB + 24G GPU` 实例 —— 专属 `Unsloth` 回炉训练舱

### 1. 省额度三大纪律
1. **平时严禁开机：** 日常聊天、写脚本、调工具 **0 秒钟**都不准用这台 GPU 实例。
2. **先备料、后开机：** 所有 `traces/runs/*.json` 的清洗、地址/魔数随机化增广脚本、训练配置全部在本地或免费 CPU 实例提前准备好并测试无语法错误，再点开机。
3. **训完必点“停止”：** 直接关闭浏览器标签页**不会**停止计费计时！导出权重下载后，必须回到魔搭控制台点击**“停止实例”**。

### 2. 单轮 1 小时 `Unsloth` 回炉核心要点（训原版 `.safetensors`，绝不训 `.gguf`！）

```python
# 运行于 24G GPU 实例 JupyterLab / Terminal 内部（示例骨架）
from unsloth import FastLanguageModel

# 1. 必须加载阿里原厂 safetensors 母盘（4-bit QLoRA 加载峰值显存约 20~22GB，单张 24G 卡刚好装下）
model, tokenizer = FastLanguageModel.from_pretrained(
    model_name="/mnt/workspace/models/Qwen4-35B-A3B",  # 预先 modelscope download Qwen/Qwen4-35B-A3B
    max_seq_length=8192,  # 契合我们的 <16K 短会话清洗轨迹，省显存且防截断
    load_in_4bit=True,
)

# 2. 挂载 LoRA 适配器，喂入“75% 表面特征随机化后的沙盒纠偏轨迹 + 25% 原生底层算法推理数据”
# ... 训练 2~3 Epochs（500~1000 条短轨迹约 45~75 分钟跑完）...

# 3. 训完一键导出 LoRA 与本地可跑的 GGUF 包至持久化目录
model.save_pretrained("/mnt/workspace/outputs/qwen4-a3b-sec-lora")
model.save_pretrained_gguf("/mnt/workspace/outputs/qwen4-a3b-sec-gguf", tokenizer, quantization_method="q4_k_m")
```

---

## 三、 附录：如何用本系统 10 分钟盲测任意第三方社区模型（防“数据壳子”忽悠）

若未来看到魔搭社区出现新的热门后训练模型（如各类 27B/35B 蒸馏微调版），想验证它是“真长了本事”还是“高仿数据壳子”，无需主观猜想：
1. 在实例内（注意：27B 稠密模型低于 14G 显存请勿往本机 `RTX 3070 8G` 硬塞，需在 24G GPU 实例选 `Q3` ~16GB 档测试）用 `llama-server --host 127.0.0.1 --port 8080` 拉起；
2. 将 `.env` 指向 `http://127.0.0.1:8080/v1`，直接跑标准三棒考卷：`python wrappers/relay_runner.py --mode dryrun3`；
3. 对照原版 `Qwen4-35B-A3B` 的基线成绩单（`traces/last_run_report.md`：`3/3 PASS`，总计 `53` 次调用）：凡是工具 JSON 频繁崩坏、`ledger_guard.py` 一次通过率倒退或轮数暴涨的“刷榜壳子”，一律淘汰。
