---
name: compute-engineering
description: 正确使用同步实验工具与异步长程计算区（submit_compute_job），控制预算、去重、产物接力与失败分析。
roles: experimenter, theorist, lead
tags: [compute, async, sat, budget, reproducibility]
---

# 计算工程与异步长程任务（Compute Engineering）

## 1. 选择执行通道

| 任务规模 | 通道 | 说明 |
| --- | --- | --- |
| 秒级到数十秒 | `run_experiment` / `search_differential` / `run_hull` / `evaluate_distinguisher` | 自动落库、独立复核、写证据 |
| 1–30 分钟，Python/SAT 原型 | `submit_compute_job`（异步） | 独立工作目录、超时、stdout/stderr 落盘，不阻塞对话 |
| 超过单机配额 | 拆小目标或降低轮数 | 不要用超长 timeout 硬扛 |

## 2. 异步作业规范

- 提交前写清：目标轮数、超时、预期产物文件（写入 `outputs/` 目录，环境变量 `SYMAGENT_OUTPUT_DIR`）。
- 同一 `(code, args)` 的活跃作业会被指纹去重；`max_concurrent` 默认 2，超限会被拒绝。
- 用时先用 `get_compute_job` 轮询；不要重复提交同一作业。
- 完成后读取 `stdout_tail` / `result_json` / `outputs`，把核心结论用**同步工具**复核并入库。
- 失败或超时：记录教训到 `GRAVEYARD`，调整轮数/模型/求解器后再试，不要原样重跑。

## 3. 代码注意事项

- `run_python` 与异步作业运行在净化环境（API Key 等敏感环境变量被移除），只能读写自己的工作目录。
- 优先复用 `symagent.analysis` 的已有模型与复核函数，避免重复造轮子。
- 不在代码里硬编码绝对路径；产物写到 `SYMAGENT_OUTPUT_DIR`。
