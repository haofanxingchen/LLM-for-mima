# 异步长程计算作业（Async Compute）

> 代码：`src/symagent/async_compute.py`、`src/symagent/compute_worker.py`；数据：`data/compute_jobs/<job_id>/`。
> 命令：`compute-submit / compute-list / compute-show / compute-wait / compute-cancel`；
> Agent 工具：`submit_compute_job / get_compute_job / list_compute_jobs / cancel_compute_job`。

## 为什么

原有 `run_python` 是同步子进程，长时间 SAT/CP-SAT/采样会阻塞智能体循环并受会话超时限制。
参考 CipherLab 的 `AsyncComputeManager`，这里把长任务变成**后台独立作业**：提交后立即返回 `job_id`，由 detached worker 执行并落盘状态，后续从 SQLite 查询/读取/取消。

## 目录与状态机

```text
data/compute_jobs/<job_id>/
├─ program.py         # 提交的代码
├─ job.json           # 标签/参数/超时
├─ stdout.log         # 标准输出（DB 存尾部 16KB）
├─ stderr.log         # 标准错误
└─ outputs/           # 约定产物目录（SYMAGENT_OUTPUT_DIR）：result.json 会被解析进 result_json
```

状态：`queued → running → completed | failed | timeout | cancelled`。
`recover_stale()` 在 `get/list` 时把 worker 已消失的 `queued/running` 作业标为失败。

## 约束与护栏

| 项 | 默认/行为 |
| --- | --- |
| 并发上限 | 2（`--max-concurrent` 或 `ToolContext.max_concurrent_jobs`） |
| 去重 | 相同 `code + args` 且已有活跃作业 → 返回原作业（`duplicate=true`），不重复提交 |
| 超时 | 默认 600s，最大 7200s；Agent 提交时自动截断到剩余墙钟 −5s；剩余 < 10s 拒绝 |
| 进程隔离 | 独立作业目录 + 净化环境（剥离 KEY/TOKEN/SECRET 等）；超时/取消时终止进程树（Windows `taskkill /T /F`，POSIX 进程组） |
| 交付 | stdout/stderr 尾部、`result.json`、`outputs/` 文件清单；`compute-show --output <name>` 读取详情 |
| 边界 | Windows 无 seccomp/RLIMIT/cgroup；没有自动唤醒通知，需轮询或 `compute-wait` |

## 示例

```powershell
symagent compute-submit --file my_search.py --label "PRESENT 6-round hull" --timeout 900 --wait 120
symagent compute-list --status running
symagent compute-show <job_id>
symagent compute-show <job_id> --output result.json
symagent compute-wait <job_id> --timeout 600
symagent compute-cancel <job_id>
```

脚本内约定：

```python
import json, os
out = os.environ["SYMAGENT_OUTPUT_DIR"]
json.dump({"best_weight": 20, "trail": "..."}, open(os.path.join(out, "result.json"), "w"))
print("done")
```

返回的状态与结果可用 `compute-show` 查看；Agent 在 `experimenter` 角色下可直接调用同名工具完成“提交 → 轮询 → 读取 → 用同步工具复核入库”。
