# 连续自主工作：手动模式

> 目标：需要时让平台持续做“文献雷达 → 假设生成 → 风险检查 → 有界实验 → 记录结果”。

## 1. 当前状态

此前创建的两个 5h 自动任务已停止：

```text
aut_259ddff0b001xBIeo9CybJK2Lu  (loop --hybrid)
aut_259e60717001lzBWTQ7f7TiAK4  (agent --autonomous)
```

原因是：用户要的是“助手持续改进平台”，不是“让平台自己跑 5h”。  
现在保留的是手动命令：

```powershell
symagent loop --limit 20 --run-pilots 1 --timeout 90 --hybrid
symagent agent --autonomous --max-tool-rounds 10
```

## 1.1 LLM 建模智能体（手动）

```powershell
symagent agent --autonomous --max-tool-rounds 10
```

它会让 DeepSeek：

1. `frontier_scan` 看最新方向；
2. `list_hypotheses` 看 `needs_model`；
3. 选一个方向；
4. 写 `workspace/agent_*.py` 原型，用 `run_python` 跑小规模验证；
5. 用 `propose_hypothesis` / `propose_task` 记录；
6. 即使达到工具轮数上限，也会再请求一次无工具最终总结。

LLM 不能直接改 `src/`，只能在工作区写原型；正式模型仍需人工审核后迁入源码。

它不会无限跑单个实验；每个周期最多：

1. 重新生成/加载 20 个假设；
2. 做 OpenAlex 最新文献风险检查；
3. 优先跑一个 direct pilot；
4. 如果没有 direct pilot，就跑一个轮换 fallback 实验；
5. 更新 `kb/exploration/hypotheses.yaml` 和 `docs/autonomy-log.md`。

可在 OpenCode 自动化列表中暂停/删除该任务。

## 1.2 计划审批后执行

LLM 计划默认 `proposed`，不会被平台直接执行。人工审批后可以批量跑：

```powershell
symagent plans --status approved
symagent plan-run-approved --limit 5

# 或者让 loop 每轮顺带执行一个已审批计划
symagent loop --limit 5 --run-pilots 0 --no-fallback --run-approved 1
```

需要先让 LLM 实现模型时：

```powershell
symagent plan-scaffold <id>
symagent plan-fill <id> --run --attempts 2 --max-seconds 600 --max-tokens 12000
```

`plan-fill` 成功后，子计划 `workspace_script` 会记录代码快照与验证证据；失败不会标记 done。

## 2. 手动 worker

如果不想用 OpenCode 自动化，也可以自己跑一个有界 worker（默认示例 5 小时，不是后台常驻）：

```powershell
.\scripts\autonomy_worker.ps1 -Hours 5 -IntervalMinutes 30
# 可选：启用 LLM 规划，并执行已审批计划
.\scripts\autonomy_worker.ps1 -Hours 5 -Hybrid -RunApproved
```

参数：

| 参数 | 默认 | 说明 |
| --- | ---: | --- |
| `-Hours` | 5 | 总运行时长（有界，不默认常驻） |
| `-IntervalMinutes` | 30 | 每轮间隔 |
| `-Limit` | 20 | 每轮假设数 |
| `-Timeout` | 90 | 单个实验超时 |
| `-Hybrid` | off | 启用 DeepSeek 规划 |
| `-RunApproved` | off | 每轮最多执行 1 个已审批计划 |

停止：

```powershell
New-Item logs\autonomy.stop -ItemType File
```

日志：

```text
logs/autonomy-worker.log
logs/autonomy-worker.pid
```

## 3. 一个周期实际做什么

`symagent loop`：

1. 读取/生成假设；
2. 跳过已 piloted 的假设；
3. 对 proxy-only 假设标记 `proxy_only`，不冒充直接验证；
4. 对没有模型的假设标记 `needs_model`；
5. 只对 direct pilot 跑真实实验；
6. 如果没有 direct pilot，跑 fallback 轮换；
7. 启用 `--hybrid` 时，调用 DeepSeek 对 `needs_model/proxy_only` 做下一轮规划。

hybrid 规划不会把“有某个求解器”当成“攻击模型已实现”：
如果候选里没有 `has_pilot=true` 且 `proxy=false`，LLM 的 `executable` 会被自动改成 `needs_model`。

规划写入：

```text
kb/exploration/llm-plans.yaml
docs/autonomy-log.md
```

## 4. fallback 轮换

当前 fallback 列表：

```text
GIFT differential 6 轮
GIFT linear 8 轮
PRESENT differential 6 轮
PRESENT linear 6 轮
GIFT differential hull 5 轮
GIFT linear hull 6 轮
GIFT differential 5 轮
GIFT linear 7 轮
SIMON differential 8 轮
SM4 differential 5 轮
```

索引存在：

```text
kb/exploration/worker-state.yaml
```

这样没有新假设时也不会空转，会继续补实验数据。

## 5. 资源边界

- 每轮最多一个 pilot/fallback；
- 每轮有 timeout；
- 每 2 小时一次，不是忙等；
- GPU 只用于采样，不用于 SAT/CP-SAT；
- 失败/超时也会写入实验库和日志；
- 不会自动把 `feasible` 写成 `optimal`；
- 不会自动声称新颖性。

## 6. 当前状态文件

```text
kb/exploration/hypotheses.yaml       # 假设状态与最近结果
kb/exploration/worker-state.yaml     # fallback 轮换索引
kb/exploration/llm-plans.yaml        # hybrid 规划
docs/autonomy-log.md                 # 最近一轮完整日志
logs/autonomy-worker.log             # 手动 worker 日志（若启用）
```
