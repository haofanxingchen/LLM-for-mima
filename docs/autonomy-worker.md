# 连续自主工作：5 小时冲刺

> 目标：让平台在没有人工逐步指令的情况下，持续做“文献雷达 → 假设生成 → 风险检查 → 有界实验 → 记录结果”，而不是只跑一次。

## 1. 已创建的 5h 自动化

当前环境已创建：

```text
名称：SymAgent 5h 自主冲刺（hybrid）
频率：每 30 分钟
开始：2026-12-09 16:00 (Asia/Shanghai)
结束：2026-12-09 21:30
automation id：aut_259ddff0b001xBIeo9CybJK2Lu
```

> 手动 `autonomy_worker.ps1` 仍支持 48 小时；当前自动任务按用户要求设为 5 小时。

每次动作：

```powershell
symagent loop --limit 20 --run-pilots 1 --timeout 90 --hybrid
```

## 1.1 另一个 5h 任务：LLM 建模智能体

```text
名称：SymAgent 5h LLM 建模冲刺
频率：每 2 小时
结束：2026-12-09 21:30
automation id：aut_259e60717001lzBWTQ7f7TiAK4
动作：symagent agent --autonomous --max-tool-rounds 10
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

## 2. 手动 worker

如果不想用 OpenCode 自动化，也可以自己跑一个 48 小时 worker：

```powershell
.\scripts\autonomy_worker.ps1 -Hours 48 -IntervalMinutes 120
```

参数：

| 参数 | 默认 | 说明 |
| --- | ---: | --- |
| `-Hours` | 48 | 总运行时长 |
| `-IntervalMinutes` | 120 | 每轮间隔 |
| `-Limit` | 20 | 每轮假设数 |
| `-Timeout` | 90 | 单个实验超时 |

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
