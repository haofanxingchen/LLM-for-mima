# Agent 会话持久化

> 代码：`src/symagent/agent/sessions.py`
> 表：`agent_sessions`
> CLI：`symagent agent-sessions`、`symagent agent-show <id>`、`symagent agent --session <id>`
> Web：`/agent-sessions`

## 1. 解决什么问题

之前 `symagent agent` 只把事件写到 `events`，没有完整消息轨迹：

- 预算停止/崩溃后无法继续；
- 看不到模型实际调用过哪些工具、传了什么参数；
- 无法在 Web 上审计一次研究过程。

现在每次 agent 运行都会创建一条 `agent_sessions`：

- `goal`、`status`、`provider/model`；
- `tokens`、`tool_calls`；
- `messages_json`（完整 OpenAI-compatible 消息）；
- `summary`、`created_at/finished_at`。

## 2. 使用

```powershell
# 新建会话
symagent agent --goal "查 SM4 基准并创建一个 GIFT 计划" --max-tool-rounds 6

# 输出会带 session=<id>

symagent agent-sessions
symagent agent-show 3
symagent agent-compact 3 --max-chars 300000   # 压缩旧工具输出

# 继续同一会话（追加一条 user 消息）
symagent agent --session 3 --goal "继续：检查契约并总结" --max-tool-rounds 4
```

Web：

```text
/agent-sessions
/agent-sessions/<id>
```

API：

```text
GET /api/agent-sessions?limit=50
```

实测（临时 DB）：一次 SM4 知识包只读任务写入 `session 1`，`completed`，12780 tokens，2 次工具调用；`agent-show 1` 可看到完整 system/user/assistant/tool 消息。

## 3. 状态语义

| status | 含义 |
| --- | --- |
| `running` | 进行中/已保存中间消息 |
| `completed` | agent 调用了 finish 或自然结束 |
| `budget_exceeded` | 时间/token 预算停止 |
| `llm_error` | LLM 请求失败 |
| `max_rounds` | 达到最大工具轮数，已请求最终总结 |

`budget_exceeded`/`max_rounds` 不是“研究成功”；恢复时应先读 summary 和 messages。

## 4. 恢复语义

- `agent --session <id> --goal "..."` 会读取已保存 messages，追加新的 user 消息；
- 不会重新创建 system prompt；沿用原会话；
- token 预算按本轮计算，但表里的 `tokens` 是累计值；
- 工具调用次数也是累计值；
- 如果原会话状态是 `completed`，仍可追加新目标继续，但建议先看 `agent-show`。

## 5. 边界

1. messages 可能很大（工具结果截断到 20k/条，整体 2M 字符上限）；
2. 不保存 API key、game key、环境变量；
3. 不是多用户权限系统；本地单用户；
4. 有基础压缩（`agent-compact` / 保存时超过 500k 字符会截断旧 tool 输出），但没有 LLM 摘要/语义压缩；
5. 恢复只是“继续对话”，不保证外部世界（实验/文件）没有变化；需要重新查 KB/证据。

## 6. 与评测/消融的关系

- `agent-eval`/`agent-ablation` 使用内存 DB，默认不写论文实验库；
- 如需要，可把 eval 的 session 写入 `agent_sessions` 做 trace 分析；当前未默认开启；
- 后续可在 `agent-show` 中显示每个工具调用的耗时和证据 ID。

## 7. 下一步

1. 消息自动摘要/压缩；
2. session 导入/导出 JSON；
3. 与 `events` 表通过 session_id 关联，支持精确回放；
4. Web 上按 goal/status 搜索；
5. 多用户/权限（需要额外认证层）。
