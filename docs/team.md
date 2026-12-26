# 多角色研究团队（Team）与技能包（Skills）

> 代码：`src/symagent/roles.py`、`src/symagent/team.py`、`src/symagent/skills.py`；
> 技能：`kb/skills/<name>/SKILL.md`；数据：`team_runs` 表 + `data/team_runs/<slug>/blackboard.md`。
> 命令：`symagent roles`、`symagent skills`、`symagent skill-show <name>`、`symagent team ...`、`symagent team-runs/team-show/team-resume`。

## 团队运行流程

```powershell
symagent team --goal "为 PRESENT 寻找 5 轮后仍可复核的差分/线性区分器候选" `
  --cipher present --roles scout,theorist,experimenter,verifier,steward `
  --max-tool-rounds 6 --max-seconds-per-role 240 --total-seconds 900

symagent team-runs
symagent team-show 1
symagent team-resume 1          # 从暂停/失败步骤继续（已完成步骤不重跑）
```

- 每个角色是一次独立的 `agent` 会话（`agent_sessions.role/team_run_id/isolation` 可审计），拥有自己的系统提示词、技能摘要、工具白名单、活记忆可见层与时间/token 预算；
- 步骤间通过 `_handoff_prompt` 传递最近 4 个已完成步骤的摘要（单条截断 1800 字符）；结果追加到 `blackboard.md`；
- 每步结束都写回 `team_runs.state_json`（检查点）；若某步返回 `budget_exceeded / llm_error / error`，整个 run 暂停为 `paused` 并记录 `last_error`，`team-resume` 从该步继续；
- 未配置 LLM 时 `team` 直接返回 `paused` + `LLM not configured`，不会创建空会话；
- `steward` 步骤完成后自动调用 `living_memory.sync_from_db(conn)`；
- 全部完成 → `completed`，最终摘要取最后一个完成步骤，并写 `blackboard.md`。

## 角色一览

| 角色 | 隔离 | 默认技能 | 说明 |
| --- | --- | --- | --- |
| `lead` | standard | cryptanalytic-hypothesis, compute-engineering, knowledge-steward, literature-scout, distillation-curation | 全部工具；拆解/裁决/汇总 |
| `scout` | standard | literature-scout, distillation-curation | 只读检索与候选提出，不跑实验 |
| `theorist` | standard | cryptanalytic-hypothesis | 假设/建模/计划，可跑小规模搜索 |
| `experimenter` | standard | compute-engineering, cryptanalytic-hypothesis | 实验工具、异步作业、计划/证据 |
| `verifier` | **clean_room** | zero-import-verification | 看不到 context/实验结论/知识卡，独立复算 |
| `steward` | standard | knowledge-steward, distillation-curation | 维护活记忆/知识卡（pending） |
| `critic` | standard | cryptanalytic-hypothesis, zero-import-verification | 审稿/契约/证据边界，不能跑代码 |
| `clean_room` | **clean_room** | paradigm-shift | 范式反转探针，只读三层记忆 |

`execute_tool` 入口处强制校验 `roles.tool_allowed(ctx.role, name)`（`finish`/`load_skill` 始终允许），
因此即使模型试图越权调用，也会收到 `tool '...' is not allowed for role '...'` 而不是执行。

## 技能包（kb/skills）

| 技能 | 绑定角色 | 主题 |
| --- | --- | --- |
| `cryptanalytic-hypothesis` | theorist, experimenter, lead, critic | 可证伪假设、基线、复核与契约 |
| `compute-engineering` | experimenter, theorist, lead | 同步/异步计算通道与预算护栏 |
| `knowledge-steward` | steward, lead | 活记忆 K1/K2/K3、GRAVEYARD、撤销追踪、卡片审核 |
| `literature-scout` | scout, theorist, lead, steward | 检索顺序、出处与证据等级 |
| `zero-import-verification` | verifier, critic | 隔离首稿、独立复算清单 |
| `paradigm-shift` | clean_room, lead, theorist | 反转假设与廉价证伪探针 |
| `distillation-curation` | steward, scout, lead | 论文选材标准与蒸馏导出流程 |

- 角色系统提示词自动注入已绑定技能的**摘要**（≤ 4500 字符），全文通过 `load_skill(name)` 按需读取；
- 可在 `symagent agent --role scout --skills distillation-curation ...` 中给单 agent 追加技能；
- 新增技能只需在 `kb/skills/<name>/SKILL.md` 写 YAML frontmatter（`name/description/roles/tags`）。

## 与单 agent 的关系

- 单 agent 默认行为保持向后兼容：`symagent agent --goal ...` 仍使用原系统提示词，但现在同样支持 `--role`、`--skills`，并自动附加活记忆（按 isolation 过滤）与循环护栏；
- 团队只是“按顺序跑多个角色会话 + 黑板/检查点”，不替代 `campaign` 的研究计划树；两者可组合（scout 产出 `propose_hypothesis`/`extract_kb_record`，experimenter 用 `create_plan`/`run_plan` 落库）。
