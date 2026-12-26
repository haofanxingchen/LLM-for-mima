# 有界共享活记忆（Living Memory）

> 代码：`src/symagent/living_memory.py`；数据：`data/memory/*.md`（可用 `SYMAGENT_MEMORY_DIR` 覆盖）。
> 命令：`symagent living-memory [--sync] [--append "NAME:..." ] [--archive NAME [--contains 子串]] [--json]`
> Agent 工具：`living_memory_read`、`living_memory_append`（`finish`/`load_skill` 之外受角色白名单约束）

## 设计来源

参考 CipherLab 的“四层有界活记忆”：把跨 wake/跨角色的共享结论写成小文件，每个文件有**硬 UTF-8 字节上限**，
写入前校验；超限时报错并列出最占空间的行，要求先归档到无上限的 `ARCHIVE_LOG.md`，因此注入提示词时不会静默截断。

## 文件与上限

| 文件 | 上限 | 可见范围 | 记录规则 |
| --- | ---: | --- | --- |
| `PRIMITIVES.md` | 4 KB | standard / clean_room / zero_import | 只写表示无关原语、测试向量、可复用入口，**不写活跃路线** |
| `SYMBOLIC_CARDS.md` | 8 KB | standard | `[K1/K2/K3|Status] 标题 | Scope | Depends | Evidence | Rule` |
| `GRAVEYARD.md` | 3 KB | standard / clean_room | `- [cipher: 方法+假设] -> 下界/失败原因 (#来源)` |
| `ASSUMPTIONS.md` | 2.5 KB | standard / clean_room | 3–8 条共享未证伪假设（clean_room 反转靶点） |
| `ACTIVE_LEDGER.md` | 4 KB | standard | 主线存在性 vs 构造求解瓶颈，缺求解器标 `[SOLVER-GAP]` |
| `CAMPAIGN_SUMMARY.md` | 4 KB | standard | 阶段里程碑/最佳已验证复杂度/证据回执 |
| `ARCHIVE_LOG.md` | 无上限 | 不自动注入 | 归档历史 |

隔离模式可见性：`standard` 看前 6 个；`clean_room` 只看 `PRIMITIVES` `GRAVEYARD` `ASSUMPTIONS`；`zero_import` 只看 `PRIMITIVES`。
隔离角色对活记忆**只读**。

## 同步规则（幂等）

```powershell
symagent living-memory --sync
```

- `GRAVEYARD`：`kb/exploration/negative-results.yaml` 的 9 条平台负结果（标记 `#neg:<id>`）+ `research_memory` 中 active 的 `lesson`（最多 8 条，标记 `#src:mem-lesson-...`）；
- `SYMBOLIC_CARDS`：active 且 `confidence` 高的 `result`（最多 10 条，`[K3|Verified] ... (#src:mem-result-<id>)`）；
- `ASSUMPTIONS`：`kb/exploration/hypotheses.yaml` 前 4 条（`#hyp:<id>`）；
- `CAMPAIGN_SUMMARY`：当天实验/证据/活跃记忆计数快照（`#snapshot:<date>:<exp>:<ev>`）；
- 每层超限时不会崩溃：返回 JSON 的 `skipped_over_budget` 会列出该层并停止继续追加。

手工追加/归档：

```powershell
symagent living-memory --append "GRAVEYARD:[sm4:differential] -> 4轮特征命中2025文献，novelty=high"
symagent living-memory --archive GRAVEYARD                 # 正文移入 ARCHIVE_LOG 并重置
symagent living-memory --archive SYMBOLIC_CARDS --contains "Needs-Recheck"
```

## 与角色/团队集成

- `roles.system_prompt(role, memory_block=...)` 会把可见层渲染进系统提示词；
- `agent/loop.py` 在创建会话时按 `isolation` 自动注入；`team.py` 在团队开始与 `steward` 步骤后自动同步；
- 新增检查：`tests/test_living_memory.py`、`tests/test_loop_guard_and_tools.py`。
