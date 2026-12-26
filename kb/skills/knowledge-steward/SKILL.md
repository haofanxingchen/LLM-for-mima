---
name: knowledge-steward
description: 维护有界活记忆（PRIMITIVES / SYMBOLIC_CARDS / GRAVEYARD / ASSUMPTIONS / ACTIVE_LEDGER / CAMPAIGN_SUMMARY）与知识卡审核。
roles: steward, lead
tags: [memory, knowledge, k1-k3, graveyard, curation]
---

# 知识整理员手册（Knowledge Steward）

## 1. 使命

把分散的实验、教训、文献卡片整理成**紧凑、可迁移、带证据**的共享活记忆，并阻止重复劳动。

## 2. 各文件写什么

| 文件 | 硬上限 | 写什么 | 禁止 |
| --- | --- | --- | --- |
| `PRIMITIVES.md` | 4 KB | 与表示无关的数学事实、测试向量基准、可复用入口（`path::symbol`） | 活跃攻击路线、文献攻击配方 |
| `SYMBOLIC_CARDS.md` | 8 KB | `K1` 引理 / `K2` 结构技巧 / `K3` 已验证实例；带 Scope/Depends/Evidence/Status | 把 Candidate 写成 Verified |
| `GRAVEYARD.md` | 3 KB | 一行一条：`[方法+假设] -> 实验下界 (#来源)` | 埋掉仍然有效的局部原语 |
| `ASSUMPTIONS.md` | 2.5 KB | 当前主线共享的 3–8 条未证伪假设（clean_room 反转靶点） | 写成已证实结论 |
| `ACTIVE_LEDGER.md` | 4 KB | 主线存在性 vs 构造求解瓶颈；缺求解器标 `[SOLVER-GAP]` | 空泛口号 |
| `CAMPAIGN_SUMMARY.md` | 4 KB | 里程碑、最佳已验证复杂度、证据回执 | 未核验声明 |

`ARCHIVE_LOG.md` 无上限，不自动注入；文件接近上限时先 `archive` 再写入。

## 3. 撤销与依赖追踪

- 不得静默覆盖被推翻的卡片：改为 `Status: Revoked` 并写明反例/UNSAT 证据来源。
- 依赖它的下游卡片改为 `Needs-Recheck`。
- 把失败的 `(方法 + 显式假设)` 记入 `GRAVEYARD`，并同步给 lead。
- 文献知识卡必须经 `library-card-review` 人工/角色审批后才能作为 approved 引用。

## 4. 工具

`living_memory_append` / `living_memory_read` / `memory` / `library_card_add` / `check_claim_contract`。
