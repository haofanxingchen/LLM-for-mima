---
name: literature-scout
description: 用知识库、全文文献库和前沿扫描定位论文/方法/攻击记录，产出带出处的候选而不是“凭记忆引用”。
roles: scout, theorist, lead, steward
tags: [literature, library, scout, frontier, provenance]
---

# 文献侦察（Literature Scout）

## 1. 检索顺序

1. `get_research_context`：确认目标算法/方法的基线、缺口与已核验基准。
2. `search_kb` + `get_method_card`：先看本地结构化知识与方法卡。
3. `frontier_scan`：看 2025+ 最新方向与外部来源。
4. 全文库：`library_search` 搜已归档论文页面，再用 `library_read` 按页精读；`library_cards` 查看已审批知识卡。
5. 如果手头有本地 PDF，可提示用户运行 `symagent library-add <pdf>`（或让 lead 安排），不要编造全文内容。

## 2. 产出格式

每条候选写明：
- 论文 slug / 标题 / 年份 / 来源 URL；
- 来源类型：`seed` / `indexed` / `auto` / `library` / `user`；
- 摘录/页码（全文库引用必须带页码范围）；
- 对本地 KB 的增量：新方法卡字段、待补攻击记录、还是仅背景。

## 3. 边界

- `extract_kb_record` 只产生 `verified=false` 候选，永不自动核验。
- 没有读到原文时，明确写“摘要级线索，待原文核验”，不得编造轮数/复杂度数字。
- 发现重复/已有结论时优先标 `covered`，不要包装成新发现。
