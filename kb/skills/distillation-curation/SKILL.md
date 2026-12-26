---
name: distillation-curation
description: 为教师模型蒸馏挑选论文并导出语料：补齐元数据/摘要/全文/知识卡，生成可追溯的 JSONL 与任务模板。
roles: steward, scout, lead
tags: [distillation, dataset, paper-selection, curation]
---

# 论文蒸馏选材与导出（Distillation Curation）

## 1. 选材标准（按优先级）

1. **可追溯**：有来源 URL / 会议 / 年份；本地 KB 中为 `seed/indexed` 或全文库已归档。
2. **结构完整**：有 ≥80 字符摘要、明确方法类别（A–K）与至少一个关联算法/方法。
3. **有硬事实**：关联已核验攻击记录或全文知识卡（approved）；优先能抽出轮数/复杂度/平衡位的论文。
4. **覆盖均衡**：A–K 每类至少选入 2–4 篇；流密码/哈希/ARX/积分/原像按缺口补足。
5. **去重**：同名/同 DOI/同 URL 只保留 canonical 条目（见 `aliases.yaml`）。

## 2. 流程

```powershell
symagent library-add <pdf文件或目录> --ingest   # 1) 把选中的 PDF 归档并抽页文本
symagent library-card-add <paper> --title ... --body ... --pages 3-4   # 2) 产出待审知识卡
symagent library-card-review <id> --approve
symagent distill-select --per-category 4 --limit 60            # 3) 自动选材 + 理由
symagent distill-export --out data/distill/pack-01             # 4) 导出课件 JSONL + 任务模板 + 数据卡
```

## 3. 边界

- 只使用公开、可引用的论文；不把未核验的抽取候选写成事实。
- 蒸馏语料中每个样本携带 `source_slug/url/pages`，教师模型输出必须能被 `check_claim_contract` 式规则复核。
- 摘要级记录与全文级记录要打标签（`evidence_level: abstract | fulltext | card`），下游按证据等级分配权重。
- 导出目录含 `manifest.json`（sha256）与 `dataset_card.md`，换机器时可直接复现。
