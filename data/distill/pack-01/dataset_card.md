# 论文蒸馏语料数据卡（Dataset Card）

- 生成时间：2026-12-24T17:45:52
- 论文数：50；蒸馏任务数：150；全文分块数：625
- 证据等级分布：{"fulltext": 25, "abstract": 24, "metadata": 1}
- A–K 类别分布：{"A": 7, "B": 4, "C": 4, "D": 4, "E": 4, "F": 4, "G": 4, "H": 6, "I": 4, "J": 4, "K": 5}

## 选材标准

- 优先：摘要完整、关联已核验攻击记录、全文已归档、已审批知识卡、近三年论文；
- 均衡：按 A–K 每类配额选取，再按得分补齐；
- 所有结构化事实来自本地 KB（`kb/literature`、`kb/benchmarks`、`kb/methods`、`data/library`），
  每条记录保留 `source_slug` 与 `url` 便于追溯。

## 文件说明

- `papers.jsonl`：每行一篇论文的完整记录（元数据、摘要、关联攻击、方法卡、知识卡、全文分块）；
- `tasks.jsonl`：教师模型蒸馏任务（instruction + input + 输出 JSON schema）；
- `verification_refs.jsonl`：用于校验教师输出的结构化事实（不放进任务输入）；
- `manifest.json`：所有文件 sha256 与选材清单；
- `dataset_card.md`：本文件。

## 使用建议

```powershell
# 1) 归档论文 PDF（可选，但能显著提升证据等级）
symagent library-add papers/ --ingest
symagent library-card-add <paper> --title ... --body ... --pages 3-4
symagent library-card-review <id> --approve
# 2) 重新选材并导出
symagent distill-export --out data/distill/pack-01 --per-category 4 --limit 60
```

把 `tasks.jsonl` 的 `instruction+input` 发给教师模型，要求严格 JSON 输出；
再用 `verification_refs.jsonl` 与 `symagent kb-extract`/`check_claim_contract` 的规则核对数值，
核验通过的摘要/方法卡再以 `library-card-add` + `library-card-review --approve` 回流知识库。

## 边界与许可

- 仅收录公开论文的元数据、摘要与用户本地归档的 PDF 文本；请遵守各论文/会议/出版方许可，不要分发未授权全文。
- `evidence_level=abstract` 的样本只能用于方法/思路蒸馏，不得当作具体复杂度数值的可靠来源。
- 蒸馏输出中的 `verified` 一律为 false，需人工/实验核验后才能进入正式知识库。
