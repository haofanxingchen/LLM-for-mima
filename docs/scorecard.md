# SymAgent 研究就绪度评分卡

> 生成时间：2026-12-19T00:17:08。这是平台工程就绪度，不是密码安全性或攻击能力指标。

## 总分：91.29 / 100

| 维度 | 权重 | 分数 |
| --- | ---: | ---: |
| kb | 40% | 99.16 |
| evidence | 30% | 80.41 |
| breadth | 20% | 100.0 |
| autonomy | 10% | 75.0 |

## 知识库

| 指标 | 值 |
| --- | ---: |
| 算法 | 43 |
| 标准 | 45 |
| 文献 | 337 |
| 攻击记录 | 214 |
| 测试向量 | 123 |
| 有标准的算法 | 43 |
| 有已核验攻击的算法 | 43 |
| 有实现能力的算法 | 43 |
| 概率字段（概率类） | 75/79 |
| 待核验抽取候选 | 0 |

## 实验与证据

| 指标 | 值 |
| --- | ---: |
| 实验总数 | 159 |
| completed | 116 |
| baseline completed（vector/component） | 43 |
| 有 experiment_bundle | 116 |
| 有独立复核 | 116 |
| 有复现检查 | 32 |
| 复现通过 | 31 |
| 契约 pass/warn | 90 |
| 契约 fail | 26 |
| novelty 扫描 | 1 |
| LLM 审稿 | 0 |

## 子分数明细

### kb_parts

| 指标 | 分数 |
| --- | ---: |
| vector_verified | 100.0 |
| cipher_has_vector | 100.0 |
| cipher_has_standard | 100.0 |
| cipher_has_verified_attack | 100.0 |
| cipher_has_capability | 100.0 |
| probability_coverage | 94.94 |

### evidence_parts

| 指标 | 分数 |
| --- | ---: |
| bundle_coverage | 100.0 |
| verification_coverage | 100.0 |
| reproduction_coverage | 27.59 |
| reproduction_ok | 96.88 |
| contract_pass | 77.59 |

### breadth_parts

| 指标 | 分数 |
| --- | ---: |
| cipher_experiment_coverage | 100.0 |
| method_coverage | 100.0 |

### autonomy_parts

| 指标 | 分数 |
| --- | ---: |
| memory_active | 100.0 |
| context_available | 100.0 |
| novelty_scan_present | 100.0 |
| review_present | 0.0 |

## 建议

- 复现覆盖低：对论文要引用的实验至少做一次 `experiment-reproduce`。
- 有 26 个 completed 实验契约 fail：先补复核/证据，或把结论降级为 partial。
- 还没有 llm_review 证据：对代表性实验跑一次 rubric 审稿。
- 抽取候选为空：可用 `symagent kb-extract --engine heuristic` 走通流程。

## 缺口 Top

| 算法 | 分数 | 主要缺口 |
| --- | ---: | --- |
| aes | 2 | missing_probability, reduced_round_boundary |
| alzette | 1 | reduced_round_boundary |
| ascon | 1 | reduced_round_boundary |
| belt | 1 | reduced_round_boundary |
| camellia | 1 | reduced_round_boundary |
| chacha20 | 1 | reduced_round_boundary |
| cham | 1 | reduced_round_boundary |
| clefia | 1 | reduced_round_boundary |
