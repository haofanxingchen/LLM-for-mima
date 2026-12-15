# SymAgent 研究就绪度评分卡

> 生成时间：2026-12-15T19:57:29。这是平台工程就绪度，不是密码安全性或攻击能力指标。

## 总分：93.57 / 100

| 维度 | 权重 | 分数 |
| --- | ---: | ---: |
| kb | 40% | 100.0 |
| evidence | 30% | 86.91 |
| breadth | 20% | 100.0 |
| autonomy | 10% | 75.0 |

## 知识库

| 指标 | 值 |
| --- | ---: |
| 算法 | 43 |
| 标准 | 45 |
| 文献 | 302 |
| 攻击记录 | 189 |
| 测试向量 | 121 |
| 有标准的算法 | 43 |
| 有已核验攻击的算法 | 43 |
| 有实现能力的算法 | 43 |
| 概率字段（概率类） | 75/75 |
| 待核验抽取候选 | 0 |

## 实验与证据

| 指标 | 值 |
| --- | ---: |
| 实验总数 | 60 |
| completed | 17 |
| baseline completed（vector/component） | 43 |
| 有 experiment_bundle | 17 |
| 有独立复核 | 17 |
| 有复现检查 | 8 |
| 复现通过 | 7 |
| 契约 pass/warn | 17 |
| 契约 fail | 0 |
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
| probability_coverage | 100.0 |

### evidence_parts

| 指标 | 分数 |
| --- | ---: |
| bundle_coverage | 100.0 |
| verification_coverage | 100.0 |
| reproduction_coverage | 47.06 |
| reproduction_ok | 87.5 |
| contract_pass | 100.0 |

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

- 还没有 llm_review 证据：对代表性实验跑一次 rubric 审稿。
- 抽取候选为空：可用 `symagent kb-extract --engine heuristic` 走通流程。

## 缺口 Top

| 算法 | 分数 | 主要缺口 |
| --- | ---: | --- |
| alzette | 6 | method_gap, baseline_only, reduced_round_boundary |
| belt | 6 | method_gap, baseline_only, reduced_round_boundary |
| grain-128aead | 6 | method_gap, baseline_only, reduced_round_boundary |
| hight | 6 | method_gap, baseline_only, reduced_round_boundary |
| salsa20 | 6 | method_gap, baseline_only, reduced_round_boundary |
| sha3 | 6 | method_gap, baseline_only, reduced_round_boundary |
| xoodoo | 6 | method_gap, baseline_only, reduced_round_boundary |
| xtea | 6 | method_gap, baseline_only, reduced_round_boundary |
