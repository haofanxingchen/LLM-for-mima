# SymAgent 研究就绪度评分卡

> 生成时间：2026-12-11T22:29:20。这是平台工程就绪度，不是密码安全性或攻击能力指标。

## 总分：92.07 / 100

| 维度 | 权重 | 分数 |
| --- | ---: | ---: |
| kb | 40% | 100.0 |
| evidence | 30% | 73.57 |
| breadth | 20% | 100.0 |
| autonomy | 10% | 100.0 |

## 知识库

| 指标 | 值 |
| --- | ---: |
| 算法 | 42 |
| 标准 | 44 |
| 文献 | 275 |
| 攻击记录 | 169 |
| 测试向量 | 118 |
| 有标准的算法 | 42 |
| 有已核验攻击的算法 | 42 |
| 有实现能力的算法 | 42 |
| 概率字段（概率类） | 73/73 |
| 待核验抽取候选 | 0 |

## 实验与证据

| 指标 | 值 |
| --- | ---: |
| 实验总数 | 103 |
| completed | 56 |
| baseline completed（vector/component） | 42 |
| 有 experiment_bundle | 38 |
| 有独立复核 | 51 |
| 有复现检查 | 5 |
| 复现通过 | 5 |
| 契约 pass/warn | 56 |
| 契约 fail | 0 |
| novelty 扫描 | 16 |
| LLM 审稿 | 2 |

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
| bundle_coverage | 67.86 |
| verification_coverage | 91.07 |
| reproduction_coverage | 8.93 |
| reproduction_ok | 100.0 |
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
| review_present | 100.0 |

## 建议

- 有 completed 实验缺少 experiment_bundle：重跑/重记证据。
- 复现覆盖低：对论文要引用的实验至少做一次 `experiment-reproduce`。
- 抽取候选为空：可用 `symagent kb-extract --engine heuristic` 走通流程。

## 缺口 Top

| 算法 | 分数 | 主要缺口 |
| --- | ---: | --- |
| aes | 0 |  |
| alzette | 0 |  |
| ascon | 0 |  |
| camellia | 0 |  |
| chacha20 | 0 |  |
| cham | 0 |  |
| clefia | 0 |  |
| craft | 0 |  |
