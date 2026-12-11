# SymAgent 研究就绪度评分卡

> 生成时间：2026-12-11T17:11:58。这是平台工程就绪度，不是密码安全性或攻击能力指标。

## 总分：87.8 / 100

| 维度 | 权重 | 分数 |
| --- | ---: | ---: |
| kb | 40% | 89.58 |
| evidence | 30% | 73.21 |
| breadth | 20% | 100.0 |
| autonomy | 10% | 100.0 |

## 知识库

| 指标 | 值 |
| --- | ---: |
| 算法 | 42 |
| 标准 | 44 |
| 文献 | 257 |
| 攻击记录 | 157 |
| 测试向量 | 112 |
| 有标准的算法 | 42 |
| 有已核验攻击的算法 | 42 |
| 有实现能力的算法 | 42 |
| 概率字段（概率类） | 30/80 |
| 待核验抽取候选 | 0 |

## 实验与证据

| 指标 | 值 |
| --- | ---: |
| 实验总数 | 99 |
| completed | 53 |
| baseline completed（vector/component） | 42 |
| 有 experiment_bundle | 35 |
| 有独立复核 | 48 |
| 有复现检查 | 5 |
| 复现通过 | 5 |
| 契约 pass/warn | 53 |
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
| probability_coverage | 37.5 |

### evidence_parts

| 指标 | 分数 |
| --- | ---: |
| bundle_coverage | 66.04 |
| verification_coverage | 90.57 |
| reproduction_coverage | 9.43 |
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
| gift | 3 | platform_behind_benchmark, missing_probability |
| present | 3 | platform_behind_benchmark, missing_probability |
| simon | 3 | platform_behind_benchmark, missing_probability |
| sm4 | 3 | platform_behind_benchmark, missing_probability |
| speck | 3 | platform_behind_benchmark, missing_probability |
| aes | 1 | missing_probability |
| chacha20 | 1 | missing_probability |
| cham | 1 | missing_probability |
