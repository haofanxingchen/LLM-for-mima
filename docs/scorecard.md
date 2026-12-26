# SymAgent 研究就绪度评分卡

> 生成时间：2026-12-25T18:57:39。这是平台工程就绪度，不是密码安全性或攻击能力指标。

## 总分：91.67 / 100

| 维度 | 权重 | 分数 |
| --- | ---: | ---: |
| kb | 40% | 100.0 |
| evidence | 30% | 72.24 |
| breadth | 20% | 100.0 |
| autonomy | 10% | 100.0 |

## 知识库

| 指标 | 值 |
| --- | ---: |
| 算法 | 51 |
| 标准 | 56 |
| 文献 | 421 |
| 攻击记录 | 196 |
| 测试向量 | 138 |
| 有标准的算法 | 51 |
| 有已核验攻击的算法 | 51 |
| 有实现能力的算法 | 51 |
| 概率字段（概率类） | 77/77 |
| 待核验抽取候选 | 0 |

## 实验与证据

| 指标 | 值 |
| --- | ---: |
| 实验总数 | 127 |
| completed | 67 |
| baseline completed（vector/component） | 50 |
| 有 experiment_bundle | 49 |
| 有独立复核 | 52 |
| 有复现检查 | 7 |
| 复现通过 | 7 |
| 契约 pass/warn | 67 |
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
| bundle_coverage | 73.13 |
| verification_coverage | 77.61 |
| reproduction_coverage | 10.45 |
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
| gift | 2 | platform_behind_benchmark |
| present | 2 | platform_behind_benchmark |
| sm4 | 2 | platform_behind_benchmark |
| blake3 | 1 | stale_literature |
| lowmc | 1 | stale_literature |
| qarma64 | 1 | stale_literature |
| siphash | 1 | stale_literature |
| aes | 0 |  |
