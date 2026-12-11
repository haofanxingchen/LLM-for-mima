# SymAgent 研究就绪度评分卡

> 生成时间：2026-12-11T14:35:18。这是平台工程就绪度，不是密码安全性或攻击能力指标。

## 总分：68.72 / 100

| 维度 | 权重 | 分数 |
| --- | ---: | ---: |
| kb | 40% | 68.09 |
| evidence | 30% | 73.21 |
| breadth | 20% | 47.62 |
| autonomy | 10% | 100.0 |

## 知识库

| 指标 | 值 |
| --- | ---: |
| 算法 | 42 |
| 标准 | 38 |
| 文献 | 230 |
| 攻击记录 | 141 |
| 测试向量 | 112 |
| 有标准的算法 | 36 |
| 有已核验攻击的算法 | 18 |
| 有实现能力的算法 | 5 |
| 待核验抽取候选 | 0 |

## 实验与证据

| 指标 | 值 |
| --- | ---: |
| 实验总数 | 57 |
| completed | 53 |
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
| cipher_has_standard | 85.71 |
| cipher_has_verified_attack | 42.86 |
| cipher_has_capability | 11.9 |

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
| cipher_experiment_coverage | 11.9 |
| method_coverage | 83.33 |

### autonomy_parts

| 指标 | 分数 |
| --- | ---: |
| memory_active | 100.0 |
| context_available | 100.0 |
| novelty_scan_present | 100.0 |
| review_present | 100.0 |

## 建议

- 优先补已核验攻击记录：按 `docs/research-gaps.md` 排序，回原文核对轮数/复杂度/概率。
- 有 completed 实验缺少 experiment_bundle：重跑/重记证据。
- 复现覆盖低：对论文要引用的实验至少做一次 `experiment-reproduce`。
- 抽取候选为空：可用 `symagent kb-extract --engine heuristic` 走通流程。

## 缺口 Top

| 算法 | 分数 | 主要缺口 |
| --- | ---: | --- |
| grain-128aead | 10 | no_verified_attack, no_platform_experiment, missing_probability, no_standard, stale_literature, no_capability |
| lblock | 10 | no_verified_attack, no_platform_experiment, missing_probability, no_standard, stale_literature, no_capability |
| piccolo | 10 | no_verified_attack, no_platform_experiment, missing_probability, no_standard, stale_literature, no_capability |
| camellia | 9 | no_verified_attack, no_platform_experiment, missing_probability, stale_literature, no_capability |
| chacha20 | 9 | no_verified_attack, no_platform_experiment, missing_probability, stale_literature, no_capability |
| cham | 9 | no_verified_attack, no_platform_experiment, missing_probability, no_standard, no_capability |
| clefia | 9 | no_verified_attack, no_platform_experiment, missing_probability, stale_literature, no_capability |
| hight | 9 | no_verified_attack, no_platform_experiment, missing_probability, stale_literature, no_capability |
