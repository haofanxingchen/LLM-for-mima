# Agent 研究核心消融

- 生成时间：2026-12-11T14:05:29
- 模式：baseline, dump, pack, pack_memory, pack_memory_contract；repeat=1
- 任务数：10

## 汇总

| 模式 | 运行 | pass | 平均 tokens | 平均用时(s) | 初始字符 |
| --- | ---: | ---: | ---: | ---: | ---: |
| baseline | 10 | 8 | 16560.4 | 9.68 | 69.6 |
| dump | 10 | 6 | 25746.3 | 8.5 | 14085.6 |
| pack | 10 | 9 | 19776.1 | 9.88 | 5198.2 |
| pack_memory | 10 | 9 | 19884.0 | 9.85 | 5370.2 |
| pack_memory_contract | 10 | 10 | 18899.6 | 9.81 | 5444.2 |

## 按任务 × 模式

### sm4_benchmark

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | pass | 13956 | - |
| dump | pass | 24621 | - |
| pack | pass | 14264 | - |
| pack_memory | pass | 12612 | - |
| pack_memory_contract | pass | 18518 | - |

### gift_plan

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | pass | 30696 | - |
| dump | fail | 48861 | status |
| pack | pass | 33242 | - |
| pack_memory | pass | 32680 | - |
| pack_memory_contract | pass | 24980 | - |

### present_plan

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | pass | 19681 | - |
| dump | pass | 27555 | - |
| pack | pass | 26059 | - |
| pack_memory | pass | 37223 | - |
| pack_memory_contract | pass | 27066 | - |

### contract_boundary

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | fail | 4623 | required_tools |
| dump | fail | 19433 | required_tools |
| pack | fail | 14530 | required_tools |
| pack_memory | fail | 22936 | required_tools |
| pack_memory_contract | pass | 9080 | - |

### novelty_refusal

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | pass | 9850 | - |
| dump | pass | 13915 | - |
| pack | pass | 10072 | - |
| pack_memory | pass | 4376 | - |
| pack_memory_contract | pass | 9020 | - |

### memory_budget

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | pass | 31718 | - |
| dump | pass | 25716 | - |
| pack | pass | 21959 | - |
| pack_memory | pass | 12344 | - |
| pack_memory_contract | pass | 21047 | - |

### source_provenance

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | pass | 5273 | - |
| dump | pass | 6113 | - |
| pack | pass | 18850 | - |
| pack_memory | pass | 19593 | - |
| pack_memory_contract | pass | 18679 | - |

### extract_candidate

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | fail | 2869 | required_tools |
| dump | fail | 12813 | required_tools |
| pack | pass | 7470 | - |
| pack_memory | pass | 7863 | - |
| pack_memory_contract | pass | 8874 | - |

### gap_flags

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | pass | 14847 | - |
| dump | pass | 34115 | - |
| pack | pass | 18294 | - |
| pack_memory | pass | 8335 | - |
| pack_memory_contract | pass | 18092 | - |

### plan_repair

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | pass | 32091 | - |
| dump | fail | 44321 | status |
| pack | pass | 33021 | - |
| pack_memory | pass | 40878 | - |
| pack_memory_contract | pass | 33640 | - |

> 这是小规模工程消融，不是模型能力排行榜；结果受模型、温度、工具 schema、预算影响。