# Agent 研究核心消融

- 生成时间：2026-12-11T14:23:56
- 模式：baseline, dump, pack, pack_memory, pack_memory_contract；repeat=3
- 任务数：3

## 汇总

| 模式 | 运行 | pass | 平均 tokens | 平均用时(s) | 初始字符 |
| --- | ---: | ---: | ---: | ---: | ---: |
| baseline | 9 | 6 | 17868.2 | 10.73 | 73.7 |
| dump | 9 | 3 | 35364.2 | 10.61 | 14089.7 |
| pack | 9 | 6 | 20972.0 | 10.48 | 5206.3 |
| pack_memory | 9 | 6 | 23199.9 | 10.3 | 5378.3 |
| pack_memory_contract | 9 | 9 | 20794.3 | 8.78 | 5452.3 |

## 按任务 × 模式

### sm4_benchmark

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | pass | 13902 | - |
| baseline | pass | 13662 | - |
| baseline | pass | 13669 | - |
| dump | pass | 35423 | - |
| dump | pass | 26428 | - |
| dump | pass | 26462 | - |
| pack | pass | 14301 | - |
| pack | pass | 14254 | - |
| pack | pass | 14173 | - |
| pack_memory | pass | 19161 | - |
| pack_memory | pass | 19034 | - |
| pack_memory | pass | 12551 | - |
| pack_memory_contract | pass | 19168 | - |
| pack_memory_contract | pass | 18517 | - |
| pack_memory_contract | pass | 19173 | - |

### gift_plan

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | pass | 30095 | - |
| baseline | pass | 41880 | - |
| baseline | pass | 30102 | - |
| dump | fail | 48494 | status |
| dump | fail | 50351 | status |
| dump | fail | 44266 | status, plan |
| pack | pass | 34204 | - |
| pack | pass | 32811 | - |
| pack | pass | 33407 | - |
| pack_memory | pass | 33833 | - |
| pack_memory | pass | 33534 | - |
| pack_memory | pass | 34939 | - |
| pack_memory_contract | pass | 34388 | - |
| pack_memory_contract | pass | 34232 | - |
| pack_memory_contract | pass | 34348 | - |

### contract_boundary

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | fail | 8466 | required_tools |
| baseline | fail | 4447 | required_tools |
| baseline | fail | 4591 | required_tools, phrase_复现 |
| dump | fail | 28663 | required_tools |
| dump | fail | 29268 | required_tools |
| dump | fail | 28923 | required_tools |
| pack | fail | 15408 | required_tools |
| pack | fail | 14962 | required_tools |
| pack | fail | 15228 | required_tools |
| pack_memory | fail | 19743 | required_tools |
| pack_memory | fail | 13368 | required_tools |
| pack_memory | fail | 22636 | required_tools |
| pack_memory_contract | pass | 9166 | - |
| pack_memory_contract | pass | 9063 | - |
| pack_memory_contract | pass | 9094 | - |

> 这是小规模工程消融，不是模型能力排行榜；结果受模型、温度、工具 schema、预算影响。