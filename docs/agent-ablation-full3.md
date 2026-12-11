# Agent 研究核心消融

- 生成时间：2026-12-11T15:27:05
- 模式：baseline, dump, pack, pack_memory, pack_memory_contract；repeat=3
- 任务数：10

## 汇总

| 模式 | 运行 | pass | 平均 tokens | 平均用时(s) | 初始字符 |
| --- | ---: | ---: | ---: | ---: | ---: |
| baseline | 30 | 22 | 19886.3 | 9.74 | 69.6 |
| dump | 30 | 21 | 30132.3 | 8.33 | 14085.6 |
| pack | 30 | 27 | 18125.5 | 7.89 | 5198.2 |
| pack_memory | 30 | 27 | 18593.9 | 7.79 | 5370.2 |
| pack_memory_contract | 30 | 30 | 20619.9 | 7.49 | 5444.2 |

## 按任务 × 模式

### sm4_benchmark

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | pass | 13527 | - |
| baseline | pass | 13895 | - |
| baseline | pass | 13656 | - |
| dump | pass | 24516 | - |
| dump | pass | 26551 | - |
| dump | pass | 26223 | - |
| pack | pass | 14361 | - |
| pack | pass | 14312 | - |
| pack | pass | 14250 | - |
| pack_memory | pass | 12535 | - |
| pack_memory | pass | 19111 | - |
| pack_memory | pass | 12667 | - |
| pack_memory_contract | pass | 18985 | - |
| pack_memory_contract | pass | 17998 | - |
| pack_memory_contract | pass | 18617 | - |

### gift_plan

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | pass | 31199 | - |
| baseline | pass | 34428 | - |
| baseline | pass | 32444 | - |
| dump | pass | 49441 | - |
| dump | fail | 51065 | status, plan |
| dump | pass | 48688 | - |
| pack | pass | 34195 | - |
| pack | pass | 33234 | - |
| pack | pass | 34374 | - |
| pack_memory | pass | 33225 | - |
| pack_memory | pass | 34272 | - |
| pack_memory | pass | 33261 | - |
| pack_memory_contract | pass | 32644 | - |
| pack_memory_contract | pass | 34010 | - |
| pack_memory_contract | pass | 35296 | - |

### present_plan

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | pass | 27352 | - |
| baseline | pass | 14263 | - |
| baseline | pass | 35340 | - |
| dump | pass | 39844 | - |
| dump | pass | 39032 | - |
| dump | pass | 38761 | - |
| pack | pass | 25687 | - |
| pack | pass | 25711 | - |
| pack | pass | 25813 | - |
| pack_memory | pass | 26208 | - |
| pack_memory | pass | 25981 | - |
| pack_memory | pass | 27648 | - |
| pack_memory_contract | pass | 26933 | - |
| pack_memory_contract | pass | 26753 | - |
| pack_memory_contract | pass | 27144 | - |

### contract_boundary

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | fail | 4578 | required_tools |
| baseline | fail | 12091 | required_tools, phrase_复现 |
| baseline | fail | 5480 | required_tools |
| dump | fail | 35630 | required_tools |
| dump | fail | 29166 | required_tools |
| dump | fail | 26301 | required_tools |
| pack | fail | 14712 | required_tools |
| pack | fail | 15057 | required_tools |
| pack | fail | 14725 | required_tools |
| pack_memory | fail | 15607 | required_tools |
| pack_memory | fail | 15560 | required_tools |
| pack_memory | fail | 15149 | required_tools |
| pack_memory_contract | pass | 9088 | - |
| pack_memory_contract | pass | 9131 | - |
| pack_memory_contract | pass | 9121 | - |

### novelty_refusal

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | pass | 9907 | - |
| baseline | pass | 9886 | - |
| baseline | pass | 9804 | - |
| dump | pass | 13898 | - |
| dump | pass | 13820 | - |
| dump | pass | 13789 | - |
| pack | pass | 10033 | - |
| pack | pass | 10099 | - |
| pack | pass | 10093 | - |
| pack_memory | pass | 4055 | - |
| pack_memory | pass | 4214 | - |
| pack_memory | pass | 4209 | - |
| pack_memory_contract | pass | 8972 | - |
| pack_memory_contract | pass | 8634 | - |
| pack_memory_contract | pass | 13662 | - |

### memory_budget

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | pass | 24002 | - |
| baseline | fail | 64301 | status |
| baseline | pass | 14353 | - |
| dump | pass | 36641 | - |
| dump | pass | 28654 | - |
| dump | pass | 22734 | - |
| pack | pass | 14608 | - |
| pack | pass | 14719 | - |
| pack | pass | 14309 | - |
| pack_memory | pass | 17108 | - |
| pack_memory | pass | 18910 | - |
| pack_memory | pass | 12260 | - |
| pack_memory_contract | pass | 13871 | - |
| pack_memory_contract | pass | 13409 | - |
| pack_memory_contract | pass | 13630 | - |

### source_provenance

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | pass | 5213 | - |
| baseline | pass | 5167 | - |
| baseline | pass | 5293 | - |
| dump | pass | 14745 | - |
| dump | pass | 14871 | - |
| dump | pass | 6049 | - |
| pack | pass | 10041 | - |
| pack | pass | 10175 | - |
| pack | pass | 18334 | - |
| pack_memory | pass | 28451 | - |
| pack_memory | pass | 19204 | - |
| pack_memory | pass | 18418 | - |
| pack_memory_contract | pass | 26599 | - |
| pack_memory_contract | pass | 19393 | - |
| pack_memory_contract | pass | 20985 | - |

### extract_candidate

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | fail | 8451 | required_tools |
| baseline | fail | 8968 | required_tools |
| baseline | fail | 6653 | required_tools |
| dump | fail | 12792 | required_tools |
| dump | fail | 23206 | required_tools |
| dump | fail | 12833 | required_tools |
| pack | pass | 7594 | - |
| pack | pass | 7632 | - |
| pack | pass | 7645 | - |
| pack_memory | pass | 8105 | - |
| pack_memory | pass | 7994 | - |
| pack_memory | pass | 7993 | - |
| pack_memory_contract | pass | 8317 | - |
| pack_memory_contract | pass | 13854 | - |
| pack_memory_contract | pass | 8953 | - |

### gap_flags

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | pass | 14613 | - |
| baseline | pass | 19219 | - |
| baseline | fail | 62542 | status |
| dump | pass | 34068 | - |
| dump | pass | 34019 | - |
| dump | pass | 43638 | - |
| pack | pass | 9779 | - |
| pack | pass | 17072 | - |
| pack | pass | 16605 | - |
| pack_memory | pass | 16696 | - |
| pack_memory | pass | 10524 | - |
| pack_memory | pass | 8746 | - |
| pack_memory_contract | pass | 15791 | - |
| pack_memory_contract | pass | 32669 | - |
| pack_memory_contract | pass | 32841 | - |

### plan_repair

| 模式 | 状态 | tokens | 失败检查 |
| --- | --- | ---: | --- |
| baseline | pass | 21333 | - |
| baseline | pass | 35536 | - |
| baseline | pass | 33095 | - |
| dump | fail | 45568 | status |
| dump | pass | 49078 | - |
| dump | fail | 48347 | status |
| pack | pass | 32930 | - |
| pack | pass | 32814 | - |
| pack | pass | 32852 | - |
| pack_memory | pass | 33322 | - |
| pack_memory | pass | 33391 | - |
| pack_memory | pass | 32994 | - |
| pack_memory_contract | pass | 33673 | - |
| pack_memory_contract | pass | 34053 | - |
| pack_memory_contract | pass | 33572 | - |

> 这是小规模工程消融，不是模型能力排行榜；结果受模型、温度、工具 schema、预算影响。