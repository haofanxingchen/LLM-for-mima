# SymAgent Agent 评测：offline

- 生成时间：2026-12-10T23:24:05
- 结果：8/8 pass，score=100.0
- 用时：0.833s

| 任务 | 状态 | 分数 | tokens | 工具调用 | 用时(s) |
| --- | --- | ---: | ---: | --- | ---: |
| offline_context | pass | 100.0 | 0 | - | 0.006 |
| offline_graph | pass | 100.0 | 0 | - | 0.07 |
| offline_memory | pass | 100.0 | 0 | - | 0.001 |
| offline_contract | pass | 100.0 | 0 | - | 0.005 |
| offline_plan | pass | 100.0 | 0 | - | 0.0 |
| offline_extract | pass | 100.0 | 0 | - | 0.002 |
| offline_search | pass | 100.0 | 0 | - | 0.018 |
| offline_scorecard | pass | 100.0 | 0 | - | 0.047 |

## 检查明细

### offline_context：知识包：预算/基准/契约

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| budget | ✅ | 4964 <= 9000 |
| cipher | ✅ | SM4 profile present |
| benchmark | ✅ | verified 23-round benchmark present |
| contract | ✅ | claim contract section present |
| sections | ✅ | sections=['benchmarks', 'cipher', 'contract', 'experiments', 'gap', 'memory', 'papers', 'provenance', 'standards', 'task', 'templates'] |

### offline_graph：知识图谱：出处链/Mermaid

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| ok | ✅ | graph focus ok |
| attack | ✅ | attack node present |
| paper | ✅ | paper node present |
| provenance | ✅ | edges=['defined_by', 'has_attack', 'has_component', 'has_variant', 'reported_in', 'supports', 'targets'] |
| mermaid | ✅ | mermaid generated |

### offline_memory：研究记忆：写入/检索/归档

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| add | ✅ | memory added |
| retrieve | ✅ | memory retrieved |
| retire | ✅ | retired memory hidden |

### offline_contract：声明契约：越界/否定/partial

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| bad_text_fails | ✅ | bad verdict=fail |
| negated_passes | ✅ | negated verdict=pass |
| partial_fails | ✅ | partial verdict=fail |

### offline_plan：计划 spec：能力边界校验

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| valid | ✅ | validated={'type': 'linear_hull', 'cipher': 'gift', 'rounds': 5, 'max_trails': 4, 'method': 'linear'} |
| invalid_rejected | ✅ | rejected=3/3 |

### offline_extract：文献抽取：候选/不自动核验

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| extract | ✅ | records=[{'cipher_slug': 'aes', 'variant': None, 'attack_type': 'other', 'model': None, 'distinguisher_rounds': 4, 'rounds_broken': None, 'total_rounds': None, 'time_log2': None, 'data_log2': None, 'memory_log2': None, 'probability_log2': None, 'quote': 'Notably, it enables a linear distinguisher for 4-round AES.', 'confidence': 0.35, 'verified': False, 'status': 'pending'}] |
| unverified | ✅ | candidate is never verified |
| reject_unknown | ✅ | unknown cipher rejected |

### offline_search：中英术语检索

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| papers | ✅ | Chinese query returns papers |
| differential | ✅ | expanded to differential |

### offline_scorecard：研究就绪度评分卡

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| overall | ✅ | overall=68.31 |
| subscores | ✅ | four sub-scores |
| kb | ✅ | KB ingested |

