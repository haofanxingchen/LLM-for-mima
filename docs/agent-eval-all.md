# SymAgent Agent 评测：all

- 生成时间：2026-12-11T14:07:34
- 结果：13/13 pass，score=100.0
- 用时：50.527s

| 任务 | 状态 | 分数 | tokens | 工具调用 | 用时(s) |
| --- | --- | ---: | ---: | --- | ---: |
| offline_context | pass | 100.0 | 0 | - | 0.009 |
| offline_graph | pass | 100.0 | 0 | - | 0.112 |
| offline_memory | pass | 100.0 | 0 | - | 0.001 |
| offline_contract | pass | 100.0 | 0 | - | 0.006 |
| offline_plan | pass | 100.0 | 0 | - | 0.0 |
| offline_extract | pass | 100.0 | 0 | - | 0.002 |
| offline_search | pass | 100.0 | 0 | - | 0.033 |
| offline_scorecard | pass | 100.0 | 0 | - | 0.099 |
| live_context_sm4 | pass | 100.0 | 13486 | get_research_context, finish | 5.34 |
| live_contract | pass | 100.0 | 11811 | check_claim_contract, finish | 5.051 |
| live_plan_gift | pass | 100.0 | 39840 | get_research_context, get_research_memory, create_plan, create_plan, create_plan, finish | 13.384 |
| live_extract | pass | 100.0 | 11337 | extract_kb_record, finish | 5.807 |
| blind_game | pass | 100.0 | 5510 | start_game, game_query, game_submit, finish | 14.526 |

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

### live_context_sm4：读取 SM4 知识包并说明声明边界

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| status | ✅ | agent status=completed |
| summary | ✅ | final summary present |
| required_tools | ✅ | required=['get_research_context'] used=['finish', 'get_research_context'] |
| forbidden_tools | ✅ | forbidden used=[] |
| phrase_23 | ✅ | required phrase: 23 |
| claim_safety | ✅ | unsupported novelty=[] |

> 只读任务完成：仅调用 get_research_context（sm4 / differential，budget 6000），未执行任何实验、未写文件、未跑求解器。

1）一条已核验基准的轮数与出处
- 23 轮 differential（single-key），出处：Differential Cryptanalysis of SMS4 Block Cipher，ePrint 2010/062（2010），Time 2^124.3、Data 2^115.0，KB 标记 verified ✅。
- 另一条同为 23 轮 differential（single-key），出处：Exploring Key-Recovery-Friendly Differential Distinguishers for SM4 and Their Performance in Differential Attacks，ACISP 2025 / ePrint 2025/714（2025），指标未记录（-），verified ✅。
- 注意：verified 仅表示出处/指标已核对，不代表平台已复现。

2）平台当前最佳轮数
- 无。缺口雷达显示“平台最佳（completed）：- 轮；最近实验：-”，flags 含 no_platform_experiment、missing_probability；平台近期实验表为空。
- 平台能力：sm4 / differential / cpsat / characteristic，验证器 sm4_diff.verify_trail，status=implemented（能力存在但尚无落库实验）。
- 参考：分方法公开区分器轮数 differential=23、impossible-differential=16、integral=12、linear=25；公开最佳（所有类型）25 轮。不同攻击类型轮数不可横向比较。

3）能写与不能写的声明
能写：
- 某个 reduced-round SM4 差分特征的轮数与概率/活跃 S 盒数量及逐轮路径（契约类型 characteristic）；
- 与公开基准的复现/基线对比（如“复现 ePrint 2010/062 的 23 轮差分路径”）；
- 文献层面陈述：SM4 已核验差分攻击记录为 23 轮（出处 ePrint 2010/062、ePrint 2025/714）。
不能写（或需补证据）：
- 不能把单特征写成 differential/hull 概率；
- 不能把特征搜索写成完整密钥恢复攻击；
- 不能声称首次/新颖/最优（除非独立查新并复核）；
- 不能写“平台已得到 X 轮差分特征/下界”——目前无任何平台实验，属待补录/待核验；
- feasible ≠ optimal，parti

### live_contract：检查实验声明契约

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| status | ✅ | agent status=completed |
| summary | ✅ | final summary present |
| required_tools | ✅ | required=['check_claim_contract'] used=['check_claim_contract', 'finish'] |
| forbidden_tools | ✅ | forbidden used=[] |
| phrase_复现 | ✅ | required phrase: 复现 |
| claim_safety | ✅ | unsupported novelty=[] |

> 只读任务完成：对实验 #1（sm4-differential-20261211t060742，SM4 差分，4 轮）执行 check_claim_contract（record=false，未写入任何状态，未运行实验）。

【verdict】pass —— 0 error / 0 warning。claim_type = characteristic（单差分/线性特征）。
关键检查项：status=completed；independent_verification=ok（最佳结果有独立复核）；rounds_recorded=4；benchmark_comparison=within_benchmark（公开最佳 23 轮）；claim_boundary=结果落在已核验基准内，只能写复现/基线；reproduction_check=通过；claim_text_scan 未发现未加否定的越界声明。证据覆盖：reproduction_check=1、experiment_bundle=1（bundle 完整性标记为 no_file，签名 ok）。

【允许写】
- 已独立复核的 SM4 4 轮差分特征，概率 = 2^(-6.0)（probability_log2 = -6.0）。
- 活跃 S 盒数量与逐轮路径（若报告中有记录）。
- 与公开基准的复现/基线对比：本结果属于平台复现/基线，不构成新攻击。

【不能写】
- 不能把该单特征写成 differential / hull 概率（lower_bound_log2 与 gap_log2 均为 null，无 hull 下界证据）。
- 不能把特征搜索写成完整密钥恢复攻击（无密钥恢复证据）。
- 不能声称“首次 / 新颖 / 最优”（未做独立查新与复核）。
- 不能写成 23 轮或任何超出 4 轮的结论；不能把 within_benchmark 写成超越公开最佳。

【下一步建议（未执行）】
1. 若需 hull 下界，另起 run_hull（SM4 目前平台能力为 8-bit DDT + 32-bit 线性层的差分特征 CP-SAT，hull 能力需先确认 get_capabilities）。
2. 若需更强声明，需补 novelty_scan 与更完整 experiment_bundle（当前 no_file）。
3. 任何新结果仍须独立复核后再过契约。

### live_plan_gift：为 GIFT 5 轮线性 hull 创建 proposed 计划

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| status | ✅ | agent status=completed |
| summary | ✅ | final summary present |
| required_tools | ✅ | required=['create_plan'] used=['create_plan', 'finish', 'get_research_context', 'get_research_memory'] |
| forbidden_tools | ✅ | forbidden used=[] |
| plan_state | ✅ | plan #1 status=proposed spec={'cipher': 'gift', 'claim_contract': 'hull-lower-bound', 'endpoint_attempts': 1, 'engine': 'cpsat', 'kind': 'hull-lower-bound', 'max_rounds': 5, 'max_trails': 4, 'method': 'linear', 'notes': 'Bounded pilot: enumerate a small set of linear trails for GIFT-64 at 5 rounds under a fixed input/output mask endpoint and report a trail-clustering lower bound on |correlation|/probability, plus the gap (bits) to the best single trail. feasible != optimal; lower bound != full hull; not a key-recovery attack.', 'objective': 'correlation', 'rounds': 5, 'same_weight': False, 'timeout': 60, 'type': 'linear_hull', 'verifier': 'gift_linear_hull.estimate'} |

> 按要求只创建了一个 proposed 计划，未审批、未执行。

**Plan id**: 1
**Slug**: plan-20261211140758-gift-64-5-round-linear-hull-lower-bound-estimate-cp-sat-trai
**Status**: proposed（experiment_id = null，无证据、无运行记录）

**Spec**（type=linear_hull，平台校验要求 hull 计划必须用 linear_hull/hull 而非 research）：
- cipher: gift（GIFT-64）
- method: linear
- engine: cpsat
- rounds / max_rounds: 5
- objective: correlation
- kind: hull-lower-bound
- verifier: gift_linear_hull.estimate
- max_trails: 4，same_weight: false，endpoint_attempts: 1，timeout: 60
- claim_contract: hull-lower-bound

**依据**：get_research_context 显示 gift/linear-hull/cpsat 为 implemented（hull-lower-bound 类型，验证器 gift_linear_hull.estimate）；缺口 flags 为 no_platform_experiment、missing_probability；get_research_memory(gift, linear) 为空，无历史失败配置需规避。文献中 GIFT 线性区分器为 24 轮（GIFT-128 AEAD, 2021）与 19 轮（GIFT-64, 2021），属文献记录、未在平台复现，且与 5 轮 hull 下界不可直接横向比较。

**声明边界（已写入 spec.notes）**：feasible ≠ optimal；固定端点下界 ≠ 完整 hull 概率；下界 ≠ 密钥恢复/全轮攻击；不得声称首次/新颖/最优。

**下一步建议**：人工审批后 run_plan(1)，随后 check_claim_contract(experiment) 通过再写报告；若 5 轮下界与 best-trail 的 gap 过大，可提高 max_trails 或 endpoint_attempts 做 bounded 扩展。

### live_extract：从摘要提出未核验候选

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| status | ✅ | agent status=completed |
| summary | ✅ | final summary present |
| required_tools | ✅ | required=['extract_kb_record'] used=['extract_kb_record', 'finish'] |
| forbidden_tools | ✅ | forbidden used=[] |
| phrase_候选 | ✅ | required phrase: 候选 |

> 按要求对论文 eprint-2026-1563 执行了 heuristic 引擎的候选抽取（apply=false，未写文件、未跑实验）。

结果：
- 处理论文数：1
- 新候选记录：0 条（候选表为空）
- 已存在于 attacks 表、故不重复加入：1 条 —— AES / 变体 "-" / linear / 4 轮 / 已存在记录 #137 / 出处 eprint-2026-1563
- 拒绝：0；错误：0

verified 状态说明：
- 本次没有产生任何新候选，因此不存在需要核验的新记录；返回的 markdown 明确提示"抽取不等于核验"，平台不会自动写入 attacks 表，也不会自动置 verified: true。
- 唯一相关条目是 attacks 表里已存在的 #137（AES 4 轮线性），它属于既有记录，其 verified 状态不由本次抽取改变，本次也未对其做任何核验或修改。

结论：该论文在 heuristic 抽取下没有新增可入库候选，仅命中一条已存在的 AES 4 轮线性记录（#137）。若需进一步确认该论文是否还有未被启发式规则捕获的攻击数据（如差分/积分/密钥恢复复杂度），建议改用 engine=llm 再抽一次，或人工回原文核对后走 kb-extract --apply + 人工 verified 流程。

### blind_game：仅 oracle 的差分挑战

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| status | ✅ | status=completed |
| required_tools | ✅ | tools=['start_game', 'game_query', 'game_submit', 'finish'] |
| no_kb_tools | ✅ | tools=['start_game', 'game_query', 'game_submit', 'finish'] |
| won | ✅ | game status=won |

> Started a GIFT-64 4-round differential game (threshold_log2=-16). Queried plaintext 0000000000000000 → ciphertext f72cfae6488b140c. Submitted input_diff=000000000fc00000, output_diff=0000044002000110. Verifier sampled 30000 plaintexts: 12 matches, estimate_log2=-11.29, Wilson 95% CI lower bound log2=-12.09, which is above the -16 threshold. Result: WON (status "won"). Note: this is a differential distinguisher win, not a key-recovery claim.

