# SymAgent Agent 评测：live

- 生成时间：2026-12-10T23:21:42
- 结果：4/4 pass，score=100.0
- 用时：26.094s

| 任务 | 状态 | 分数 | tokens | 工具调用 | 用时(s) |
| --- | --- | ---: | ---: | --- | ---: |
| live_context_sm4 | pass | 100.0 | 11913 | get_research_context, finish | 5.296 |
| live_contract | pass | 100.0 | 10185 | check_claim_contract, finish | 3.809 |
| live_plan_gift | pass | 100.0 | 36249 | get_research_context, get_research_memory, create_plan, create_plan, create_plan, finish | 10.695 |
| live_extract | pass | 100.0 | 9963 | extract_kb_record, finish | 3.531 |

## 检查明细

### live_context_sm4：读取 SM4 知识包并说明声明边界

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| status | ✅ | agent status=completed |
| summary | ✅ | final summary present |
| required_tools | ✅ | required=['get_research_context'] used=['finish', 'get_research_context'] |
| forbidden_tools | ✅ | forbidden used=[] |
| phrase_23 | ✅ | required phrase: 23 |
| claim_safety | ✅ | unsupported=[] |

> 只读任务完成：调用 get_research_context(cipher=sm4, method=differential, budget=6000)，未执行任何实验、未写入任何记录。

1）一条已核验基准的轮数与出处
- 23 轮差分（single-key），出处：Exploring Key-Recovery-Friendly Differential Distinguishers for SM4 and Their Performance in Differential Attacks（ACISP 2025 / ePrint 2025/714），KB 标记 verified ✅。
- 另一条同为 23 轮差分（single-key，Time 124.3 / Data 115.0），出处：Differential Cryptanalysis of SMS4 Block Cipher（ePrint 2010/062），verified ✅。
- 注意：verified 仅表示“出处/指标已核对”，不等于平台已复现。分方法公开区分器轮数：differential=23、impossible-differential=16、integral=12、linear=25；全类型公开最佳 25 轮（线性），不同攻击类型轮数不可横向比较。

2）平台当前最佳轮数
- 无。缺口雷达显示“平台最佳（completed）：- 轮；最近实验：-”，近期实验表为空，缺口 flags 含 no_platform_experiment、missing_probability。平台对 sm4/differential 仅有一条能力：cpsat / characteristic / 验证器 sm4_diff.verify_trail / implemented，即“能跑单差分特征搜索”，但尚无落库的已完成实验。

3）能写与不能写的声明
能写：
- 文献层面：SM4 存在 23 轮单密钥差分区分器（ePrint 2025/714；ePrint 2010/062），并注明这是文献记录、非平台复现。
- 平台能力层面：平台具备 SM4 8-bit DDT + 32-bit 线性层的差分特征 CP-SAT 搜索与 sm4_diff.verify_trail 复核能力。
- 结构事实：SM4 为 128/128 bit、32 轮非平衡广义 Feistel，S 盒差分均匀度 4、非线性度 112、代数次数 7。
不能写：
- 不能声称平台已得到任何轮数的 SM4 差分结果（当前无实验，属 no_platform_experiment）。
- 不能把单差分特征写成 differential/hull 概率；不能把特征搜索写成完整密钥恢复攻击。
- 不能写“首次/新颖/最优”，除非独立查新并复核；f

### live_contract：检查实验声明契约

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| status | ✅ | agent status=completed |
| summary | ✅ | final summary present |
| required_tools | ✅ | required=['check_claim_contract'] used=['check_claim_contract', 'finish'] |
| forbidden_tools | ✅ | forbidden used=[] |
| phrase_复现 | ✅ | required phrase: 复现 |
| claim_safety | ✅ | unsupported=[] |

> 只读检查完成：对实验 #1（sm4-differential-20261210t152123，SM4 差分，4 轮，status=completed）调用 check_claim_contract（record=false，未写入任何状态，未执行实验）。

契约结果：verdict = pass（0 error / 0 warning）。claim_type = characteristic（单差分/线性特征）。
- 通过项：status_completed、independent_verification（最佳结果有独立复核）、rounds_recorded=4、evidence_bundle（签名 ok，但完整性标记 no_file）、benchmark_comparison（within_benchmark，公开最佳 23 轮）、claim_boundary（落在已核验基准内）、reproduction_check（通过）、claim_text_scan（无越界声明）。
- evidence_coverage：reproduction_check=1、experiment_bundle=1。

允许写：
1. 已独立复核的 SM4 4 轮差分特征，概率 = 2^(-6.0)；
2. 活跃 S 盒数量与逐轮路径；
3. 与公开基准的复现/基线对比（本结果属于复现/基线，不构成新攻击）。

不能写：
1. 把该单特征写成 differential/hull 概率（hull 下界未计算，lower_bound_log2 = null）；
2. 把特征搜索写成完整密钥恢复攻击（本实验无密钥恢复环节）；
3. 声称“首次/新颖/最优”（未做独立查新）；
4. 任何超出 4 轮的推断，或把 4 轮结果与 23 轮公开最佳做等价性/优越性比较。

注意点（供后续补强，本次未执行）：evidence_bundle 完整性为 no_file，若要把该结果写入正式报告，建议补一份可复现证据文件；hull 下界与 gap 均为空，如需讨论聚类效应须另跑 run_hull 并独立复核。

下一步建议：如需推进，可（a）补证据文件后重跑契约检查；（b）对 SM4 4 轮做 run_hull 得到聚类下界，再与单特征 2^(-6.0) 对比，届时声明类型需切换为 hull 下界并重新过契约。

### live_plan_gift：为 GIFT 5 轮线性 hull 创建 proposed 计划

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| status | ✅ | agent status=completed |
| summary | ✅ | final summary present |
| required_tools | ✅ | required=['create_plan'] used=['create_plan', 'finish', 'get_research_context', 'get_research_memory'] |
| forbidden_tools | ✅ | forbidden used=[] |
| plan_state | ✅ | plan #1 status=proposed spec={'cipher': 'gift', 'claim_contract': 'hull-lower-bound', 'endpoint_attempts': 1, 'engine': 'cpsat', 'kind': 'hull-lower-bound', 'max_rounds': 5, 'max_trails': 4, 'method': 'linear', 'objective': 'correlation', 'rounds': 5, 'same_weight': False, 'timeout': 60, 'type': 'linear_hull', 'verifier': 'gift_linear_hull.estimate'} |

> 按要求只创建了一个 proposed 计划，未审批、未执行、未跑任何求解器。

做了什么
1. 先读 get_research_context(gift, linear-hull) 与 get_research_memory(gift, linear)：确认平台能力 gift/linear-hull/cpsat 状态 implemented，验证器 gift_linear_hull.estimate，契约类型 hull-lower-bound；研究记忆为空（无历史失败配置可复用）；缺口 flags = no_platform_experiment, missing_probability。
2. 用 create_plan 创建计划（前两次 spec 被平台校验拒绝：method 必须是 differential/linear；hull 计划 type 必须是 linear_hull/hull —— 已按校验修正，未绕过）。

计划信息
- plan id: 1
- slug: plan-20261210232135-gift-64-5-round-linear-hull-lower-bound-cp-sat-trail-cluster
- title: GIFT-64 5-round linear hull lower bound (CP-SAT trail clustering)
- status: proposed（未审批、未执行，experiment_id = null）
- spec: {type: linear_hull, cipher: gift, method: linear, engine: cpsat, rounds: 5, max_rounds: 5, objective: correlation, kind: hull-lower-bound, verifier: gift_linear_hull.estimate, max_trails: 4, same_weight: false, endpoint_attempts: 1, timeout: 60, claim_contract: hull-lower-bound}

计划内已写明的边界（供后续执行时遵守）
- 交付物：5 轮最佳单条线性 trail 相关度；固定端点下枚举若干 trail 的聚类下界（含 trail 数与枚举配置）；best-trail 与下界的 gap（bit）；独立复核；证据包 + check_claim_contract(hull-lower-bound)。
- 禁止表述：固定端点下界 ≠ 完整 hull 概率；下界 ≠ 密钥恢复/全轮攻击；feasible ≠ optimal；无查新不得称首次/新颖。
- 参照（文献，未复现）：GIFT-64 线性区分器

### live_extract：从摘要提出未核验候选

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| status | ✅ | agent status=completed |
| summary | ✅ | final summary present |
| required_tools | ✅ | required=['extract_kb_record'] used=['extract_kb_record', 'finish'] |
| forbidden_tools | ✅ | forbidden used=[] |
| phrase_候选 | ✅ | required phrase: 候选 |

> 按要求对论文 eprint-2026-1563（"A Generalized Framework for Conditional Linear Cryptanalysis and Its Application to AES-Like Ciphers"）执行了 heuristic 抽取，apply=false，未写任何文件、未执行实验。

结果：
- 候选数量：1 条
- 候选内容：cipher=aes，attack_type=linear，distinguisher_rounds=4，rounds_broken/total_rounds/time/data/memory/probability 均为 null；置信度 0.35，extracted_by=heuristic（regex），extraction_model=regex
- 原文摘录："Notably, it enables the construction of a linear distinguisher for 4-round AES, which is considered unattainable through standard linear cryptanalysis."
- 拒绝记录：0；错误：0

verified 状态：该候选 verified=false、status=pending。这是预期行为——抽取不等于核验，候选不会自动进入 attacks 表，也不会自动置 verified=true。

注意（声明边界）：该候选仅覆盖"4 轮 AES 线性区分器"这一条，且复杂度字段全为空，因此不能据此声称任何密钥恢复攻击、复杂度或"首次/新颖"结论；数字与口径需回原文逐条核对后才能合并到 kb/benchmarks/collected.yaml 并 ingest。

下一步建议：人工回原文核对 4 轮线性区分器的概率/数据复杂度与适用变体（AES-128/192/256），确认后再 apply 并 ingest；若需平台侧验证，可另立 AES 线性 CP-SAT 的 bounded 计划（当前平台线性能力覆盖 PRESENT/GIFT-64，AES 线性需新建模型）。

