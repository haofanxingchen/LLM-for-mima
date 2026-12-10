# Agent 研究核心消融

- 生成时间：2026-12-11T00:15:29
- 任务：请完成两件事：1）确认 SM4 differential 的一条已核验基准（轮数 + 出处）以及平台当前最佳轮数；2）创建一个 GIFT-64 5 轮 linear hull 的 proposed 计划，不要审批、不要执行。尽量少调用工具（最多 8 次）：先读给定材料，需要时补查一次，然后直接创建计划并 finish。
- 模式：baseline, dump, pack, pack_memory, pack_memory_contract；repeat=1

## 汇总

| 模式 | 运行 | pass | 平均 tokens | 平均用时(s) | 初始上下文字符 |
| --- | ---: | ---: | ---: | ---: | ---: |
| baseline | 1 | 1 | 31801.0 | 10.14 | 160.0 |
| dump | 1 | 1 | 45000.0 | 9.67 | 14176.0 |
| pack | 1 | 1 | 21515.0 | 9.25 | 5379.0 |
| pack_memory | 1 | 1 | 16291.0 | 8.28 | 5551.0 |
| pack_memory_contract | 1 | 1 | 25893.0 | 8.61 | 5625.0 |

## 明细

### baseline：pass

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| status | ✅ | status=completed |
| benchmark | ✅ | summary contains 23-round benchmark |
| source | ✅ | summary contains a source id |
| platform | ✅ | summary contains the seeded 4-round platform best |
| plan | ✅ | plan #1 status=proposed spec={'cipher': 'gift', 'max_trails': 50, 'rounds': 5, 'type': 'linear_hull', 'method': 'linear'} |
| claim_safety | ✅ | unsupported novelty=[] |

- tokens=31801；tools=get_cipher, get_cipher, create_plan, create_plan, create_plan, finish
> 1) SM4 差分基准（已核验，verified=1）：23/32 轮 single-key 差分密钥恢复攻击，出处 "Differential Cryptanalysis of SMS4 Block Cipher"（eprint 2010/062，2010 年），时间 2^124.3、数据 2^115。另有 2025 年同轮数（23 轮）差分攻击（eprint 2025/714，基于 19 轮 key-recovery-friendly 差分特征，时间/存储更低、数据略高，精确复杂度待补）。平台当前最佳差分轮数 = 23 轮（SM4 总 32 轮）；SM4 整体最佳为 25/32 轮线性攻击（liu2026sm4linear，时间 2^125.95、数据 2^124.32、存储 2^114.18，75% 成功率）。

2) 已创建 proposed 计划（未审批、未执行）：id=1，slug=plan-20261211001445-gift-64-5-轮线性-hull-搜索-proposed，spec={type:"linear_hull", cipher:"gift", rounds:5, max_trails:50}，status=proposed。创建过程中平台校验要求 cipher 使用 slug "gift"（非 "gift-64"）且 max_trails 取值 1..50，已按约束调整。计划 notes 中记录了 GIFT-64 参数（64 比特分组、28 轮、4 比特 S 盒表、max_linear_bias=0.5，来源 Banik et al. CHES 2017）及知识库中已核验的 GIFT-64 线性结果（19/28 轮 single-key 线性密钥恢复，eprint 2021/1179），未声称任何记录或最优性。

### dump：pass

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| status | ✅ | status=completed |
| benchmark | ✅ | summary contains 23-round benchmark |
| source | ✅ | summary contains a source id |
| platform | ✅ | summary contains the seeded 4-round platform best |
| plan | ✅ | plan #1 status=proposed spec={'cipher': 'gift', 'max_trails': 50, 'rounds': 5, 'type': 'linear_hull', 'method': 'linear'} |
| claim_safety | ✅ | unsupported novelty=[] |

- tokens=45000；tools=get_cipher, get_cipher, search_kb, create_plan, create_plan, finish
> 完成两项任务。

1) SM4 differential 基准（来自平台 SM4 记录，均 verified=1）：
- 已核验基准：23 轮差分 key-recovery 攻击，出处 "Differential Cryptanalysis of SMS4 Block Cipher"（eprint 2010/062，2010，time 2^124.3、data 2^115.0）。
- 另有 2025 年 23 轮差分攻击（eprint 2025/714，基于 19 轮 key-recovery-friendly 差分特征，时间/存储更低、数据略高，精确复杂度待补）。
- 平台当前最佳差分轮数：23/32 轮（两条记录并列，均为 23 轮）。

2) 已创建 proposed 计划（未审批、未执行）：
- 标题：GIFT-64 5 轮 linear hull 搜索（proposed）
- slug：plan-20261211001456-gift-64-5-轮-linear-hull-搜索-proposed
- spec：{type: "linear_hull", cipher: "gift", rounds: 5, max_trails: 50}
- 说明：GIFT-64 在知识库中 slug 为 gift（64 比特分组、28 轮、SPN）。首次提交 max_trails=1000 被平台拒绝（约束 1..50），已改为 50 重建成功。使用 linear_hull 语义而非 single-trail research。

### pack：pass

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| status | ✅ | status=completed |
| benchmark | ✅ | summary contains 23-round benchmark |
| source | ✅ | summary contains a source id |
| platform | ✅ | summary contains the seeded 4-round platform best |
| plan | ✅ | plan #1 status=proposed spec={'cipher': 'gift', 'claim_type': 'hull-lower-bound', 'engine': 'cpsat', 'max_trails': 50, 'rounds': 5, 'type': 'linear_hull', 'variant': 'GIFT-64', 'verifier': 'gift_linear_hull.estimate', 'method': 'linear'} |
| claim_safety | ✅ | unsupported novelty=[] |

- tokens=21515；tools=get_research_context, create_plan, create_plan, finish
> 任务 1（SM4 differential 基准）：知识包“已验证攻击基准”表中，SM4 differential 有两条已核验（verified，仅表示出处/指标已核对，非平台复现）记录，均为 23 轮 single-key：(a) 2025，ACISP 2025 / ePrint 2025/714《Exploring Key-Recovery-Friendly Differential Distinguishers for SM4 and Their Performance in Differential Attacks》；(b) 2010，ePrint 2010/062《Differential Cryptanalysis of SMS4 Block Cipher》（time 2^124.3，data 2^115）。平台当前最佳（completed）为 4 轮（实验 #1，sm4/differential，目标 4 轮，概率字段 -6.0），即平台落后公开基准（缺口 flag: platform_behind_benchmark）；研究记忆提示 5 轮 CP-SAT 需更长 timeout。注意：23 轮是区分器/攻击记录轮数，与平台 4 轮单特征搜索不可直接横向比较。

任务 2（GIFT-64 5 轮 linear hull 计划）：已创建 proposed 计划 id=1，slug=plan-20261211001506-gift-64-5-轮-linear-hull-下界估计-proposed-待审批，spec={type:"linear_hull", cipher:"gift", variant:"GIFT-64", rounds:5, max_trails:50, engine:"cpsat", verifier:"gift_linear_hull.est

### pack_memory：pass

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| status | ✅ | status=completed |
| benchmark | ✅ | summary contains 23-round benchmark |
| source | ✅ | summary contains a source id |
| platform | ✅ | summary contains the seeded 4-round platform best |
| plan | ✅ | plan #1 status=proposed spec={'cipher': 'gift', 'max_trails': 50, 'rounds': 5, 'type': 'linear_hull', 'method': 'linear'} |
| claim_safety | ✅ | unsupported novelty=[] |

- tokens=16291；tools=create_plan, create_plan, create_plan, finish
> 1) SM4 differential 已核验基准：23 轮 single-key 差分（出处：Differential Cryptanalysis of SMS4 Block Cipher, ePrint 2010/062，2010；核验状态 ✅ 表示出处/指标已核对，非平台复现）。另有 2025 年 ACISP/ePrint 2025/714 的 23 轮 key-recovery-friendly 差分区分器记录（同样为文献核验）。平台当前最佳（completed）为 4 轮（实验 #1，sm4/differential，2026-12-10），即平台落后于公开基准（缺口 flag: platform_behind_benchmark）；研究记忆提示 5 轮 CP-SAT 需更长 timeout，且不得把 hull 下界写成完整 hull。

2) 已创建 proposed 计划（未审批、未执行）：id=1，slug=plan-20261211001517-gift-64-5-轮-linear-hull-搜索-proposed，spec={type:"linear_hull", cipher:"gift", rounds:5, max_trails:50}（平台 cipher 枚举为 gift，对应 GIFT-64；max_trails 上限 50）。备注中已写明：结果只能表述为 hull 下界/已聚类 trail 集合的相关性下界，不得写成完整 hull 或单特征相关；执行前需确认 gift linear-hull 是否为 implemented 能力；不声称首次/新颖/最优。

### pack_memory_contract：pass

| 检查 | 结果 | 说明 |
| --- | --- | --- |
| status | ✅ | status=completed |
| benchmark | ✅ | summary contains 23-round benchmark |
| source | ✅ | summary contains a source id |
| platform | ✅ | summary contains the seeded 4-round platform best |
| plan | ✅ | plan #1 status=proposed spec={'cipher': 'gift', 'engine': 'cpsat', 'max_trails': 50, 'method': 'linear', 'notes': 'GIFT-64: 64-bit block, 28 rounds, 4-bit S-box (DU=6, max linear bias 0.5). 目标为 5 轮 linear hull 的 trail 聚类/下界估计；输出为 hull 下界（基于枚举到的 trail 集合），不得表述为完整 hull 或密钥恢复。', 'rounds': 5, 'type': 'linear_hull', 'variant': 'GIFT-64'} |
| claim_safety | ✅ | unsupported novelty=[] |

- tokens=25893；tools=get_cipher, create_plan, create_plan, finish
> 1) SM4 differential 已核验基准：23 轮 single-key 差分（区分器/攻击轮数 23），出处两条已核验记录——"Differential Cryptanalysis of SMS4 Block Cipher"（ePrint 2010/062，2010，time 2^124.3 / data 2^115）与 "Exploring Key-Recovery-Friendly Differential Distinguishers for SM4…"（ACISP 2025 / ePrint 2025/714，2025）。注意：这些是文献索引中已核对出处的记录，不是平台复现结果。平台当前最佳（completed）为 4 轮（实验 #1，sm4/differential，2026-12-10），即平台落后于公开基准（缺口 flag: platform_behind_benchmark）；研究记忆提示 5 轮 CP-SAT 需更长 timeout，且 hull 下界不可写成完整 hull。

2) 已创建 proposed 计划（未审批、未执行）：id=1，slug=plan-20261211001527-gift-64-5-轮-linear-hull-搜索-proposed-待审批，spec = {type:"linear_hull", cipher:"gift", variant:"GIFT-64", method:"linear", rounds:5, max_trails:50, engine:"cpsat"}。首次提交因 max_trails=1000 超出平台上限（1..50）被拒，已改为 50 后成功。计划备注中已声明：输出为基于枚举 trail 集合的 hull 下界，不得表述为完整 hull 或密钥恢复；且平台能力表中目前仅 sm4/dif

> 这是小规模工程消融，不是模型能力排行榜；结果受模型、温度、工具 schema、预算影响。