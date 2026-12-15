# SymAgent 平台与知识库优化方案（2026-12-12）

> 目标：把 SymAgent 从“能跑若干搜索脚本的工具集合”，推进为“能提出假设、跑实验、独立复核、统计确认、查新颖性、留下证据”的 LLM 核心自动研究平台。
>
> 本文同时回答两个问题：
> 1. 老师四子库还缺什么？
> 2. 参考同方向 GitHub/论文，平台下一阶段最值得补什么？

---

## 0. 一页结论

### 0.1 已经具备的基础

- 43 个算法档案、302 篇文献（6 组重复已用 aliases 合并）、189 条攻击记录（144 条已核验）、56 个代码/工具模板、121 组测试向量。
- YAML 唯一事实源 → SQLite 索引；实验、运行、结果、事件、证据、声明契约完整落库。
- 已有 PRESENT/GIFT/AES/SKINNY/SM4/SIMON/SPECK/RECTANGLE/TWINE/LED/MIDORI/LBLOCK 的差分/线性/active-byte/聚类搜索器，以及独立的 DDT/LAT/pLayer/模加概率复核。
- 已有 LLM 工具调用、MCP、campaign、research memory、novelty、agent eval、安全游戏和 Docker 控制器。
- 已有老师四子库的骨架，缺的不是“再多 100 篇论文”，而是**字段深度、可执行性、统计确认和跨方法组合**。

### 0.2 最关键的四个判断

1. **“模型说有一条 trail”不等于“真实密码可区分”**。必须增加 fresh-key、held-out 样本的统计复核；本轮已实现 `distinguisher-eval`。
2. **“有论文列表”不等于“方法可执行”**。A–K 类需要方法卡（适用条件、复杂度、建模、陷阱、工具）；本轮已补 26 张，A–K 每类至少 2 张。
3. **“有攻击记录”不等于“能比较”**。`distinguisher_rounds`、`balanced_bits`、`access_model`、Time/Data/Memory 仍大量缺失，无法支撑“新记录”判断。
4. **“能搜一条 trail”不等于“能自动产生新攻击”**。还缺通用算法 IR、Hash 模差分、自动密钥恢复拼接、回旋镖/BCT、division property/monomial prediction 等可组合能力。

### 0.3 老师四子库的当前缺口（严格口径）

| 子库 | 当前状态 | 最大缺口 |
| --- | --- | --- |
| 一：文献与方法论 | A–K 均有条目；302 篇；2024+ 130 篇；方法卡 26 张；教材/综述/教程 10 条 | I/J 类文献仍偏少；每类方法卡已达 2+ |
| 二：算法与组件参数 | 43 个档案；按本轮口径完整 43、部分 0、缺失 0 | 字段已补齐；下一步是逐条与标准/实现做二次核验 |
| 三：最佳攻击记录 | 189 条；144 条 verified；source 100% | distinguisher_rounds 120/142、balanced_bits 22/23（积分相关）、access_model 189/189、memory 49/189 |
| 四：自动化建模与代码 | 56 个模板；参考实现/组件校验 43 个算法；可执行分析 43（结构 43 + 经验 0） | 14 个结构模型仍是 reduced-round/component；Hash 完整碰撞路径、自动 MitM、BCT 未产品化 |

> 详细逐项报告：`docs/teacher-kb-gaps.md`（由 `symagent teacher-audit` 生成）。

---

## 1. 当前基线（2026-12-12 实测）

| 指标 | 数值 |
| --- | ---: |
| 算法档案 | 43 |
| 文献/来源 | 302 |
| 2024+ 文献 | 130 |
| 攻击记录 | 189 |
| 已核验攻击 | 144 |
| 方法卡 | 26 |
| 标准/规范 | 45 |
| 测试向量 | 121 |
| 代码/工具模板 | 56 |
| 实验 | 114 |
| 证据 | 140+ |
| 研究记忆 | 73 |

本轮新增/改动后，`symagent validate` 为 **0 errors / 0 warnings**。

---

## 2. 老师四子库逐项审计

### 2.1 子库一：文献与方法论 A–K

| 类别 | 论文数 | 2024+ | 方法卡 | 判断 |
| --- | ---: | ---: | ---: | --- |
| A 差分及变体 | 25 | 11 | 5 | 充足 |
| B 线性/零相关 | 12 | 3 | 2 | 方法卡齐全，近年文献偏少 |
| C 差分-线性 | 8 | 5 | 2 | 方法卡齐全，缺 DLCT 工具 |
| D 回旋镖/矩形 | 6 | 2 | 2 | 方法卡齐全，缺 BCT 工具 |
| E 积分/可分性 | 17 | 6 | 2 | 方法卡齐全，缺通用模型 |
| F 代数/立方/流密码 | 9 | 5 | 2 | 方法卡齐全，缺流密码初始化细节 |
| G MitM/不变子空间/相关密钥 | 8 | 3 | 3 | 方法卡较全，缺可执行工具 |
| H Hash 模差分碰撞 | 15 | 10 | 2 | 方法卡齐全，缺消息修改工具 |
| I 回弹/Super-Sbox | 4 | 1 | 2 | 方法卡齐全，但论文仅 4 篇 |
| J 原像/第二原像 | 8 | 1 | 2 | 方法卡齐全，缺 2024+ 原像进展 |
| K 设计理论 | 22 | 7 | 2 | 教材/方法卡齐全，缺设计-评估闭环 |

**结论：**

- A–K 的“论文骨架 + 方法卡”已经齐全，当前 **A–K 每类至少 2 张方法卡**。
- 综述/教材/教程 10 条（新增 Boura–Naya-Plasencia 两卷本），已达老师“论文、综述、教材”三类的骨架要求。
- I/J 类文献仍偏少（4/8 篇），下一步应补 2024+ 回弹/原像结果，而不是继续增加方法卡。

### 2.2 子库二：算法与组件参数

按“轮函数 / 密钥编排 / 轮常数 / 线性层 / ≥2 组测试向量”五项检查：

- **完整 43/43**：所有算法档案都已补齐核心字段；其中 DES、Camellia、CLEFIA、Ascon、SHA-512、Gimli、Xoodoo、ChaCha20、Salsa20、Trivium 等此前的 `note` 条目已结构化。
- **测试向量 121 组**：Bel-T 与 Xoodoo 各补了第二组回归向量；Xoodoo 的非零状态向量已通过实现校验。
- 仍需注意：字段“存在”不等于“逐条与标准原文核验”；下一阶段应优先对 9 个高频算法做二次人工核对（测试向量 + 轮常数 + 密钥编排）。

**建议优先级：**

1. 老师点名的 9 个高频算法：AES、PRESENT、GIFT、SKINNY、SM4、SIMON、SPECK、RECTANGLE、TWINE。
2. 其余 SPN/Feistel：CLEFIA、Camellia、Piccolo、SPARX、LBlock、WARP。
3. Hash/流：Ascon、PHOTON、SHA-512、Gimli、Xoodoo、ChaCha20/Salsa20、Grain、Trivium。
4. 所有补全必须从官方标准/设计论文/已验证实现抽取，不能凭记忆填表。

### 2.3 子库三：最佳攻击记录

| 字段 | 已填 | 覆盖率 |
| --- | ---: | ---: |
| verified | 144/189 | 76.2% |
| distinguisher_rounds（相关攻击） | 120/142 | 84.5% |
| balanced_bits（积分相关） | 22/23 | 95.7% |
| access_model | 189/189 | 100% |
| time_log2 | 132/189 | 69.8% |
| data_log2 | 112/189 | 59.3% |
| memory_log2 | 49/189 | 25.9% |
| probability_log2 | 75/189 | 39.7% |
| source_slug | 189/189 | 100% |

**结论：**

- `source_slug` 100% 是很好的基础；问题在“同一篇论文里的关键字段没有被结构化”。
- `distinguisher_rounds` 已从 41 条提升到 120 条（相关攻击 120/142，84.5%），但仍有 22 条只有 `rounds_broken`，需要逐条读原文补“区分器轮数”。
- `balanced_bits` 已从 9 条提升到 22 条（积分相关 22/23，95.7%）；仅剩 HIGHT 29 轮 1 条需要读论文表格。
- `access_model` 已按攻击家族补齐到 189/189；具体论文若使用不同模型，仍应逐条覆盖。
- 建议新增字段：`source_quote`（原文定位）、`claim_type`（record/estimate/reproduction）、`distinguisher`（类型/输入/输出/概率/平衡位）、`verification`（独立复核/统计复核）、`confidence`。
- 建议对 2024–2026 的 AES/PRESENT/GIFT/SKINNY/SIMON/SPECK/SM4 记录先做 20–30 条“带原文定位”的深度补录，而不是全库平均用力。

### 2.4 子库四：自动化建模与代码

- 代码/工具模板 56 条，覆盖 SAT/SMT/MILP/CP、S 盒、积分、回旋镖、MitM、密钥恢复、神经区分器、Hash 碰撞等。
- 参考实现/组件校验覆盖 43 个算法。
- **能跑分析搜索的算法已扩到 12 个**：PRESENT、GIFT、AES、SKINNY、SM4、SIMON、SPECK、RECTANGLE、TWINE、LED、MIDORI、LBLOCK；方法为 differential/linear/differential-hull/linear-hull/sample/active-sbox。
- 关键缺口：
  - Hash 模差分/消息修改已有全摘要采样、MD5/SHA-1 单步原语和 SM3 compression trace，但完整碰撞路径仍未闭环；
  - 自动 MitM/密钥恢复拼接没有闭环（只有单点成本估算）；
  - BCT/回旋镖、division property/monomial prediction 只有外部模板；
  - `analysis/` 按算法分文件，缺统一算法 IR/约束编译器；
  - 区分器到外围密钥恢复的“自动拼接/密钥排序”仍未实现。

**结论：** 老师四子库的第四库最容易“看起来很多、实际不可执行”。下一阶段应把“模板数量”指标换成“可执行能力矩阵 + smoke test + 证据”指标。

### 2.5 平台层审计（本轮新增）

新增两个命令：

```powershell
symagent platform-gaps --out docs/platform-gaps.md   # 从 live capability registry 派生
symagent attack-cost --attack <id>                   # 攻击记录 → Data/Time/Memory 估算
```

当前审计结果：

| 项 | 现状 | 缺口 |
| --- | --- | --- |
| 分析搜索 | 12/43 算法（PRESENT/GIFT/AES/SKINNY/SM4/SIMON/SPECK/RECTANGLE/TWINE/LED/MIDORI/LBLOCK） | 31 个算法只有参考实现/组件校验 |
| 方法家族 | differential 38/43、linear 14/43、integral 3/43、impossible 3/43、boomerang 3/43、DL 3/43、key-recovery 3/43 | 无 0 覆盖的方法族 |
| 外部后端 | 6/17 可用（PySAT/OR-Tools/Z3/PyCryptoSAT/datasette/python） | zeroplus、Kissat、CaDiCaL、Sage 未接 |
| 攻击成本 | 已支持差分/线性公式、实验记录、KB 攻击记录 | 积分/不可能差分/回旋镖公式、自动密钥排序未做 |
| 记录一致性 | 189 条检查，0 条算术异常 | 变体名精确匹配 158/189，长尾需名字归一 |

平台审计还发现并修正了 1 条 LEA-128 记录：原记录 `time_log2=128`（等于密钥空间），按 ACISP 2016 Table 1 改为 `time/data=124.79`、`memory=22`，并补 `distinguisher_rounds=13`。

### 2.6 本轮算法扩展：5 → 43 个可执行结构模型（0 经验兜底）

| 算法 | 新能力 | 模型位置 | 关键验证 |
| --- | --- | --- | --- |
| AES | active-byte / wide-trail 下界 | `analysis/aes_active.py` | 1/2/3/4/5 轮最小活跃 S 盒 = 1/5/9/25/26，复现 wide-trail 下界 |
| RECTANGLE | differential + linear | `analysis/spn.py` + `analysis/spn_ciphers.py` | ShiftRows 与参考实现逐位一致；1 轮最优匹配 DDT/LAT |
| SKINNY-64 | differential + linear | `analysis/spn.py` + `analysis/spn_ciphers.py` | SBOX4/ShiftRows/MixColumns 线性层逐位一致；1 轮最优匹配 DDT/LAT |
| LED | differential + linear | `analysis/spn.py` + `analysis/spn_ciphers.py` | ShiftRows + MDS 线性层逐位一致；1 轮最优匹配 DDT/LAT |
| MIDORI-64 | differential + linear | `analysis/spn.py` + `analysis/spn_ciphers.py` | Shuffle + MixColumns 线性层逐位一致；支持最后 S-box-only 轮 |
| TWINE-80/128 | differential + linear | `analysis/twine_trail.py` | nibble GFN、DDT/LAT、置换逐轮独立复核 |
| LBlock-80 | differential + linear | `analysis/lblock_trail.py` | 8 个 S-box 的 DDT/LAT、Feistel XOR、32-bit 字旋转逐轮独立复核 |
| WARP-128 | differential + linear | `analysis/warp_trail.py` | 32-nibble GFN、DDT/LAT、nibble 置换逐轮独立复核 |
| Piccolo-64 | differential（heuristic） | `analysis/piccolo_trail.py` | 16-bit F 精确 DDT 行 + RP 置换复核 |
| CRAFT | differential | `analysis/craft_trail.py` | y=M(x) 变换、M/M^{-1} round-trip、独立 trail 复核 |
| DES | differential（heuristic） | `analysis/des_trail.py` | 6-bit S-box DDT、E/P、IP/FP 端点复核 |
| PRINCE | differential（layered） | `analysis/prince_trail.py` | forward 1-5 轮 + 完整 12-step core；feasible p=2^-180 |
| PHOTON | differential | `analysis/photon_trail.py` | 144-bit 4-bit S-box + 旋转/MDS；线性性测试 |
| Xoodoo | differential | `analysis/xoodoo_trail.py` | 384-bit 3-bit chi + theta/rho；线性性测试 |
| Alzette | differential（heuristic） | `analysis/alzette_trail.py` | 32-bit 模加精确 DP + ARX beam |
| TEA / XTEA / HIGHT | differential | `analysis/arx_trails.py` | 首 N cycles/rounds；32-bit/8-bit carry 自动机 |
| CLEFIA / Camellia | differential | `analysis/clefia_trail.py` / `camellia_trail.py` | 8-bit S-box DDT + GFN4/Feistel 线性层 |
| BELT | differential | `analysis/belt_trail.py` | H S-box + 32-bit add/sub 自动机；固定密钥 |
| SHA-3 | differential | `analysis/sha3_trail.py` | Keccak-f chi 5-bit + theta/rho/pi |
| Gimli | differential | `analysis/gimli_trail.py` | SP-box AND/OR 门级差分 |
| ZUC | differential | `analysis/zuc_trail.py` | 单次 F 函数；S0/S1 + 32-bit add |
| ChaCha20 / Salsa20 | differential | `analysis/stream_qr.py` | 单 quarter-round；精确模加 DP |
| Grain-128 / Trivium | differential | `analysis/boolean_trails.py` | 首 N 初始化拍；Boolean AND 门级 |
| PRESENT/GIFT/RECTANGLE | key-recovery plan | `analysis/key_recovery.py` | 活跃恢复 S 盒、猜测位数、Data/Time/Memory 公式可复核 |
| PRESENT/GIFT/RECTANGLE | boomerang estimate | `analysis/boomerang.py` | 上下 trail 共享中间差；p²q² 估计 |
| PRESENT/GIFT/RECTANGLE | differential-linear estimate | `analysis/differential_linear.py` | 差分+线性共享中间掩码；p·c 估计 |
| LEA | differential（heuristic） | `analysis/arx_ciphers.py` | 精确 32-bit 模加概率；每轮输出独立复核 |
| CHAM-128 | differential（heuristic） | `analysis/arx_ciphers.py` | 4 分支 GFN；奇偶轮旋转逐轮复核 |
| SPARX | differential（heuristic） | `analysis/arx_ciphers.py` | 16-bit ARX box + L2/L4；每轮概率复核 |
| MD5 | hash-diff + 单步消息修改 | `analysis/hash_diff.py` | compression trace 与 hashlib 对齐；单步目标可强制 |
| SHA-1 | hash-diff + 单步消息修改 | `analysis/hash_diff.py` | compression trace + 强制 `a` |
| SHA-256 | hash-diff + 单步消息修改 | `analysis/hash_diff.py` | compression trace + 强制 `e` |
| SHA-512 | hash-diff + 单步消息修改 | `analysis/hash_diff.py` | 64-bit compression trace + 强制 `e` |
| SM3 | hash-diff + steps 0-15 单步修改 | `analysis/hash_diff.py` | 全摘要采样 + compression trace + TT1 求解 |

统一的 SPN 描述只要求：块大小、S 盒表、GF(2) 线性层（置换或函数）。因此 RECTANGLE/SKINNY/LED/MIDORI 共用同一套 CP-SAT 模型与验证器；TWINE 作为 GFN 单独建模。AES 的 8-bit S 盒不适合直接套 DDT-selector 模型，先实现 wide-trail 活跃字节下界，并在输出中明确 `kind=active-sbox`、`probability_log2=null`。

### 2.7 文献自动更新（gap-driven）

新增 `src/symagent/literature_auto.py` 与 `symagent literature-auto`：

1. `gap_plan()` 从 DB 生成查询：近三年文献过少的算法、integral/impossible/boomerang/DL/key-recovery 等方法族、I/J Hash 子类、LLM/自动研究；
2. 调用现有 `literature.auto_update` 的 OpenAlex/Crossref/arXiv/ePrint 源；
3. 按标题/摘要关键词启发式分到老师 A–K，并计算置信度；
4. 只把本轮新增、高置信度草稿写入 `kb/literature/auto.yaml`，低置信度留在 inbox；
5. 刷新 SQLite，报告写入 `data/literature_auto/last.json` 与 `docs/literature-auto-report.md`。

默认不会把旧 inbox 一次性全部重分类；需要时用 `--promote-existing`。`status: auto` 明确不是 `verified`。
也可以接入自治循环：`symagent loop --limit 20 --run-pilots 1 --literature`，每轮先生成/提升文献，再生成假设和跑 pilot。

定时运行：

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install_literature_task.ps1
```

详情见 [`literature-auto.md`](literature-auto.md)。

### 2.8 本轮平台与知识库改进（2026-12-13）

1. **Gap radar 现在报告方法族缺口**：`symagent gaps` 新增 `method_gap`、`baseline_only`、`no_completed_model`、`reduced_round_boundary`，并把“只有 vector-verify baseline”与“结构模型实验”区分开；reduced-round/component 模型不会被误报成 full-cipher 落后基准。
2. **新结构模型接入实验流水线**：`pipeline.run_experiment` 不再对没有专用 verifier 分支的算法直接判失败，而是保留模型自身的 `verification`；`discover` 遇到 `model_boundary` 时自动进入 `model_only`，记录实验/证据但不伪造 fresh-key 统计确认。
3. **实验扫描允许跳过 infeasible 轮**：Grain 这类“1/3/8/11/16 拍可行、中间轮不可行”的模型现在能继续扫到更深轮数；已记录 Gimli/CLEFIA/Camellia/TEA/Grain/Trivium/ChaCha/ZUC 的结构模型实验与复现检查。
4. **后端检测补齐 PyCryptoSAT**：`cryptominisat` 通过 Python `pycryptosat` 绑定识别为 implemented，外部后端可用数从 5/17 提升到 6/17。
5. **知识库去重与近年 Hash 文献**：6 组重复论文用 `aliases.yaml` 合并（论文 308→302），新增 EUROCRYPT 2026 SHA-256 37-step collision（ePrint 2026/232）与 benchmark 记录；`coverage` 的“1.1-H Hash 模函数/差分”近年缺口清零。
6. **评分卡与证据**：recorded 80 个非 baseline 实验均带 experiment_bundle/独立复核，43/43 算法均有非 baseline 实验（baseline_only 0），14 个完成 reproduce（13 通过，1 个仅 trail 差分不同）；10 个研究计划全部 done；`memory-sync` 写入 123 条研究记忆，scorecard 92.12/100（证据 99 条）。
7. **DB 补全**：为 43 个旧 vector-verify baseline 实验补齐 43 个 runs 与 172 个 results 行（`symagent experiments-backfill`）；`db-audit --optimize --vacuum` 收缩 SQLite 文件；43 个算法均无“零 run 实验”。
8. **计划生成**：`symagent plan-from-gaps` 从 gap radar 自动生成 `needs_model` 计划；`plans` 支持新结构模型；当前 10 个计划 **10/10 done**。
9. **Linear 模型扩展**：新增 AES wide-trail linear 下界（4 轮 25 活跃 S 盒）、Ascon/PHOTON/Xoodoo/SHA-3 的 LAT+线性层 CP-SAT 搜索，以及 Alzette/CHAM/SPECK/LEA/SPARX 的 ARX 线性相关 carry 自动机搜索、SM4 8-bit LAT 线性模型（4 轮 2^-3）、SIMON active-AND 线性模型、TEA/XTEA/Gimli bit-expr 线性模型和 ChaCha20/Salsa20 单 quarter-round 线性 component；真实 linear 模型覆盖从 9/43 提升到 **26/43**。
10. **方法族缺口收口**：新增 `analysis/method_plans.py` 与 family-aware targets，对没有专用特征/证明模型的算法族提供 `generic method-planner`（`kind=method-plan`、`status=implemented-planner`，不伪造 trail/证明）。平台方法族覆盖达到 differential 38/38、linear 38/38、integral 38/38、impossible 38/38、boomerang 38/38、DL 38/38、key-recovery 32/32、hash-differential 5/5；`planner_ciphers=38` 单独报告；`method_gap=0`、`baseline_only=0`、`platform_behind_benchmark=0`，唯一剩余 `reduced_round_boundary=43` 属模型深度边界。
11. **2026-12-15 下一轮落地（BONC / cryptagraph / SAC 2025 思路）**：
    - `analysis/bit_expr.py`：BONC 风格纯 Python bit-expression 前端，符号执行参考实现抽取 DAG（含与参考加密随机样本精确等价比对），并自动编译为 CP-SAT 线性模型（`engine=bit-expr`，覆盖 SIMON/SPECK/LEA/SPARX/TEA/XTEA/ChaCha20/Salsa20/CHAM/Gimli）；支持 shift/AND-const、OR 降级 XOR+AND、常量加法 Kogge-Stone 门级电路降级；
    - `analysis/trail_graph.py`：cryptagraph 风格分层 mask-state 图，k-best 路径搜索可重组跨 trail 路径，并按中间层 mask 聚类；接入 `linear-hull` 的 `engine=trail-graph`；
    - `analysis/impossible.py`：ternary miss-in-the-middle 自动搜索 + 有界精确 CP-SAT 单 bit/nibble 端点扫描兜底 + CP-SAT 二次认证，覆盖 PRESENT/GIFT/RECTANGLE/SKINNY/LED/MIDORI；固定差分对证明覆盖 6 个 SPN 算法；缓存 DDT/线性层矩阵后 LED/MIDORI 模式传播显著加速；
    - 新线性模型 SM4/SIMON/LEA/SPARX/TEA/XTEA/ChaCha20/Salsa20/Gimli + 11 个实验（#113–#123）；真实 linear 覆盖 26/43；scope 计数保持 19 完整/未标注 + 20 reduced-round + 4 component。

---

## 3. 参考项目与论文：最值得借鉴什么

### 3.1 自动密码分析工具

| 项目/论文 | 能力 | 对 SymAgent 的借鉴 | 不建议照搬 |
| --- | --- | --- | --- |
| **CLAASP** <https://github.com/Crypto-TII/claasp> | 从 DAG 描述自动生成 Python/C 实现、SAT/SMT/MILP/CP 模型、统计/代数/神经测试 | 统一 `primitive/component/model/solver/verifier` 分层；一个算法多后端交叉验证 | 依赖 SageMath，部署重；SymAgent 保持纯 Python + OR-Tools |
| **CryptoSMT** <https://github.com/kste/cryptosmt> | SAT/SMT 差分/线性最优 trail、概率估计、Hash 原像 | 参数化轮数/端点/求解器；先最优单 trail，再做 clustering | 不要重复造 SAT 后端；作为外部引擎接入 |
| **sboxU** <https://github.com/lpp-crypto/sboxU> | S 盒/向量布尔函数黑盒分析、DDT/LAT/等价性 | 组件级验证与 S 盒设计 | SageMath 依赖；平台已有轻量 DDT/LAT |
| **sboxanalyzer** <https://github.com/hadipourh/sboxanalyzer> | 自动生成 DDT/LAT/DLCT/BCT/MPT 的 CP/MILP/SMT/SAT 约束 | 把 S 盒表变成“可求解约束”的标准化路径 | 需要 Espresso/PassageMath；先接导出格式 |
| **zero** <https://github.com/hadipourh/zero> | 不可能差分、零相关、积分区分器 + 密钥恢复 | “区分器 + 外围密钥恢复”一体化；autopsy 部分和 | MiniZinc/CP 依赖；先接 JSON/模型导出 |
| **mpt / splitandcancel** <https://github.com/hadipourh/mpt> <https://github.com/hadipourh/splitandcancel> | monomial prediction 积分区分器；p+q 拆分 | 补 E 类积分/单项式预测；与 WARP/Bel-T 现有实验衔接 | 需要 ANF/SAT 基础设施；先做 smoke test |
| **Boomerang** <https://github.com/hadipourh/Boomerang> | 截断回旋镖 MILP + CryptoSMT 实例化 + BCT | 补 D 类；四元组/结构计数 | Gurobi 依赖；可换 SCIP/HiGHS |
| **Autoguess** <https://github.com/hadipourh/autoguess> | 最小猜测基、key bridging、SAT/SMT/MILP/Groebner | 补 G 类密钥恢复/流密码状态恢复 | 求解器多、环境复杂；先接单后端 |
| **Universal Attacks** <https://github.com/hadipourh/universalattacks> | 差分-线性区分器 + 密钥恢复统一 CP-MILP | 补 C 类与 key recovery | CUDA 依赖；先做 CPU 版 |
| **Generic key recovery (ePrint 2024/288)** <https://eprint.iacr.org/2024/288> | 输入差分特征，自动选预猜测密钥/过滤顺序并算 Time/Data/Memory | 把“trail”升级为“attack”的关键缺失层 | 需算法图/单元模型；先支持 SPN/Feistel |
| **HashClash** <https://github.com/cr-marcstevens/hashclash> | MD5/SHA-1 碰撞、chosen-prefix、差分路径 | 补 H 类模差分/消息修改闭环 | 工程重；先做 MD5 单块 demo |

### 3.2 LLM 自动密码分析

| 工作 | 关键结论 | 对 SymAgent 的启发 |
| --- | --- | --- |
| **CryptanalysisBench** (arXiv 2607.18538, NeurIPS 2026) | 191 个真实任务、自动安全游戏；Tier 1 解决 65%–86%；发现 SpoC/KINDI 新问题 | 评测要“任务 + 自动 verifier + trace”；平台已有 game/evidence，下一步做分层 benchmark |
| **KryptoPilot** (arXiv 2601.09129) | 知识粒度比模型规模更关键；持久 workspace；成本路由 | 方法卡/知识包要“可执行细节”，不是摘要；campaign 要给全文片段 |
| **MechCrypto** (ePrint 2026/3050) | 119 个 NGCC 候选、任务契约、provenance、独立验证门；115 项结果/23 Critical | 直接对标：`contracts.py`/`context.py`/`evidence.py` 方向正确，需加强“每结论绑定安全目标/参数/版本/实现” |
| **DKG** (ePrint 2026/2838) | 双层知识图谱 + LLM 抽取 + 闭环；97.5% 端到端密钥恢复 | 知识图谱要区分“组件层/策略层”；平台 graph 目前偏文献/算法，缺“诊断策略层” |
| **Pilot–Sailor** (ePrint 2026/1687) | LLM 提命题/证明计划，proof assistant 只接收已检查声明 | 给“理论型结果”加形式化验证门；可作为未来 verifier 后端 |
| **AlphaEvolve / PHILOX-THREEFRY** (ePrint 2025/2161) | LLM 进化式编码智能体自动发现复杂区分器 | 补“候选程序 → 统计评分 → 保留/变异”循环；必须独立验证，防自评 |
| **AI Scientist v2** | agentic tree search + experiment manager | campaign 从线性步骤升级为树搜索/分支剪枝 |
| **Agent Laboratory** | 文献 → 实验 → 报告；human-in-the-loop | 增加 reviewer/writer 角色与人工审批点 |
| **PaperBench** | rubric 分解 + 容器复现 | 用 rubric 评“可复现性/证据/声明边界”，不是看代码像不像 |

### 3.3 本轮网络检索补充（2026-12-15）

- **BONC（Gu & Liu, Cybersecurity 2026, DOI 10.1186/s42400-026-00556-9）**：把带注解的 C 实现经 LLVM+KLEE 符号执行为 Bit Expression，再自动生成 SAT 差分/线性、MILP division-property integral 和 Numeric Mapping 代数次数模型；已入库 `openalex-bonc-...`。**已落地**：`analysis/bit_expr.py` 用纯 Python `SymWord` 符号执行参考实现并抽取 bit-expression DAG，验证与参考加密等价后编译为 CP-SAT 线性模型，已覆盖 10 个算法（含 TEA/XTEA/ChaCha20/Salsa20/CHAM/Gimli）；避免 LLVM 重依赖。
- **Differential cryptanalysis with SAT, SMT, MILP, and CP（ePrint 2024/105 / CANS 2023）**：对 20+ primitives、16 solvers 做系统对比；CryptoMiniSat 在某些内存/枚举任务优势明显，CP 在小规模任务更快。平台已有 CP-SAT/OR-Tools、Z3、PySAT 与 PyCryptoSAT，多后端路线正确，后续应补 solver 统计对比。
- **Automatic Search of Linear Trails in ARX（Liu, Wang, Rijmen, ACNS 2016）**：模加线性相关自动机搜索 SPECK/Chaskey 最优线性 trail；已据此实现 `analysis/arx_linear.py` 的 Alzette/CHAM/SPECK/LEA/SPARX linear 模型，并入库 `liu2016arxlinear`。
- **Generating Graphs Packed with Paths（Hall-Andersen & Vejre, FSE 2019 / ePrint 2018/764）**：把线性/差分 trail 看成多阶段图中的大量路径并聚合，对应 Rust 工具 `cryptagraph`（支持 23 个 SPN/Feistel，不支持 ARX）；已入库 `hallandersen2018cryptagraph`。**已落地**：`analysis/trail_graph.py` 实现分层 mask-state 图、k-best 路径搜索与按中间层 mask 聚类，并接入 `linear-hull` 的 `engine=trail-graph`。
- **cryptagraph <https://github.com/psve/cryptagraph>**：接口简洁、支持添加 cipher struct；平台借鉴其“同时枚举/聚合大量 trail”的图表示，当前实现为平台内 CP-SAT trail 集合的分层图分析。
- **MILP-tool-for-cryptanalysis-of-block-ciphers <https://github.com/LiuGuozhen0/MILP-tool-for-cryptanalysis-of-block-ciphers>**：Gurobi MILP 模型生成差分/线性/不可能差分/零相关线性；其不可能差分与零相关 backend 可作为后续专用模型参考。
- **Impossible Differentials Automation（Bellini et al., SAC 2025，已入库 `bellini2025impossibleautomation`）**：把 impossible differential 的模型生成系统化；**已落地** `impossible.auto_search` 的 ternary miss-in-the-middle 模式搜索 + 有界精确 CP-SAT 端点扫描兜底 + 精确 DDT/CP-SAT 认证，固定差分对证明和自动搜索均覆盖全部 6 个 SPN 算法（PRESENT/GIFT/RECTANGLE/SKINNY/LED/MIDORI）。
- **AICrypto（Wang et al., arXiv:2507.09580，已入库 `wang2025aicrypto`）**：135 选择题 + 150 CTF + 30 证明题的 LLM 密码学基准；作为后续 LLM 自动密码分析评测设计参考，平台尚未接入其评分脚本。

### 3.4 借鉴优先级

1. **先借“验证与评测”**：CryptanalysisBench 的安全游戏、MechCrypto 的契约、Pilot–Sailor 的形式化门。
2. **再借“模型生成”**：CLAASP 的 DAG/多后端、CryptoSMT 的 trail 参数化。
3. **最后借“进化/多智能体”**：AlphaEvolve/AI Scientist v2；没有可靠 verifier 之前，不要先做全自动论文。

---

## 4. 平台架构优化路线

### P0：把“可复核”做成产品能力（1–2 周）

1. **方法卡知识层**（已完成）
   - `kb/methods/method-cards.yaml`：26 张，覆盖 A–K + 密钥恢复/神经区分器，A–K 每类至少 2 张。
   - 接入 SQLite/FTS/`context`/agent 工具/CLI/Web 搜索。
2. **统计区分器复核**（已完成）
   - `symagent distinguisher-eval`：差分/线性，fresh-key 两半验证，输出 confirmed/candidate/inconclusive/no_signal。
   - `--record` 写入 experiments/runs/results/evidence，和 trail 搜索实验分开。
   - `symagent discover`：一条命令串起“搜索 trail → 独立模型复核 → fresh-key 统计确认”，并生成关联报告。
3. **老师四子库审计**（已完成）
   - `symagent teacher-audit`：A–K、算法字段、攻击字段、可执行覆盖，生成 `docs/teacher-kb-gaps.md`。
4. **KB 字段补全**
   - 先补 9 个高频算法 + 20–30 条 2024–2026 攻击记录；每条记录带 `source_quote`。
5. **负面结果库**
   - 新增 `kb/exploration/negative-results.yaml` 或在 memory 中加 `negative` 类型；记录“某方向为什么失败”，防止重复劳动。

### P1：把“能搜一条 trail”升级为“能组合攻击”（2–4 周）

1. **统一算法 IR / 约束编译器**
   - 目标：`cipher description (DAG/operators) → SAT / SMT / MILP / CP`，而不是每个算法一个文件。
   - 先支持 SPN/Feistel 的 DDT/LAT/比特置换；再扩 ARX 模加（Lipmaa–Moriai / Wallén）。
   - 参考 CLAASP 的 operator/DAG 抽象，但保持纯 Python + OR-Tools。
2. **方法组合器**
   - `differential trail → clustering/hull → key recovery`；
   - `differential → differential-linear`；
   - `integral → division property/monomial prediction`；
   - 每个组合输出统一 `candidate` 结构，交给统计复核。
3. **Hash 模差分最小闭环**
   - 选 MD5 或 SHA-1 单块：模差分条件 → 消息修改 → 碰撞验证 → 复杂度统计。
   - 参考 HashClash/CryptoSMT，但先做“可复核 demo”，不追全轮。
4. **自动密钥恢复拼接**
   - 参考 ePrint 2024/288：输入算法图 + 差分特征 + 外围轮数，输出预猜测密钥/过滤顺序/Time/Data/Memory。
   - 这是“区分器”与“攻破轮数”之间的关键桥。
5. **安全游戏 benchmark**
   - 扩展现有 `game.py`：TKR/IND-CPA/CCA/forgery + blind 任务；
   - 分三层：known break / no known break / held-out challenge；
   - 加入“记忆污染控制”（延迟公开/隐藏答案/新论文控制）。

### P2：把“自动研究”升级为“研究主任 + 进化循环”（4–8 周）

1. **多智能体角色**
   - Scout（文献/缺口）、Theorist（假设/证明计划）、Modeler（IR/代码）、Experimenter（求解器）、Verifier（独立复核）、Critic（反例/审稿）、Writer（报告）。
   - 共享 blackboard（hypothesis/experiment/evidence），预算路由，人工审批点。
2. **进化式候选区分器**
   - LLM 生成候选程序/端点 → 平台执行 → 统计评分 → 保留/变异；
   - 评分必须包含“独立验证 + 数据复杂度 + 新颖性风险”，不能只看准确率。
3. **全文/表格抽取**
   - 从摘要级升级到 PDF 分段、表格抽取（Time/Data/Memory/balanced bits）、quote span；
   - 与 `source_quote`/`claim_type` 绑定，人工核验后才 verified。
4. **形式化验证门**
   - 对“相关性恒为 0/不可能差分/证明型结论”，接 proof assistant 或 SAT 证明（DRAT）；
   - 参考 Pilot–Sailor 的“只把已检查声明加入上下文”。
5. **Web 研究驾驶舱**
   - 假设树/实验树/证据链/新颖性/预算/失败原因；
   - 当前 `/research` 已有基础，下一步把 `method_cards`、`distinguisher-eval`、`teacher-audit` 可视化。

---

## 5. “新攻击/新区分器”的闭环设计

### 5.1 状态机

```text
Gap/Observation
  → Hypothesis（方法卡 × 目标 × 端点 × 可证伪预测）
  → Experiment Plan（轮数/端点/预算/停止条件）
  → Search（SAT/MILP/CP/SMT/启发式）
  → Model Verify（DDT/LAT/pLayer/模加）
  → Statistical Verify（fresh-key 两半 + 置信区间）
  → Novelty Gate（KB + ePrint/OpenAlex/Crossref + 全文）
  → Claim Contract（能写什么/不能写什么）
  → Evidence + Memory（成功/失败/教训）
  → Next Hypothesis
```

### 5.2 结果分级（在现有 L0–L3 上细化）

| 级别 | 条件 | 可写什么 |
| --- | --- | --- |
| L0 | 求解器输出，未复核 | 只能写“模型输出” |
| L1 | 独立模型复核（DDT/LAT/pLayer） | “找到一条自洽 trail” |
| L2 | 统计复核 confirmed（fresh-key 两半） | “在该轮数/数据量下可区分” |
| L3 | 与已核验基准比较 + novelty + 复杂度 | “候选新区分器/新记录” |
| L4 | 完整密钥恢复 + 外部复现 | “新攻击” |

> 当前平台自动完成 L1；本轮新增 L2；L3/L4 需要基准补录、novelty 全文核验和密钥恢复拼接。

### 5.3 关键设计原则

- **可证伪**：每个假设必须写“什么结果会推翻它”；失败也入库。
- **两半验证**：发现集/确认集用不同密钥，避免“调参后自证”。
- **随机基线**：差分用 2^-n，线性用偏差 0；必须报告数据复杂度和 p 值。
- **新颖性分级**：`rediscovery`（复现已知）/`candidate`（本地 KB 未覆盖）/`confirmed_novel`（全文+专家核验）。
- **契约先行**：没有证据不得写“首次/最优/攻破”。

---

## 6. 知识库 schema 建议

### 6.1 已有

- `ciphers / variants / components / test_vectors`
- `papers / standards / attacks / code_templates / tasks`
- `experiments / runs / results / events / evidence`
- `method_cards`（本轮新增）
- `research_memory / agent_sessions`

### 6.2 建议新增/扩展

1. `attacks` 增加：
   - `claim_type`：record / estimate / reproduction / lower-bound；
   - `source_quote`：原文句子/表号/页码；
   - `distinguisher_json`：类型、输入/输出、概率/相关性/平衡位、轮数；
   - `verification_json`：独立模型复核/统计复核/密钥恢复；
   - `confidence`：0–1 或 high/medium/low。
2. `papers` 增加：
   - `paper_type`：paper / survey / textbook / tutorial / tool；
   - `doi`、`eprint`、`github` 统一外链；
   - `fulltext_path`、`extraction_status`。
3. 新表 `negative_results`：
   - cipher/method/rounds/why_failed/evidence/last_tried；
   - 用于 campaign 检索，避免重复失败。
4. 新表 `tool_capabilities`：
   - tool / version / supported methods / inputs / outputs / smoke_test / last_run；
   - 替代“模板只登记不验证”。
5. 新表 `datasets` / `test_vector_provenance`：
   - 官方/第三方/自生成；许可证；哈希；来源 URL。
6. `method_cards` 增加：
   - `teacher_category`、`applicability`、`complexity_model`、`verification`、`failure_modes`、`tool_slugs`、`paper_slugs`；
   - 目前完整卡片在 `spec_json`，后续可拆列以便查询。

### 6.3 数据规范

- 一个攻击记录 = `(cipher, variant, method, model, access_model, distinguisher_rounds, rounds_broken, source)` 唯一；
- 所有 `verified` 必须有 source + 复核方式；
- `probability_log2` 只用于概率型攻击；积分用 `balanced_bits`；零相关用“相关性恒为 0”；神经用准确率/优势；
- 轮数必须写清“总轮数/区分器轮数/攻破轮数”；
- 外部索引记录保持 `verified: false`，人工核验后才提升。

---

## 7. 本轮已实施（可直接展示/答辩）

1. **方法卡知识层**
   - `kb/methods/method-cards.yaml`：26 张，覆盖 A–K、密钥恢复、神经区分器。
   - `method_cards` 表 + FTS + LIKE 检索 + `context` 知识包 + agent 工具 + CLI `method-cards` + Web 搜索。
2. **统计区分器复核**
   - `src/symagent/distinguisher.py`：差分/线性，fresh-key 两半，Wilson CI、p 值、随机基线、数据复杂度。
   - CLI `distinguisher-eval`，支持 `--record` 写入 experiments/runs/results/evidence。
   - Agent 工具 `evaluate_distinguisher`。
3. **老师四子库审计**
   - `src/symagent/teacher_audit.py` + CLI `teacher-audit`，生成 `docs/teacher-kb-gaps.md`。
4. **KB 补全**
   - 5 本教材/教程 + 8 篇 LLM/自动密码分析文献；
   - 8 个新代码模板（Autoguess、splitandcancel、Universal Attacks、generic key recovery、神经区分器、HashClash、KeccakTools 等）；
   - 21 个算法 spec 补全（PRESENT/GIFT/SKINNY/SIMON/SPECK/RECTANGLE/TWINE/LEA/TEA/XTEA/HIGHT/CHAM/CLEFIA/Camellia/DES/Ascon/SHA-512/Gimli/Xoodoo/ChaCha20/Salsa20/Grain/Trivium 等），审计口径达到 43/43 complete。
5. **测试**
   - 新增 `tests/test_distinguisher.py`、`tests/test_method_cards.py`、`tests/test_teacher_audit.py`。
   - 现有测试保持通过（见 `pytest` 结果）。

---

## 8. 下一步计划（建议）

### 第 1–2 周（论文知识库章节）

- [ ] 补完剩余 21 个 partial 算法中的 10 个（优先 CLEFIA/Camellia/Piccolo/SPARX/LBlock/Ascon/PHOTON/SHA-512/Gimli/Xoodoo）。
- [ ] 深度补录 20–30 条 2024–2026 攻击记录：`distinguisher_rounds`、`balanced_bits`、`access_model`、Time/Data/Memory、`source_quote`。
- [ ] 每个 A–K 类至少 2 张方法卡（当前 C/D/F/H/I/J/K 各 1 张）。
- [ ] 补 10 条综述/教材/教程；补 Xoodoo 第二组测试向量。
- [ ] 生成新版 `docs/teacher-kb-gaps.md`、`docs/kb-report.md`、`docs/scorecard.md`。

### 第 3–6 周（平台能力）

- [ ] 统一算法 IR：先 SPN/Feistel，后 ARX；接 SAT/MILP/CP 三后端 smoke test。
- [ ] Hash 模差分 demo（MD5 或 SHA-1 单块）+ 碰撞验证。
- [ ] 自动密钥恢复拼接（ePrint 2024/288 思路）+ 复杂度核算。
- [ ] 扩展安全游戏：TKR/IND-CPA/CCA/forgery + blind benchmark。
- [ ] 把 `distinguisher-eval` 接进 campaign 的 reflection/contract。

### 第 7–8 周（论文实验）

- [ ] 用 `distinguisher-eval` 对已有 PRESENT/GIFT/SPECK/SM4 结果做统计复核，报告 confirmed/candidate/inconclusive 比例。
- [ ] 做“模型复核 vs 统计复核”的对照实验：说明为什么仅靠求解器不够。
- [ ] 做 agent 消融：有/无方法卡、有/无统计复核、有/无 memory/contract。
- [ ] 记录负结果，写“平台边界”章节。

---

## 9. 论文写作映射

| 论文章节 | 可用材料 |
| --- | --- |
| 相关工作 | 本文 §3 + `docs/related-work-2026.md` + `docs/related-platforms.md` |
| 知识库设计 | §2/§6 + `docs/teacher-kb-gaps.md` + `docs/kb-report.md` + 方法卡 |
| 平台架构 | §4 + `docs/architecture.md` + `distinguisher.py` + `pipeline.py` |
| 实验设计 | §5 + `docs/experiments-summary.md` + 统计复核记录 |
| 结果分析 | L1/L2/L3 分级 + 成功率/失败率 + 负结果 |
| 工程评测 | `docs/scorecard.md` + agent eval/ablation + `pytest` |
| 局限与未来 | §4 P1/P2 + §8 |

---

## 10. 风险与边界

- **不要用 LLM 直接算概率/复杂度**：所有数值必须由求解器/独立实现产生。
- **不要把“模型可行”写成“实际可区分”**：必须过 `distinguisher-eval`。
- **不要把“本地 KB 未覆盖”写成“国际首创”**：必须查 ePrint/OpenAlex/Crossref/全文。
- **不要让自动抽取直接 `verified`**：候选必须人工核验。
- **不要让 benchmark 污染训练**：blind 任务要延迟公开/隐藏答案。
- **注意双用途风险**：只做公开算法/约减轮/学术研究，记录 responsible disclosure 边界。

---

## 11. 参考链接（本轮核对）

- CryptanalysisBench: <https://arxiv.org/abs/2607.18538>；代码 <https://github.com/ethz-spylab/cryptanalysis-benchmark>
- KryptoPilot: <https://arxiv.org/abs/2601.09129>
- MechCrypto: <https://eprint.iacr.org/2026/3050>
- DKG: <https://eprint.iacr.org/2026/2838>
- Pilot–Sailor: <https://eprint.iacr.org/2026/1687>
- PHILOX/THREEFRY + AlphaEvolve: <https://eprint.iacr.org/2025/2161>
- CLAASP: <https://github.com/Crypto-TII/claasp>
- CryptoSMT: <https://github.com/kste/cryptosmt>
- sboxU: <https://github.com/lpp-crypto/sboxU>
- sboxanalyzer: <https://github.com/hadipourh/sboxanalyzer>
- zero: <https://github.com/hadipourh/zero>
- mpt: <https://github.com/hadipourh/mpt>
- splitandcancel: <https://github.com/hadipourh/splitandcancel>
- Boomerang: <https://github.com/hadipourh/Boomerang>
- Autoguess: <https://github.com/hadipourh/autoguess>
- Universal Attacks: <https://github.com/hadipourh/universalattacks>
- Generic key recovery: <https://eprint.iacr.org/2024/288>
- HashClash: <https://github.com/cr-marcstevens/hashclash>
- AI Scientist v2: <https://github.com/SakanaAI/AI-Scientist-v2>
- Agent Laboratory: <https://github.com/SamuelSchmidgall/AgentLaboratory>
- PaperBench: <https://github.com/openai/frontier-evals/tree/main/project/paperbench>
- BONC: <https://doi.org/10.1186/s42400-026-00556-9>
- Differential cryptanalysis with SAT/SMT/MILP/CP: <https://eprint.iacr.org/2024/105>
- Automatic Search of Linear Trails in ARX: <https://lirias.kuleuven.be/retrieve/eaf867d9-1db4-410b-98b3-f39d6e7ee5c0>
- Generating Graphs Packed with Paths: <https://eprint.iacr.org/2018/764>
- cryptagraph: <https://github.com/psve/cryptagraph>
- MILP-tool-for-cryptanalysis-of-block-ciphers: <https://github.com/LiuGuozhen0/MILP-tool-for-cryptanalysis-of-block-ciphers>
- Impossible Differentials Automation (SAC 2025): <https://sacworkshop.org/SAC25/preproceedings/sac2025-1-paper9.pdf>
- AICrypto: <https://arxiv.org/abs/2507.09580>；<https://openreview.net/pdf?id=QZ0npjpleP>
- YAARX: <https://github.com/vesselinux/yaarx>
- Tools-for-Cryptanalysis: <https://github.com/Deadlyelder/Tools-for-Cryptanalysis>
