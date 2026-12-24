# SymAgent 交接文档

> 更新时间：2026-12
> 项目路径：`D:\毕设相关\symagent`
> 目的：让接手的人/AI 在 10 分钟内知道“做了什么、怎么跑、缺什么、下一步做什么”。

## 1. 一句话概括

SymAgent 是一个面向**分组密码 / 流密码 / Hash** 的自动研究平台：用结构化知识库 + 参考算法动物园 + SAT/MILP/SMT/CP 求解器 + 实验数据库 + 独立复核 + Web 面板 + MCP/智能体，把“查资料 → 建模 → 求解 → 复核 → 记录 → 报告”串成可复现的流水线。

当前阶段：**平台 MVP 已完成，知识库已初具规模；43/43 个算法有可执行结构模型（其中 25 个有 reduced-round/component 边界标注：21 reduced-round + 4 component），计划→执行→证据→重放/复现已打通；AES 已具备可运行的 4 轮 Square 积分密钥恢复（明确 reduced-round 边界）。**

## 2. 当前状态快照

```text
SymAgent 0.1.0
root: D:\毕设相关\symagent
db:   D:\毕设相关\symagent\data\symagent.sqlite3

ciphers        43
standards      45
papers         342（2026-12 新增 2024–2026 AES 最新文献 + 9–10 轮/DFA 文献 + Tao–Wu 2015 biclique + arXiv:2608.22904 局部反演 + retracing boomerang 5 轮文献 + 2025/462、2026/1050、2025/1542、2026/1999、2024/064 等 I/J/F 与 Hash 碰撞/代数新文献；2024+ 160；教材/综述/教程 10；I 7 / J 17；6 组重复论文已用 aliases 合并）
attacks        216（170 verified；AES 33 条/30 verified；新增 2026 最新文献景观、9–10 轮 MITM、Tao–Wu biclique 改进、5 轮 retracing boomerang、AES 平台复现记录与 Ascon-Hash256 3 轮 preimage/collision 记录；支持 4–14 轮文献成本规划；access_model 216/216）
code_templates 56
method_cards   26（A–K 每类 ≥2）
test_vectors   123（AES 增补 FIPS-197 C.2/C.3）
tasks          122
verified ciphers 43
verified vectors 123

backends: 6/17 available, 6 implemented
validate: 0 errors, 0 warnings
db-audit: integrity=ok fts=787/787 dup_titles=0 indexes=25/25
evidence: 185（含 AES 实验 bundle、reproduction_check、claim_contract_check）
memory: 165 active / 0 retired（result/lesson/decision；含 #124/#125 AES integral、#126/#127 fault-model DFA、#128/#129 黑盒 10 轮负结果、#130–#133/#136–#165 跨密码方法迁移/扩展/结构/代数/稀疏差分与 DDT trail/related-key cipher 界/内部差分与旋转对称/BCT 与弱密钥对称拼接/related-key boomerang 分拆界/slide 自相似/DLCT/mixture-exchange/代数免疫/玄学术数/阴阳对立启发式审计、#134/#135 5 轮 retracing boomerang 全密钥恢复）
experiments: 165（43 vector-verify baseline + 122 结构模型/复现/计划实验；含 AES 4 轮 Square 实验 #124/重放 #125、AES 10 轮 fault-model DFA 实验 #126/重放 #127、AES 黑盒 10 轮方法组合负结果实验 #128/重放 #129、AES 跨密码方法迁移实验 #130/#131、#132/#133、#136/#137、#138/#139、#140/#141、#142/#143、#144/#145、#146/#147、#148/#149、#150/#151、#152/#153、#154/#155、#156/#157、#158/#159、#160/#161、#162/#163、#164/#165、5 轮 retracing boomerang 全密钥恢复 #134/重放 #135；每个实验均有 runs/results；43/43 算法有非 baseline 实验）
plans: 10/10 done（CLEFIA/Camellia/Gimli/TEA + ALZETTE/SHA3/XOODOO/AES/ASCON/CHAM linear 计划全部完成）
platform: analysis 43/43（结构 43 + 经验 0）；attack-cost 已接；记录一致性 216/216 无算术异常；75 个 agent 工具；14 类声明契约（含 AES reduced-round `integral-key-recovery`、fault-model 10 轮 `fault-key-recovery`、黑盒 10 轮负结果 `blackbox-campaign`、跨密码方法迁移 `method-transfer` 与 5 轮 retracing boomerang 复现 `reduced-round-key-recovery`）；沙箱/异步计算/多角色隔离/活记忆/PDF 全文/知识卡审批/pinned oracle/checkpoints/模型网关容错/过程技能包（7 套）/统一上下文文件系统/会话归档记忆抽取/ AES 3 轮积分区分器（AES-128/192/256）+ 4 轮 AES-128 Square + 10 轮 fault-model DFA + 黑盒 10 轮方法组合负结果审计 + 跨密码方法迁移实验 + 5 轮 retracing boomerang 全密钥恢复 + `aes-attack --mode plan` 4–14 轮文献景观已接入
agent-runtime: `sandbox.py` + `async_compute.py` + `roles.py` + `live_memory.py` + `library.py` + `oracle.py` + `checkpoints.py` + `agent/llm.py` + `skills.py` + `context_fs.py` + `session_memory.py` + `analysis/aes_integral.py` + `analysis/aes_fault.py` + `analysis/aes_blackbox_campaign.py` + `analysis/aes_local_inversion.py` + `analysis/aes_method_transfer.py` + `analysis/aes_retracing_boomerang.py` + `ciphers/aes.py`（reduced-round 纯 Python AES-128/192/256 模型）；CLI `live-memory/compute-job/library/challenge/checkpoint/skills/context-fs/agent-commit/aes-attack`；Web API `/api/live-memory`、`/api/library/*`、`/api/challenges/*`、`/api/compute-jobs*`、`/api/context/*`、`/api/skills*`、`/api/agent-sessions/<id>/commit`；便携体检 `scripts/verify_portable_env.py`（AES Square + 10 轮 DFA + 黑盒 campaign + 跨方法迁移 + 5 轮 retracing boomerang 冒烟）
gap flags: reduced_round_boundary 43（唯一剩余 flag，属模型边界而非能力缺失；method_gap/baseline_only/platform_behind_benchmark 均为 0）
scorecard: 92.72/100（KB / 证据 / 广度 / LLM 核心；广度含 baseline；契约 fail=0；概率字段 75/79，2024–2026 新文献中 boomerang/truncated-differential 行未给出单一特征概率，未编造；契约校验已按 method-transfer 探针版本化 rollout 兼容历史实验）
agent-eval: all 13/13（offline 8/8 + live 4/4 + blind 1/1；DeepSeek deepseek-chat，2026-12-11）
agent-ablation: 10 任务 × 3 次：baseline 22/30、dump 21/30、pack 27/30、pack+memory 27/30、pack+memory+contract 30/30
agent-eval blind: 1/1 pass（5.5k tokens，仅游戏工具）
game: controller 独立进程；GIFT-64 4 轮差分已知特征 estimate=2^-11.55, lower=2^-12.43, won；支持 PRESENT/SPECK、TKR、IND-CPA
latest experiment: #124 aes-integral（completed，verified，4 轮 Square 密钥恢复：恢复末轮密钥 `061ed71ad7a294291ebd74d0c7fac050` 与主密钥 `390c8c7d7247342cd8100f2f6f770d65`，768 选择明文，3,145,728 次平衡检查，独立复核通过）；#125 为 experiment-reproduce 重放，复现通过；#123 为 gimli-linear
```

一键查看：

```powershell
cd D:\毕设相关\symagent
chcp 65001
.\scripts\dev.ps1 status
```

## 3. 已经实现的内容

### 3.1 知识库（四大子库 + 标准库）

| 子库 | 位置 | 当前 |
| --- | --- | --- |
| 文献与方法论 | `kb/literature/` | 328 条（含 2026-12 新增 21 篇 AES 最新文献）；A–K 均有 4+ 条；新增 2023–2026 curated 文献、2024+ 覆盖层、老师 A–K 补充文献、重复别名表和 Crossref/OpenAlex 元数据补全层 |
| 算法与组件参数 | `kb/ciphers/` | 43 个算法（按老师五字段口径 43/43 完整）、62 个组件、28 个 S 盒条目（含逆表/DDT/LAT/代数次数）、123 组测试向量（AES 增补 FIPS-197 C.2/C.3） |
| 标准/规范 | `kb/standards/standards.yaml` | 44 条（FIPS/GB/ISO/RFC/3GPP/eSTREAM/设计规范） |
| 最佳攻击基准 | `kb/benchmarks/collected.yaml` + `promoted.yaml` + `aes-integral.yaml` + `aes-recent.yaml` | 209 条；163 条已核验；43/43 算法至少 1 条核验；含 4 条 second-preimage、2 条平台复现 AES Square 与 2024–2026 AES 最新文献记录 |
| 自动化代码模板 | `kb/code/templates.yaml` | 47 条（新增 mpt、MILP Division Property、Fast MILP Division、XoodooSat、XKCP；原有 sboxU/S-box Analyzer/Boomerang/Automated MITM/Impossible key-recovery/zero/MILP-SPECK/CryptoSMT-Boomerang/SAT 求解器等） |
| 任务看板 | `kb/tasks.yaml` | 122 项 |

### 3.1.1 数据库审计与维护

```powershell
symagent db-audit
symagent db-audit --fix-indexes --fix-stale --fix-fts --optimize --vacuum
symagent db-backup
symagent doctor --verify --out docs/validation.md
symagent doctor --strict
```

审计内容：SQLite integrity/foreign_key_check、FTS 文档数、缺失索引、论文标题/URL 重复、
攻击结果重叠、孤儿记录、陈旧 running 实验、未签名证据。数据库页 `/db-audit` 提供可视化。

安全维护只做：补索引、标陈旧实验为 abandoned、重建 FTS、`PRAGMA optimize`、`VACUUM`；
不自动删除论文、攻击、计划或证据。

重复论文用 `kb/literature/aliases.yaml` 解决：alias 不进入 papers 表，canonical 继承
缺失的 URL/abstract，attack 的 `source_slug` 自动重映射。当前 5 个别名全部解析，
论文数 230，标题/URL 重复组均为 0。

### 3.1.2 知识库维护手册（2026-12-11）

**唯一事实源**：`kb/**/*.yaml`。数据库是派生索引，改完必须 `symagent ingest`；不要直接改 SQLite。

维护命令：

```powershell
symagent validate                       # 结构/来源/重复/空轮数
symagent kb-report --out docs/kb-report.md
symagent gaps --out docs/research-gaps.md
symagent db-audit --out docs/db-audit.md
symagent coverage --out docs/kb-coverage.md
symagent component-check --out docs/component-check.md
symagent verify --record                # 记录 vector-verify baseline 实验
symagent ingest --prune                 # 删除已移出 YAML 且未被引用的条目
```

新增攻击记录：

1. 优先补 `source_slug`（论文已在 `kb/literature/`），再补 year/rounds/model；
2. Time/Data/Memory/概率统一 `log2`；没有就写 null，不要编造；
3. 只有“出处 + 指标已核对”才写 `verified: true`；索引/二手来源保持 false 并在 notes 说明；
4. 改完 `ingest` → `validate` → `benchmarks --cipher <slug>` 检查。

新增文献/标准：

```powershell
symagent paper-add --title "..." --authors "..." --year 2026 --url "..." --ingest
symagent paper-enrich --limit 20 --apply --ingest
symagent paper-abstracts --limit 100 --apply --ingest   # OpenAlex 补摘要
symagent inbox
```

重复论文用 `kb/literature/aliases.yaml`；标准/登录项在 `kb/standards/standards.yaml`，必须补 official URL。

组件写在 `kb/ciphers/*.yaml` 的 `components:` 下，类型包括 `sbox`、`permutation`、`constant`、`lfsr`、`compression`、`arx-box`；当前 62 个组件，43/43 算法至少 1 个。表格/S 盒来自设计规范或已通过测试向量的参考实现，新增时写清 `source`。

候选抽取/审核：

```powershell
symagent kb-extract --paper <slug> --engine llm --apply
symagent kb-candidates --status pending
symagent kb-candidates --dedupe
symagent kb-candidates --promote <id> --reason "..."
symagent kb-candidates --reject <id> --reason "..."
```

`promote` 只写 `kb/benchmarks/promoted.yaml`，仍 `verified:false`；人工回原文核对后再改 `verified` 并 ingest。

2026-12-11 字段完整性（`docs/kb-report.md`）：

| 字段 | 覆盖 |
| --- | ---: |
| source/year/rounds/model | 159/181 |
| time_log2 | 127/181 |
| data_log2 | 98/181 |
| memory_log2 | 42/181 |
| probability_log2 | 75/181（概率类攻击 74/74） |
| access_model | 59/181 |
| balanced_bits | 9/181 |
| verified | 144/189 |
| papers with URL | 293/306 |
| papers with abstract≥80 | 161/306 |
| algorithms without verified attack | 0/42 |
| algorithms without components/standards/experiments/capability | 0/43 |

优先补：`balanced_bits`（积分区分器平衡比特）、`access_model`（CPA/KPA/CCA）、data/memory 字段（部分记录原文未给）、Xoodoo 非零状态向量；SHA-3 全文核验见 `docs/sha3-verification.md`。算法级缺口雷达已清零。

### 3.1.3 2026-12-12 新增：方法卡 / 统计复核 / 四子库审计

- **方法卡**：`kb/methods/method-cards.yaml`，26 张 A–K 方法卡（每类 ≥2）；`method_cards` 表 + FTS + `context` + agent 工具 + `symagent method-cards`。
- **统计复核**：`src/symagent/distinguisher.py` + `symagent distinguisher-eval`；差分/线性 fresh-key 两半验证，输出 `distinguisher_confirmed` / `candidate_only` / `inconclusive_low_data` / `no_signal`；`--record` 写入实验/证据。
- **闭环命令**：`symagent discover --cipher present --method differential --max-rounds 2`，串起“搜索 trail → 独立模型复核 → 统计确认”，生成两份关联实验和 discovery 报告。
- **老师四子库审计**：`src/symagent/teacher_audit.py` + `symagent teacher-audit`，生成 `docs/teacher-kb-gaps.md`（当前 43 complete / 0 partial / 0 missing）。
- **平台能力审计**：`src/symagent/platform_audit.py` + `symagent platform-gaps`，生成 `docs/platform-gaps.md`（43/43 有可执行结构模型；reduced-round 21 + component 4；6/17 后端可用；209 条攻击记录算术一致性 0 异常）。
- **攻击成本估算**：`src/symagent/attack.py` + `symagent attack-cost`，支持差分/线性公式、实验记录、KB 攻击记录三种入口；明确记录假设与 `data_bound`/`no_gain`/`better_than_bruteforce` 结论。
- **密钥恢复规划**：`src/symagent/analysis/key_recovery.py` + `symagent key-recovery-plan`，从 PRESENT/GIFT/RECTANGLE 差分 trail 推活跃恢复 S 盒、猜测密钥位数和 Data/Time/Memory。
- **Boomerang / 差分-线性**：`analysis/boomerang.py`、`analysis/differential_linear.py`，上下 trail 共享中间差/掩码，输出 p²q² 与 p·c 估计（heuristic）。
- **文献自动更新**：`src/symagent/literature_auto.py` + `symagent literature-auto`，从 DB 缺口生成查询，调用 OpenAlex/Crossref/arXiv/ePrint，启发式分到 A–K 并写入 `kb/literature/auto.yaml`；`scripts/install_literature_task.ps1` 注册每日计划任务；`symagent loop --literature` 在自治循环开始前自动更新。
- **积分经验评估**：`src/symagent/analysis/integral_eval.py` + `symagent integral-eval`，PRESENT/GIFT 枚举活跃位集合，跨密钥/基值取平衡位交集；验证 PRESENT 5 轮 4 阶与 7 轮 16 阶 rightmost-bit 零和。
- **division property**：`src/symagent/analysis/division.py` + `symagent division-search`，PRESENT/GIFT/RECTANGLE 的 bit-based 搜索；PRESENT 6 轮低 5 位平衡，7 轮 bit0 不再由 BDP 证明。
- **不可能差分 / 自动搜索**：`src/symagent/analysis/impossible.py` + `symagent impossible-check`；固定端点 CP-SAT 判不可满足覆盖 PRESENT/GIFT/RECTANGLE/SKINNY/LED/MIDORI；`auto_search` 用 ternary miss-in-the-middle 模式传播找候选（冲突即证明），无冲突时用有界精确 CP-SAT 单 bit/nibble 端点扫描兜底并二次认证，覆盖全部 6 个 SPN 算法；未给固定端点时注册表默认走自动搜索。
- **ARX 扩展**：`src/symagent/analysis/arx_ciphers.py`，LEA/CHAM/SPARX 精确模加概率 + beam search（heuristic）；`arx_linear.py` 另有 Alzette/CHAM/SPECK/LEA/SPARX 线性相关自动机；`simon_linear.py`、`sm4_linear.py` 提供 SIMON active-AND / SM4 8-bit LAT 线性模型；`bit_expr` 另覆盖 TEA/XTEA/Gimli/ChaCha20/Salsa20/CHAM（真实 linear 覆盖 26/43）。
- **Bit Expression 前端 / Trail Graph**：`analysis/bit_expr.py` 符号执行参考实现抽取 bit-expression DAG 并编译 CP-SAT 线性模型（`engine=bit-expr`，SIMON/SPECK/LEA/SPARX/TEA/XTEA/ChaCha20/Salsa20/CHAM/Gimli）；支持 shift/AND-const、OR 降级 XOR+AND、常量/二元加法 Kogge-Stone 门级电路降级；`analysis/trail_graph.py` 分层 mask 图聚类与 k-best 路径搜索（`linear-hull --engine trail-graph`）。
- **Hash 层**：`src/symagent/analysis/hash_diff.py`，MD5/SHA-1/SHA-256/SHA-512/SM3 全摘要差分采样；MD5/SHA-1/SHA-256/SHA-512 单步消息修改；SM3 compression trace + steps 0-15 TT1 单步求解。
- **PRINCE 分层模型**：`analysis/prince_trail.py` 覆盖 forward 1-5 轮和完整 12-step core；完整模式实测 feasible p=2^-180，88 个活跃 S 盒。
- **PHOTON 模型**：`analysis/photon_trail.py`，144-bit permutation，4-bit S-box + 旋转/MDS，1 轮约 16s。
- **经验采样基线**：`analysis/empirical.py` + `symagent empirical-diff` 仍保留，作为任意参考实现的经验差分对照；不再用于 43 个算法的覆盖计数。
- **Xoodoo 结构模型**：`analysis/xoodoo_trail.py`，384-bit 3-bit chi + theta/rho；1 轮约 7s。
- **Alzette 结构模型**：`analysis/alzette_trail.py`，32-bit 模加精确 DP + ARX beam；1/2/4 轮复核。
- **ARX 结构模型**：`analysis/arx_trails.py` 覆盖 TEA/XTEA/HIGHT；`trail.py` 提供精确 add/add-const/sub carry/borrow 自动机与 S-box DDT/Boolean 门模型。
- **8-bit S-box 结构模型**：`analysis/clefia_trail.py`、`camellia_trail.py`；CLEFIA M0/M1、Camellia P 层。
- **Boolean/流密码结构模型**：`gimli_trail.py`、`boolean_trails.py`（Grain/Trivium）、`stream_qr.py`（ChaCha/Salsa quarter-round）、`zuc_trail.py`（F 函数）。
- **SHA-3 结构模型**：`analysis/sha3_trail.py`，Keccak-f 首 N 轮，320 个 5-bit chi；1 轮约 4 分钟。
- **BELT 结构模型**：`analysis/belt_trail.py`，H S-box + 32-bit 加/减自动机；首轮约 40s。
- **KB 补全**：新增 5 本教材/教程、8 篇 LLM/自动密码分析文献、8 个代码模板；补齐 PRESENT/GIFT/SKINNY/SIMON/SPECK/RECTANGLE/TWINE/LEA/TEA/XTEA/HIGHT/CHAM 的 spec 字段。
- **测试**：新增 `tests/test_distinguisher.py`、`tests/test_method_cards.py`、`tests/test_teacher_audit.py`；全量 `pytest` 通过。

### 3.1.4 2026-12-17 新增：AES 可执行攻击与知识库补强

- **纯 Python reduced-round AES-128**：`src/symagent/ciphers/aes.py` 增加 `encrypt_block/decrypt_block(rounds=1..10, final_mixcolumns=...)`、`expand_key_128`、`invert_key_schedule_128`、`AesReducedCipher`；完整 10 轮与 FIPS-197 C.1 一致，支持任意 reduced-round 与密钥编排反向恢复。
- **AES Square/积分攻击**：`src/symagent/analysis/aes_integral.py`
  - `distinguish(rounds=3, full_rounds=True)`：1 个活跃输入字节（256 明文）经 3 个完整 AES 轮后 16 个输出字节异或和为 0（经典 Square 积分性质），跨密钥/基值验证。
  - `square_attack(rounds=4, sets=3)`：3 完整轮 + 标准末轮（无 MixColumns）；逐字节猜末轮密钥、InvSubBytes 平衡过滤、多集合求交；恢复 16 字节末轮密钥并用反向密钥编排恢复主密钥；独立 re-encryption + key-schedule 一致性复核；明确边界 **4/10 轮，不破解完整 AES**；1–3 轮因平衡过滤退化被拒绝，5+ 轮返回 `not_implemented` 规划。
  - 实测 seed=42/sets=3：768 选择明文（`data_log2=9.585`）、`3*2^20=3,145,728` 次平衡检查、约 0.36s、恢复主密钥 `390c8c7d7247342cd8100f2f6f770d65`、末轮密钥 `061ed71ad7a294291ebd74d0c7fac050`、`verified=true`。
- **注册表/流水线/CLI/工具/技能**：`run_search("aes","integral"/"key-recovery",4)`、`pipeline.run_aes_attack_experiment`（写实验/运行/结果指标/报告/证据/重放复现）；CLI `symagent aes-attack --mode attack/distinguish/plan`（`--record` 入库）；agent 工具 `aes_attack`（attack/distinguish/plan/record）；`run_experiment(cipher=aes, method=integral, max_rounds=4)` 自动路由；新技能 `kb/skills/aes-cryptanalysis/SKILL.md`（第 7 套，约束 KAT→区分器→4 轮攻击→禁止全轮宣称）。
- **知识库**：`kb/benchmarks/aes-integral.yaml`（3 轮积分区分器 + 4 轮 Square 密钥恢复，`verified=true`，平台复现）；`kb/literature/aes-square.yaml`（Daemen–Knudsen–Rijmen, The Block Cipher Square, FSE 1997）；`kb/ciphers/aes.yaml` 增补 FIPS-197 C.2/C.3（AES-192/256）向量并将零密钥向量标为 verified；`kb/methods/method-cards.yaml` 积分卡补充 Square 文献与平台现状。组件检查 `components.py` 现在解析 `table_hex`，AES/SM4 S-box 实测 `DU=4, max_linear_bias=0.125, nonlinearity=112.0`。
- **能力矩阵与契约**：`capabilities.py` 为 AES 增加真实 `square-integral` 能力（`integral` + `key-recovery`，`scope=reduced-round`），平台边界统计变为 reduced-round 21 / component 4 / 未标注 18；`contracts.py` 新增第 10 类契约 `integral-key-recovery`，强制 reduced-round 边界、恢复密钥独立复核，并阻止“完整 10 轮 AES 破解/5+ 轮外推/首次/新颖”等越界声明；`contract-check 124` 实测 pass。
- **实际库记录**：实验 #124（seed=42, sets=3）completed/verified；#125 为重放实验，`reproduction_check` 通过（recovered_key_hex、last_round_key_hex、data/time 等全部一致）；`claim_contract_check` 证据已记录。
- **文档**：`docs/aes-cryptanalysis.md` 说明“完整 AES 未被实用破解”的文献结论、可执行 4 轮攻击、边界与 5–10 轮研究路线（5–6 轮积分部分和、7 轮不可能差分/MITM、4 轮条件线性、8-bit S-box division property）；`docs/aes-latest-literature-2026-12.md` 汇总 2024–2026 最新文献（Polytopic Sieving、Cross-ratio、Related-Differential、Impossible Polytopic、Partial Sums+FFT、Mixture Differential 等）与按轮数复杂度景观。

### 3.1.5 2026-12-17 文献调研后的补强

- **最新文献入 KB**：`kb/literature/aes-recent.yaml` 新增 21 篇（ePrint 2023–2026 + DCC/IET/CiC/预印本），`kb/benchmarks/aes-recent.yaml` 新增 18 条 AES reduced-round 攻击/区分器记录（总计 papers 328、attacks 209/verified 163、AES 28 条；`validate` 0 errors/0 warnings）。
- **关键结论**：IET 2025 证明 5 轮及以上无经典积分区分器；5 轮最佳 CP 密钥恢复为 Bar-On et al. mixture differential（2^21.5）；6 轮最佳为 Square+partial sums+FFT（2^33 CP / 2^46.4 additions, EUROCRYPT 2024）；7 轮 AES-128 DS-MitM 最新 cross-ratio（data 2^97, online 2^92.4 enc, mem 2^92, ePrint 2026/1549）；4 轮低数据 Polytopic Sieving（3 CP / 2^40 time, ePrint 2026/1865）；AES-192/256 low-data impossible polytopic（7 轮 AES-192 2^16 CP / 2^176 / 2^152.39；8 轮 AES-256 2^24 CP / 2^232 / 2^241.04，ePrint 2026/1963）；Nasr–Carlini 7 轮 Möbius bridge 预印本（2^105 CP, time 2^89.3–91.4）非同行评审、完整攻击未运行，KB 中标 verified=false。
- **AES-192/256 reduced-round 纯 Python 参考模型**：`ciphers/aes.py` 扩展为通用 `expand_key`/`encrypt_block`/`decrypt_block`/`AesReducedCipher`（Nk=4/6/8，full rounds 10/12/14，含 AES-256 额外 SubWord）；完整轮与 FIPS-197 C.1/C.2/C.3 一致，任意 reduced-round roundtrip 通过；`aes_integral.distinguish` 支持 `variant=AES-128/192/256`（3 完整轮积分性质对三种变体均验证通过）；4 轮 Square 密钥恢复仍严格限制 AES-128（AES-192/256 无法从 4 轮末轮密钥直接反推主密钥）。
- **最新文献景观规划**：`aes_integral.plan(rounds, variant)` 增加 4–14 轮 `literature_best_known`（数据/时间/内存/时间单位/来源/边界），CLI `aes-attack --mode plan --rounds N [--variant ...]` 与 agent `aes_attack(mode="plan")` 可查询；所有文献值标注非本地复现，完整 AES-128 仍未被实用破解。

### 3.1.6 2026-12-17 9–10 轮攻关（黑盒成本模型 + 10 轮故障模型 DFA）

- **黑盒 9–10 轮**：新增 `kb/literature/aes-high-round.yaml`、`kb/benchmarks/aes-high-round.yaml`（Li–Jia–Wang FSE 2014 9 轮 AES-192 `2^121/187.5/185`；Derbez et al. 9 轮 AES-256 `2^120/203/203`；Lu–Zhou DCC 2024 10 轮 AES-256 MITM `2^105/253.2/189`；Piret–Quisquater/Giraud–Thillard DFA 背景、ePrint 2025/2213 等）。`aes-attack --mode plan --rounds 9/10` 可见；均为文献成本规划，不声称本地复现。
- **全 10 轮结构下界**：`analysis/aes_active.py` 的 CP-SAT 模型支持 10 轮；30s 内找到满足 wide-trail 约束的 55 活跃 S 盒候选轨迹（status=feasible, verified=true；与文献已证明的 10 轮下界 55 一致，30s 内未完成最优性证明）；`symagent search --cipher aes --method differential --rounds 10 --engine cpsat-active`。
- **10 轮故障模型 DFA（真实密钥恢复，但仅故障模型）**：新增 `src/symagent/analysis/aes_fault.py`：单比特故障注入第 10 轮 SubBytes 输入（第 9 轮 AddRoundKey 之后），默认每字节 5 次（共 80 个故障密文），恢复 16 字节末轮密钥并反向 AES-128 密钥编排得到主密钥；`verify_fault_attack` 独立复核 re-encryption/密钥编排/故障重放。约 0.02–0.03s 完成；**明确不是标准黑盒 AES 破解**。
- **契约与证据链**：第 11 类契约 `fault-key-recovery` 强制 `model_boundary` 说明故障模型并拦截“标准黑盒 AES 破解”越界声明；`pipeline.run_aes_fault_experiment` 写实验/runs/results/报告/证据/重放复现；CLI `aes-attack --mode fault --rounds 10 [--record]`、agent `aes_attack(mode="fault")`；`verify_portable_env.py` 增加 10 轮 DFA 冒烟检查。
- **实际库记录**：实验 #126 `aes-fault-analysis-20261217t105412`（10/10 轮，80 故障密文，recovered/verified，恢复主密钥 `390c8c7d7247342cd8100f2f6f770d65`、末轮密钥 `a7527ec805a3a746434d80dafa2632b9`）；重放实验 #127 的 `reproduction_check` 通过；专用契约 `fault-key-recovery` 检查 pass（0 error / 0 warning），证据 #108；`memory-sync` 已写入 2 条 fault-analysis 结果记忆。
- **文档**：`docs/aes-9-10-rounds.md` 汇总黑盒 9–10 轮成本、10 轮 wide-trail 下界、DFA 模型/实测/边界，以及条件线性、不可能多面体、相关密钥、DNN/white-box 等其他方向的评估与未采用原因。

### 3.1.7 2026-12-17 黑盒 10 轮方法组合攻关（负结果审计）

- **目标与结论**：按“使用平台尝试不同方法组合、发现真正意义上的黑盒 10 轮 AES 破解”的要求，新增 `analysis/aes_blackbox_campaign.py` 与 `analysis/aes_local_inversion.py`；在标准单密钥黑盒模型下枚举 8 类方法组合并运行本地探针，**未找到任何实用黑盒 10 轮 AES-128 密钥恢复，未恢复密钥**（`status=no_practical_blackbox_break`，`practical_blackbox_break=false`，`blackbox_key_recovered=false`）。标准黑盒 AES-128 仍未被实用破解。
- **方法组合**：Square/积分+partial sums/FFT（6 轮）、mixture differential（6 轮 AES-128）、boomerang（6 轮）、impossible polytopic（7 轮 AES-192/8 轮 AES-256）、DS-MITM+cross-ratio（7 轮 AES-128）、biclique（唯一 10/10 轮，原论文 `2^126.18`，Tao–Wu 2015 `2^126.01`/`2^72` 数据，全码本 biclique 类 `2^125.56`，均非实用）、局部反演 cycle finding（不构成完整密钥恢复）、代数/SAT（仅规划）。fault-model DFA、related-key、white-box/侧信道/神经实现、ASCII 分布 ciphertext-only 方法被显式排除，不计入黑盒结论。
- **本地探针（实验 #128，seed=42）**：10 轮积分平衡 0/16（`no_balance`）；10 轮 wide-trail CP-SAT `status=feasible`, `active_sboxes=55`, `verified=true`（5s 超时，未完成最优性证明；结构模型非密钥恢复）；局部反演 n=8/12/16/20/24 各 30 trials：n=8 时 2 次周期成功并恢复密钥，其余均准周期，n=12–24 各 0 次周期成功；全 128-bit 成本审计 ~`2^64` 次顺序黑盒 AES 调用、起点循环概率 ~`2^-63.67`、1024 候选周期约 `2^74` 次调用，`fast powering` 仍为 `2^k` 次叶子调用。
- **契约与证据**：第 12 类契约 `blackbox-campaign` 强制 `model_boundary` 与负结果标记，拦截“本实验完成黑盒 AES 破解/密钥恢复”等越界文本；实际库实验 **#128** `aes-blackbox-campaign-20261217t111721`（completed/verified）、重放 **#129**、`reproduction_check` 通过、`contract-check 128` 最终 **pass**（0 error / 0 warning，证据 #113）；`memory-sync` 后 129 条 active memory。
- **KB 更新**：`kb/literature/aes-high-round.yaml` 新增 `tao2015biclique`（含基准记录：10/10 轮，`2^126.01` 时间/`2^72` 数据，memory 未从摘要提取故为 null）与 `sule2026localinversion`（仅文献记录，不登记为已验证攻击）；`docs/aes-blackbox-10-round-campaign.md` 记录完整审计与边界；`docs/aes-9-10-rounds.md`、`docs/aes-cryptanalysis.md`、`docs/algorithm-coverage.md`、`kb/skills/aes-cryptanalysis/SKILL.md` 已同步。
- **测试**：新增 `tests/test_aes_blackbox_campaign.py`、`tests/test_aes_local_inversion.py`；`tests/test_platform_audit.py` 攻击一致性检查更新为 213 条；全量 pytest、`symagent validate`、`scripts/verify_portable_env.py` 待最终复跑确认后随提交推送。

### 3.1.8 2026-12-17 跨密码方法迁移与杂糅算法实验（负结果）

- **目标**：回应用户“尝试不同方法、不局限于已有结果、迁移其他密码破解方法、构思杂糅算法完成 10 轮破解”的要求。新增 `analysis/aes_method_transfer.py`，在标准单密钥黑盒 AES-128 模型下实际运行 5 类跨密码方法迁移探针和 6 种杂糅算法设想；结论仍为负结果（`status=no_practical_blackbox_break`，`practical_blackbox_break=false`，`blackbox_key_recovered=false`，未恢复密钥）。
- **Cube/高阶差分（流密码迁移）**：3 轮 Square 对照（8-bit 活跃字节 cube，`final_mixcolumns=True`）输出异或全零 16/16；10 轮随机 4 个 8-bit + 1 个 12-bit cube 全部 `zero_output_bytes=0/16`，无全零 superpoly，不构成区分器/密钥恢复。
- **Yoyo game（Skipjack/Feistel/通用 SPN 迁移）**：在 final MixColumns 的 AES 变体上 4 轮精确 yoyo 性质 12/12 次零列模式匹配；5 轮 1/12、10 轮 1/12（偶然匹配，`all_match=false`）。只到 4 轮，不能到 10 轮。
- **Subspace trail / invariant subspace**：验证 `D0={0,5,10,15} → C0={0,1,2,3} → M0=MC(ID0)` 的 1 轮/2 轮仿射含入（64 次采样全通过）；从 32-bit 子空间 M0 再走 1 轮，64 个差分向量生成秩 64（>32），`extends_beyond_2_rounds=false`，轨迹塌缩。
- **Value-MITM 字节依赖**：轮密钥单字节依赖主密钥字节数 `[1,2,5,...]`；状态字节最小依赖数轮 1..10 为 `[6,16,16,...]`；第 2 轮后每个状态字节依赖全部 16 个主密钥字节，边界 1..9 的前向/后向可计算字节对均无 disjoint master-key 子集（0 对），value-MITM 分裂不存在。
- **限时 SAT/代数尝试**：朴素 S-box 表 CNF；1 轮 800 vars / 42,752 clauses，0.017s 编码 + 3.763s 求解 → sat（验证编码）；10 轮 10,016 vars / 442,496 clauses，0.246s 编码 + 8s 子进程限时 → timeout，未解出密钥。
- **杂糅设想**：dependency-MITM+积分、cube+yoyo、subspace+外层猜测、local inversion+cube/MITM、SAT+猜测确定、biclique+SAT/matching 六种均未形成实用 10 轮黑盒攻击；另评估 ePrint 2026/2959 的 guess-and-determine rebound/free-start collision 依赖哈希 free-start 自由度，不能直接迁移到单密钥 KPA。
- **第二阶段增强（实验 #132/#133）**：structured 16-bit 与 20-bit cube 共 13 个 10 轮 cube 全部 `zero_output_bytes=0/16`；从 S-box 直接计算 DDT=4 / 非零 LAT=32，wide-trail 活跃 S 盒下界 25/30/55 对应 4/6/10 轮单 trail 差分与线性数据界均为 2^150/2^180/2^330（远高于 2^128）；SAT 部分密钥缩放 n=8（已知 120 位）0.008s sat，n=16（已知 112 位）8.026s timeout。
- **第三阶段：6–10 轮扩展审计（实验 #136/#137）**：验证 6→5 轮末轮剥离等价；若真实 16 字节 K6 已知，5 轮攻击可从 6 轮 oracle 恢复主密钥（已知真实 K6 的 0.13s 演示），但无 K6 时需猜全部 128 bit（单字节翻转影响 inner 状态 16/16），朴素扩展至少 2^128 密钥猜测，不是实用 6 轮攻击；wide-trail 单 trail boomerang/retracing 数据界 6–10 轮为 2^162–2^312（粗界，高于 2^128）。`contract-check 136 --record` pass（证据 #129）。
- **第四阶段：结构区分器与 key-schedule 桥接搜索（实验 #138/#139）**：新增 `analysis/aes_structure_search.py`：验证 4 轮 impossible differential 结构（单活跃字节→第 1 轮后一列 4 字节→第 2 轮后全 16 字节活跃；4 轮随机对 `zero_diagonal_hits=0`）；对全部 11 个轮密钥 1408 bit 做 GF(2) 线性/仿射秩扫描：linear_rank=448、affine_rank=449、960 个线性关系，正好对应 `128 master + 10×32 SubWord temp` 的已知 key-schedule 字 XOR 结构，`extra_hidden_linear_bridge_found=false`，无额外隐藏线性/仿射桥接。`contract-check 138 --record` pass（证据 #133）。
- **第五阶段：非线性代数结构 / S-box 二次关系审计（实验 #140/#141）**：新增 `analysis/aes_algebraic_structure.py`：AES S-box 坐标代数次数均为 7；线性关系 0；二次单项式 137、秩 98、二次关系 39。10 轮 key-schedule+cipher 共 200 个 S-box → 7800 个二次方程；保守 1600-bit 变量 degree≤2 线性化单项式约 1,282,401，方程/单项式比约 0.006，XL/线性化远未 overdefined；key schedule 单独 1560 个二次方程/448-bit 线性基但仍允许 2^128 密钥。`contract-check 140 --record` pass（证据 #137）。
- **第六阶段：key-schedule 稀疏差分 activity 搜索（实验 #142/#143）**：`aes_structure_search.key_schedule_differential_probe` 用 CP-SAT 字节 activity 模型在 10 轮 AES-128 密钥编排中找到非零主密钥差分的最少活跃 SubWord S 盒 = **4**（10 轮共 40 个 SubWord S 盒；求解 status=optimal）。这解释了 key-schedule 差分/biclique 方向的结构稀疏性，但依赖密钥差分自由度（related-key/chosen-key/biclique 型分析），不是标准单密钥黑盒桥接或 10 轮密钥恢复。`contract-check 142 --record` pass（证据 #141）。
- **第七阶段：key-schedule DDT 可实现性与最优差分 trail（实验 #144/#145）**：`key_schedule_differential_exact_probe` 用精确 byte-XOR 位模型（不允许 XOR 抵消松弛）确认最少活跃 SubWord S 盒仍为 4；加入 AES S-box DDT 约束后找到 4 个活跃 S 盒全部 DDT 计数 4 的 trail，主密钥差分 `00a7241600a700160000001600000016`，活跃转移为第 1 轮 j=2 `0x16→0x24`、第 3 轮 j=0 `0xa7→0x3f`、第 4 轮 j=3 `0x3f→0x16`、第 7 轮 j=0 `0xa7→0x3f`；DDT 乘积 trail weight=2^-24（在 4 活跃下界与 AES 差分均匀度 4 下达到全局上界），并用具体 base key `ea26c4ffd62ef1f4e55d6eed8a07a986` 验证 `K`/`K⊕ΔK` 的全部 11 个轮密钥差分与 trail 完全一致。仅 related-key/chosen-key 结构性质，不是标准单密钥黑盒攻击或 10 轮破解。`contract-check 144 --record` pass（证据 #145）。
- **第八阶段：related-key cipher 差分延伸界（实验 #146/#147）**：新增 `related_key_cipher_differential_probe`，固定上述 trail 的轮密钥差分，对完整 10 轮 AES-128 cipher 差分传播做精确 byte-XOR 位级 activity 松弛（MixColumns 位项表经 `aes.xtime`/`aes.gf_mul(x,3)` 全 256 字节验证；初始状态差分自由；S-box 输出差分忽略 DDT 仅保留非零活跃性）。4s 限时 CP-SAT 实测：找到 66 活跃 cipher S 盒可行解，求解器对偶下界证明 **≥35 个活跃 cipher S 盒**；单 trail DP ≤ `2^-210`、数据 ≥ `2^210`（联合 key-schedule weight `2^-24` 为 ≤ `2^-234`），远高于 `2^128`。仅是 related-key 单 trail 差分负界，不排除 boomerang/clustering/其他密钥差分，更不是单密钥黑盒 10 轮密钥恢复。`contract-check 146 --record` pass（证据 #149）。
- **第九阶段：内部差分 / 旋转对称迁移与其他密码方法补充评估（实验 #148/#149）**：新增 `analysis/aes_internal_differential.py` 与 method-transfer 探针 `internal_differential`。AES 线性层只与列循环旋转 `colrot1/2/3` 交换（行旋转、转置、行列反转均不交换），因此存在周期 1（32-bit）与周期 2（64-bit）列对称子空间，且无密钥轮下与 SubBytes/线性层兼容；但 AES-128 key schedule 对 48 个周期 1/周期 2 对称主密钥采样显示轮密钥对称仅出现在 round 0（48/48），rounds 1–10 全为 0/48；标准随机密钥下 48 个对称明文经初始 AddRoundKey 后 0/48 对称，内部差分投影零值计数为 0、平均活跃字节 7.9792/8（随机基线 7.9688），立即满权重；对称主密钥弱密钥示例中 K0 对称但 K1 不对称，对称性最多维持第 1 轮函数变换后加 K1 前，加 K1 后破坏，10 轮后非对称。旋转密码分析方面：AES S-box 对字节内比特旋转 r=1..7 最多 2/256 匹配、无 exact symmetry，MixColumns 与所有 r=1..7 均不交换。transfer matrix 另外补充 bit-based division property/MILP integral（评估为代价高、结论与已有 3/4 轮积分/10 轮 cube 负结果一致）与 reflection cryptanalysis（AES 正反轮不相同，不适用）评估行。`contract-check 148 --record` pass（证据 #153）。
- **第十阶段：BCT boomerang 连通性、弱密钥对称轮密钥连续串与结构拼接（实验 #150/#151）**：新增 `analysis/aes_hybrid_splices.py` 与 method-transfer 探针 `hybrid_splices`。精确 BCT 结果：`bct_max=boomerang_uniformity=6`，非零对 `32385=255×127`，直方图 `{2:31620,4:255,6:510}`，最大 switch 概率 `6/256=2^-5.415` 相比 DDT `4/256=2^-6` 仅 1.5 倍；Z3 证明全部 8 个 4 连续周期 2 列对称轮密钥窗口 UNSAT，因此最长连续对称轮密钥数=3（零密钥 rounds `[0,1,2]`，密钥 `62636363...` rounds `[1,2,3]`），状态对称最多维持 2 个完整轮（零密钥周期 2 对称明文：initial/r1/r2 对称 true，r3/r10 false）；新增 4 项结构拼接评估（稀疏 key-schedule DDT+boomerang/BCT、弱密钥内部对称+内部差分、列对称子空间+单密钥差分、BCT-aware 5 轮 retracing 扩展）全部负结果。`contract-check 150 --record` pass（证据 #157）。
- **第十一阶段：related-key boomerang 分拆界（实验 #152/#153）**：`aes_structure_search.related_key_boomerang_split_probe` 固定上述 DDT key-schedule trail 的轮密钥差分，对 3+7、5+5、7+3 三个分拆分别求解上半/下半部分轮精确 byte-XOR activity 松弛；1s 限时 CP-SAT 得到对偶下界：3+7 = 11+25=36，5+5 = 21+17=38，7+3 = 28+7=35；按标准 boomerang `p^2 q^2` 与单盒 DP≤2^-6 得数据下界 `2^432 / 2^456 / 2^420`，最小 `2^420 >> 2^128`。仅 related-key boomerang 单特征负界，非单密钥黑盒 10 轮密钥恢复。`contract-check 152 --record` pass（证据 #161）。
- **第十二阶段：key-schedule 不动点 / slide 自相似审计与新增方法评估（实验 #154/#155）**：新增 `analysis/aes_self_similarity.py` 与 method-transfer 探针 `self_similarity`。求单轮 key-schedule 更新不动点 `F_r(K)=K`（即 `K_{r-1}=K_r`）：强制 `w0=w1=w2=0`，`w3=[0x52, InvSBox[Rcon_r], 0x52, 0x52]`；每个扩展轮 r=1..10 恰好 1 个固定轮密钥状态/1 个主密钥，共 10 个弱密钥，每个只有一对相邻相等轮密钥；10 个固定状态因 Rcon 不同互异，故无 3 连续相等轮密钥（最大连续相等轮密钥数=2）；弱密钥类 10/2^128（log2 占比 -124.678），钥匙编排非周期且末轮无 MixColumns，slide/自相似攻击不可迁移。transfer matrix 另增 mixture differential/exchange（覆盖 5–6 轮，无 10 轮路径）与 zero-correlation linear/differential-linear（wide-trail 10 轮线性数据界 2^330，无 10 轮路径）评估行。`contract-check 154 --record` pass（证据 #165）。
- **第十三阶段：AES S-box DLCT 差分-线性连通表审计（实验 #156/#157）**：新增 `analysis/aes_differential_linear.py` 与 method-transfer 探针 `differential_linear`，用 FWHT 精确计算全部 65025 个非零 (a,b) 对的 DLCT：`dlct_max_abs_nontrivial=dlct_uniformity_nontrivial=32`，归一化偏差 `2^-3`，直方图 `{8:21420,16:18870,24:13260,32:3315}`，非零/零对 `56865/8160`，示例最大对 `(a,b)=(0x01,0x07)` 带符号 `-32`；与 LAT 最大值 32 同阶，DDT 最大 4。DLCT 在 S-box 层紧（偏差 2^-3），未突破 AES wide-trail 10 轮线性/差分单 trail 数据界 2^330 及相关负界，属结构方法审计，不是 10 轮黑盒密钥恢复。`contract-check 156 --record` pass（证据 #169）。
- **第十四阶段：mixture differential / exchange 交换恒等式审计（实验 #158/#159）**：新增 `analysis/aes_mixture_exchange.py` 与 method-transfer 探针 `mixture_exchange`，实现对角/列/混合交换算子，验证 48 组随机密钥状态下的 exact 恒等式：Lemma 1（1 轮对角→列）48/48、Lemma 2（1 轮列→混合）48/48、Theorem 1（2 轮对角→混合）48/48、4 轮 full round exchange-difference relation（`ν(R^4(a)⊕R^4(b)) = ν(R^4(ρ_d(a,b))⊕R^4(ρ_d(b,a)))`）48/48；随机状态下非平凡零列事件概率约 `2^-32`，抽样 0 次（关系本身为精确恒等式）。公开 5 轮 exchange 攻击需额外 `2^-24..2^-32` 概率，6 轮仍为区分器；该族精确结构只到 4 轮，不是 10 轮黑盒密钥恢复。`contract-check 158 --record` pass（证据 #173）。
- **第十五阶段：S-box 代数免疫 / 低次零化子审计（实验 #160/#161）**：新增 `analysis/aes_algebraic_immunity.py` 与 method-transfer 探针 `algebraic_immunity`，对 AES S-box 8 个输出坐标及全部 255 个非零线性组合精确计算 algebraic immunity：8 个坐标 AI 均为 4，255 个线性组合直方图 `{4:255}`，`min=max=4`，不存在 degree≤3 零化子。结合二次关系/方程规模审计（39 个二次关系/盒、10 轮约 7800 二次方程 vs 度≤2 线性化约 128 万单项式），低次零化子代数攻击不构成实用 10 轮黑盒密钥恢复路径。`contract-check 160 --record` pass（证据 #177）。
- **第十六阶段：中国玄学/术数启发式对照审计（实验 #162/#163）**：按用户要求新增 `analysis/aes_divination_heuristics.py` 与 method-transfer 探针 `divination_heuristics`，实现 5 种确定性术数映射：梅花易数（数字起卦/变卦/互卦）、六爻纳甲（三枚铜钱六爻）、奇门遁甲（九宫飞泊/八门/九星简化）、干支五行（六十甲子）、先后天八卦/洛书数理。对 48 组随机真实 AES 密钥/明密文上下文测试 key-byte 候选排名（期望 127.5/256）、128-bit 候选密钥 Hamming 距离（期望 64/128）及术数选出的 16-bit 10 轮 cube（检查零和）。实测各方法平均排名 104.69–144.13（|z|≤2.14），Hamming 63.10–65.58（|z|≤1.94），5 个 10 轮 cube 均零输出字节 0、非零和；统计上与随机猜测一致，无加速。结论为文化/启发式负结果，不是 AES 破解或密钥恢复。`contract-check 162 --record` pass（证据 #181）。
- **第十七阶段：阴阳/太极/五行生克/洛书对宫/卦变启发式审计（实验 #164/#165）**：新增 `analysis/aes_yin_yang_heuristics.py` 与 method-transfer 探针 `yin_yang_heuristics`，实现 5 种阴阳对立类映射：阴阳互补、太极四象/Thue-Morse、五行生克（+1/+2 循环）、洛书九宫对宫（合十）、八卦错卦/综卦。48 组随机上下文测试：key-byte 排名均值 104.73–138.27（|z|≤2.13）、阴阳互补成对候选排名均值 114.35–135.23（|z|≤1.23）、Hamming 63.75–65.25/128（|z|≤1.53）、5 个 16-bit 10 轮 cube 均零输出字节 0；AES 结构对立审计：S-box 互补/位反转/半字节交换匹配 2/0/2/256，`S(x)⊕S(~x)` 127 个不同值最大频次 4；key-schedule 互补轮密钥匹配（除 K0）0；密文互补 Hamming 62.81/128（z=-1.45）。无互补/镜像对称或搜索加速。`contract-check 164 --record` pass（证据 #185）。
- **契约与库记录**：第 13 类契约 `method-transfer`（强制负结果边界，拦截 3/4/2 轮探针与 SAT 超时的越界外推）；实际库实验 **#130** `aes-method-transfer-20261217t114130`（completed/verified，第一阶段约 14.6s）、重放 **#131**，以及增强版实验 **#132** `aes-method-transfer-20261217t120351`（completed/verified，约 33s）、重放 **#133**；`reproduction_check` 通过，`contract-check 132 --record` **pass**（证据 #121）；`memory-sync` 后 133 条 active memory。文档：`docs/aes-method-transfer-lab.md`。

### 3.1.9 2026-12-17 5 轮 retracing boomerang / yoyo 全密钥恢复（公共基线复现）

- **进展**：新增 `analysis/aes_retracing_boomerang.py`，实现公开的 5/10 轮 AES-128 retracing boomerang / yoyo 全密钥恢复（Dunkelman–Keller–Ronen–Shamir, EUROCRYPT 2020 / J. Cryptol. 2024, ePrint 2019/1154）；ACC 模型，数据 `2^15`、时间 `2^16.5`、内存 `2^9`。平台从 4 轮 Square 基线推进到可运行的 5 轮全密钥恢复，但**不是 10 轮完整 AES 破解，也不比公开更强**。
- **实现**：专用快速 5 轮 AES（查表混合实现，约 21µs/block，与 `ciphers/aes.py` 5 轮参考模型交叉验证）；yoyo mixture swap（字节 0,7,10,13）+ friend pairs + DDT 行/MITM 方程恢复单个 inverse-shifted column 的 4 个初始密钥字节；对 5 轮 oracle 做 4 个列旋转覆盖全部 16 字节主密钥；独立 5 轮 re-encryption 复核。FIPS 测试密钥 `000102030405060708090a0b0c0d0e0f`，seed=42，实测 4 个列旋转约 11.7 秒恢复完整主密钥。
- **实际库记录**：实验 **#134** `aes-retracing-boomerang-20261217t123959`（completed/recovered/verified/key_matched，5/10 轮）、重放 **#135** `aes-retracing-boomerang-20261217t124015`，`reproduction_check` 通过；第 14 类契约 `reduced-round-key-recovery` 检查 **pass**（证据 #125）；基准对比 `within_benchmark`（公开 5 轮基准 2^15 ACC / 2^16.5 / 2^9）。
- **KB/文档**：新增 `kb/literature/aes-retracing.yaml`（`eprint-2019-1154`）与 `kb/benchmarks/aes-retracing.yaml`（5/10 轮 ACC 基准）；新增 `docs/aes-5-round-retracing-boomerang.md`；CLI `aes-attack --mode retracing --rounds 5`；agent `aes_attack(mode="retracing")`；便携体检新增 5 轮冒烟。
- **边界**：该攻击需要 adaptive chosen plaintext/ciphertext；不能写成完整 10 轮 AES 破解；6 轮以上公开 retracing/boomerang 复杂度升至 2^55–2^80+，不能外推到 10 轮。此前的黑盒 10 轮负结果审计和跨密码迁移实验保持不变。

### 3.2 参考算法实现

已实现并通过测试向量：

- **AES**（PyCryptodome 完整 128/192/256；纯 Python reduced-round AES-128 用于密码分析）
- **DES**（PyCryptodome）
- **SM4**（纯 Python）
- **SPECK**（纯 Python，全家族参数）
- **SIMON**（纯 Python，全家族参数）
- **PRESENT**（纯 Python）
- **GIFT-64**（纯 Python，28 轮）
- **TEA / XTEA**（纯 Python，ARX）
- **ChaCha20 / Salsa20**（PyCryptodome 流密码适配器，支持 nonce/counter）
- **Camellia**（`cryptography` 后端；RFC 3713 向量已验证）
- **LEA / HIGHT / TWINE / PRINCE / RECTANGLE / LED / CHAM / Piccolo**（纯 Python 实现；官方测试向量已验证）
- **LBlock / MIDORI / SKINNY / CRAFT / WARP / SPARX / CLEFIA / Alzette / Trivium / Grain-128 / ZUC / Ascon / Grain-128AEAD / Gimli / Xoodoo / PHOTON**（纯 Python 实现；官方或参考测试向量已验证）
- **Hash/XOF**：MD5、SHA-1、SHA-224/256、SHA-512/512-224/512-256、SM3、SHA3-256/384/512、Keccak-256、SHAKE128/256（hashlib/PyCryptodome）

`symagent verify` 当前 **117/117 全部通过**。

### 3.3 自动分析

- **PRESENT 差分特征搜索**：
  - `analysis/present_diff.py`：SAT + 加权偏 MaxSAT（PySAT/RC2）；
  - `analysis/present_cpsat.py`：OR-Tools CP-SAT 独立模型；
  - `analysis/present_milp.py`：OR-Tools SCIP/CBC 的 DDT 转移选择器 MILP；
  - 目标函数：最小活跃 S 盒 / 最小权重；
  - 输出逐轮差分路径；
  - **独立复核**：重算 DDT 概率、pLayer、轮边界。
  - 5 轮实测：CP-SAT 约 9s 求到 2^-20，SAT 在 30s 超时；两者 1–4 轮结果一致。
- **PRESENT 线性特征搜索**：`analysis/present_linear.py`
  - LAT + pLayer，OR-Tools CP-SAT；
  - 目标：最小化 `-log2 |相关性|`；
  - **独立复核**：重算 LAT 相关性绝对值与符号、pLayer、轮边界。
- **GIFT-64 差分特征搜索**：`analysis/gift_diff.py`
  - GIFT S 盒 DDT + PermBits 的 CP-SAT 模型；
  - 1–4 轮 optimal，5 轮约 46s，6 轮 60s 给可行解；
  - **独立复核**：重算 DDT 概率与 PermBits、轮边界。
- **GIFT-64 线性特征搜索**：`analysis/gift_linear.py`
  - LAT + PermBits 的 CP-SAT 模型；
  - 1–7 轮 optimal（5 轮 2^-7，7 轮 2^-13）；
  - **独立复核**：重算 LAT 相关性与符号、PermBits、轮边界。
- **同权重多 trail 枚举**：`present_hull.py` / `gift_hull.py` / `present_linear_hull.py` 的 `same_weight=True` 用 blocking clause 排除已找到的 S 盒转移组合；PRESENT 5 轮实验 #50 得到 20 trails，best 2^-20，lower 2^-19.0705，gap≈0.9295 bit。线性 #51 显示不同端点 gap≈0.18–0.49 bit；#54 用 3 个端点扫描取最大 gap，得到 sum_sq 2^-15.0856、gap≈0.9144 bit，比旧 0.323 bit 更强，但 novelty high/covered，不能写成新攻击。
- **SIMON 差分聚类**：`analysis/simon_hull.py`
  - 8 轮 fixed-endpoint distinct-weight 枚举；
  - best 2^-18，lower 2^-17.5405，gap≈0.4595 bit，4 条 trail，实验 #45；
  - novelty 风险 medium，需读 2025/2026 SIMON 文献后再判断。
- **SM4 差分特征搜索**：`analysis/sm4_diff.py`
  - 4 个 8-bit S 盒精确 DDT + 32-bit 线性层；
  - CP-SAT 最小化 DDT 权重；4 轮 weight=6（实验 #37）；
  - **独立复核**：重算 DDT 概率、L 层、`x4=x0^L(y)` 和轮边界。
- **SM4 差分聚类下界**：`analysis/sm4_hull.py`
  - 固定 5 轮最优特征的输入/输出差分，blocking 后枚举同端点 trail；
  - 当前实验 #57：只找到 1 条 trail，lower bound = 2^-12、gap=0；只能算单 trail 下界，不能写成完整 hull 概率。
- **SIMON 差分特征搜索**：`analysis/simon_diff.py`
  - 逐比特 CP-SAT；AND 门用 active-AND 权重；
  - 非活跃门强制 `dx' = dy ^ (dx <<< 2)`，活跃门输出位自由；
  - **独立复核**：重算 active-AND 数量、轮边界和非活跃门 XOR 关系；
  - 8 轮实测 weight=18（`2^-18`），实验 #31。
- **GIFT-64 差分聚类估计**：`analysis/gift_hull.py`
  - 固定输入/输出差分，枚举不同权重的 trail；
  - 给出 hull 概率下界与 best-trail gap；
  - 明确标注 distinct-weight 枚举，不是完整 hull。
- **GPU 差分采样**：`analysis/gpu_gift.py`
  - PyTorch 位切片，CUDA 批量加密；
  - 用于估计固定输入/输出差分的 full probability；
  - 3 轮 2^-7.07 对齐单 trail；4 轮 2^-11.39 略高于单 trail 2^-11.415；
  - `symagent sample --record` 写实验/报告/证据；`experiment-replay` 可按配置重放。
- **SPECK ARX 分析**：`analysis/arx.py`
  - 模加 XOR 差分概率的精确 carry DP；
  - SPECK 差分轨迹 stochastic beam search；
  - **独立复核**：重算每轮模加概率和轮边界。
- **Direct pilot 扩展**：新增 `differential-characteristic` 假设，PRESENT/GIFT/AES/SKINNY/SM4/SIMON/SPECK/RECTANGLE/TWINE/LED/MIDORI/LBLOCK 可直接跑差分/线性或 active-byte 基线；SM4 也加入 fallback 轮换，减少“没有 direct pilot 就空转”。
- **方法矩阵**：`analysis/registry.py`
- **外部后端注册表**：`analysis/backends.py`（检测 PySAT/OR-Tools/Z3/CLAASP/CryptoSMT/zeroPlusPlus 等）
- **跨后端比较入库**：`symagent compare --record` 把 SAT/CP-SAT/SMT/MILP 逐轮结果、用时、一致/失败模式写入 experiments/报告/证据；实验 #55/#56。

### 3.4 实验流水线

`research/pipeline.py`：

```text
create_experiment
  → 逐轮 search
  → verify_trail
  → 保存 round-R.json
  → 写 runs/results/events
  → 与基准比较
  → 生成 Markdown 报告
```

产物：

```text
data/symagent.sqlite3
data/artifacts/<slug>/round-R.json
data/reports/<slug>.md
data/evidence/<sha256>/...          # 报告/生成代码的不可变快照
```

证据链：

- `experiment_bundle` 记录配置哈希、报告 sha256、git commit、`git_dirty`、源码树 sha256、依赖版本；
- `symagent evidence-verify --all` 重算文件 sha256；
- `symagent experiment-replay <id>` 从 `config_json` 重跑并记录 `replay_of`；
- `symagent hull --record`、`symagent sample --record`、`plan-run` 都走同一条证据链；
- 新证据写入本地 HMAC 签名（`signature/key_id/signed_at`），密钥在 gitignored `data/evidence-signing.key`；`symagent evidence-sign --all` 可补签历史记录。

计划实测：

```text
plan #7 GIFT linear_hull proxy: approved + scaffold，父/子计划均 done（手工 wrapper，#10）
plan #8 SPECK linear model:      approved + scaffold，LLM 生成 2 次后父/子计划均 failed
  - 原因：verification 顶层缺少 ok；literature_sanity.ok=false
  - 平台按合同拒绝，没有把失败包装成 done
```

复现检查：

```text
#31 SIMON 8 轮:  ok=true（trail mask 可不同）
#37 SM4 4 轮:    ok=true（指标/trail 一致）
#25 GIFT hull:   ok=true（trail mask 可不同）
#10 PRESENT 10:  ok=true（输入差分可不同）
```

默认只要求指标一致；`--strict` 才要求输入/输出 trail 完全相同。

新颖性风险：

```text
SM4 4 轮 differential: high（命中 2025 ePrint SM4 差分区分器）
SIMON 8 轮 differential: high（命中 2026 SIMON-like 差分-线性）
SIMON 8 轮 differential-hull: medium（命中 2025 SIMON 改进差分/线性）
PRESENT 4 轮 linear-hull: medium（命中 2024 PRESENT 线性密钥恢复）
```

人工复核：

```text
#45 SIMON 8 轮 hull: covered
#37 SM4 4 轮: covered
#31 SIMON 8 轮 characteristic: covered
#22 PRESENT 4 轮 linear-hull: covered
```

LLM rubric 审稿：

```text
#49 SM4 5 轮: verdict=revise, soundness=3, reproducibility=3, novelty=1
结论：差分特征基线，非 hull/密钥恢复；不能写首次/新颖。
```

结论：当前候选只能写平台复现/基线/方法验证，不能写“新攻击/首次”。

### 3.4.1 LLM + KB Campaign

`campaign-start` 让 LLM 读 KB/最近实验，生成 2-4 个结构化步骤；`campaign-run --autonomous` 显式批准并执行 campaign 计划，自动做 novelty 扫描，再让 LLM reflection 决定继续/停止/新增诊断步骤。

实测：

```text
campaign SM4 clustering gap search
steps: #12 research 5-8 轮、#13 needs_model hull、#14 needs_model hull 扩展
#12 在 120s 预算内只完成 4/8 轮
平台标 partial，LLM 发现异常并自动提出诊断 #15
#15 手动/审批执行：5/5 轮完成，SM4 5 轮 2^-12
```

这说明 #12 的 failure 是预算截断，不是引擎 max_rounds 失效；`partial` 语义和 LLM reflection 都正确。

只读 Observer：

```text
symagent campaign-observe <slug>
```

实测建议：plan #13 的模型已手工落地为 `analysis/sm4_hull.py`，实验 #57 记录 5 轮单 trail 下界 2^-12；下一步扩展同端点枚举/端点扫描，若仍只有 1 条 trail，应把 #13 标 partial，不能冒充完整 hull。Observer 只写 `campaign_observation` 证据，不执行计划。

Best-of-N：`campaign-branch` 生成多个候选分支；失败自动尝试下一分支，成功则同组其他分支标 `superseded`，并写 `branch_selection` 证据。`campaign-tree` 显示初始步骤、reflection 派生、分支与 scaffold 子计划的树结构及最佳叶子；尚未实现自动 beam search。

边界：llm 计划仍默认 proposed；`--autonomous` 需要显式开启；partial 不能写成 done。

### 3.5 交互层

- **CLI**：`symagent`（见第 5 节）
- **Web**：Flask 面板 `/`、`/ciphers`、`/standards`、`/literature`、`/coverage`、`/research`、`/candidates`、`/eval`、`/games`、`/agent-sessions`、`/scorecard`、`/db-audit`、`/validation`、`/benchmarks`、`/experiments`、`/plans`、`/evidence`、`/evidence/<id>`、`/usage`、`/tasks`、`/search`、`/plan`
- **FTS5 检索**：`search_docs` 虚表，trigram + LIKE 回退
- **Datasette**：`symagent datasette`，SQL 探索/facets/CSV
- **MCP**：`symagent mcp`，供 OpenCode/Codex 调用
- **智能体**：`symagent agent`；在线已接 DeepSeek（`provider: deepseek`, `deepseek-chat`），离线模式保留
- **LLM 检查**：`symagent llm` / `symagent llm --test`；密钥在 gitignored `.env`

### 3.6 LLM 研究核心（本轮新增）

| 模块 | 文件 | 命令 | 作用 |
| --- | --- | --- | --- |
| 知识图谱 | `graph.py` | `symagent graph` / `gaps` | 节点/边/provenance；缺口雷达 |
| 研究上下文包 | `research/context.py` | `symagent context` | 预算受限知识包；agent/campaign 自动加载 |
| 研究记忆 | `memory.py` | `symagent memory` / `memory-sync` | 从实验/计划/reflection 提炼 result/lesson/decision |
| 声明契约 | `contracts.py` | `symagent contract-check` | 复核/证据/基准/novelty/复现/越界文本检查 |
| 文献抽取 | `kb_extract.py` | `symagent kb-extract` / `kb-candidates` | 摘要→攻击记录候选→人工核验；promote 仍 verified=false |
| 中英检索 | `kb/terms.yaml` + `kb.search` | `symagent find "差分"` | 术语别名扩展，中文查询召回英文文献 |
| 评分卡 | `scorecard.py` | `symagent scorecard` | KB/证据/广度/LLM 核心四维就绪度 |
| Agent 会话 | `agent/sessions.py` + `agent_sessions` | `symagent agent-sessions/agent-show/--session` | 完整消息、token/tool 统计、Web 审计、可恢复 |
| Agent 评测 | `evals.py` | `symagent agent-eval` | 8 项离线 + 4 个 live + 1 个 blind 游戏任务；内存 DB 隔离 |
| Agent 消融 | `ablation.py` | `symagent agent-ablation` | baseline/dump/pack/pack_memory/pack_memory_contract 五模式；pilot 5/5 |
| 安全游戏 | `game.py` + `game_controller.py` + `docker/` | `symagent game-start/query/submit/...` | differential/TKR/IND-CPA；GIFT/PRESENT/SPECK；独立 controller，key 不落 DB；Docker 实测 |

关键集成：

- `agent` system prompt 要求先 `get_research_context` + `get_research_memory`，下结论前 `check_claim_contract`；
- `campaign.start` 的 context 加入 `knowledge_pack` 与 `research_memory`；
- `campaign.run_step` 每个有实验的步骤自动 `contract-check --record`，契约结果进入 reflection；
- `campaign` 结束把 reflection 写成 `decision` 记忆；
- Web 新增 `/research` 页面（知识包 + 缺口 + 图谱邻域 + 记忆 + 契约）；
- MCP 自动暴露新工具（`get_research_context` / `get_knowledge_graph` / `get_research_memory` / `check_claim_contract` / `extract_kb_record`）。

详见：`docs/llm-research-core.md`、`docs/knowledge-graph.md`、`docs/research-context.md`、`docs/research-memory.md`、`docs/claim-contracts.md`、`docs/kb-extraction.md`。

## 4. 目录地图

```text
symagent/
├─ configs/
│  ├─ platform.yaml              # LLM/求解器/Web 配置
│  ├─ providers.yaml             # DeepSeek/OpenAI/... provider 模板
│  └─ datasette-metadata.json    # Datasette 表说明/facets
├─ kb/
│  ├─ ciphers/                   # 43 个算法 YAML
│  ├─ standards/standards.yaml   # 44 条标准/规范
│  ├─ literature/
│  │  ├─ index.yaml              # A–K 种子文献
│  │  ├─ attack-sources.yaml     # 攻击论文来源
│  │  ├─ curated-2026.yaml       # 2026 新文献（含 LLM 自动分析）
│  │  ├─ user.yaml               # 用户手动添加（首次添加时创建）
│  │  ├─ inbox.yaml              # ePrint 自动采集草稿
│  │  └─ github.yaml             # GitHub 仓库候选
│  ├─ benchmarks/collected.yaml  # 152 条攻击记录 + promoted.yaml（5 条提升）
│  ├─ benchmarks/candidates.yaml # 待人工核验的抽取候选（不参与 ingest attacks）
│  ├─ code/templates.yaml        # 42 个代码/工具模板
│  ├─ terms.yaml                 # 中英术语/方法别名（检索扩展）
│  └─ tasks.yaml                 # 122 项任务
├─ src/symagent/
│  ├─ ciphers/                   # AES/DES/SM4/SPECK/SIMON/PRESENT/TEA/XTEA/Hash
│  ├─ literature.py              # 用户加论文 + ePrint/GitHub 自动更新
│  ├─ analysis/                  # present_diff, cpsat, milp, linear, arx
│  ├─ research/                  # pipeline, report, context（知识包）
│  ├─ agent/                     # llm, tools, loop
│  ├─ graph.py                   # 知识图谱 + 缺口雷达
│  ├─ memory.py                  # 研究记忆
│  ├─ contracts.py               # 声明契约/证据门
│  ├─ kb_extract.py              # 文献结构化抽取候选
│  ├─ scorecard.py               # 研究就绪度评分卡
│  ├─ game.py / game_controller.py  # 安全游戏 client + 独立 controller
│  ├─ ablation.py                # 上下文/记忆/契约消融
│  ├─ web/                       # app, templates（/research,/candidates,/eval,/games）, static
│  ├─ db.py / kb.py / cli.py     # 数据/知识库/CLI
│  └─ mcp_server.py              # MCP stdio server
├─ data/
│  ├─ symagent.sqlite3           # 实验库
│  ├─ artifacts/                 # 逐轮路径 JSON
│  ├─ reports/                   # Markdown 报告
│  ├─ external/                  # CryptArena 原始 JSON、论文文本
│  ├─ sbox_properties.json       # S 盒 DDT/LAT
│  └─ exports/                   # CSV 导出
├─ scripts/                      # init/demo/verify/采集/报告/update_kb.ps1
├─ tests/                        # pytest
└─ docs/                         # 架构/计划/报告/标准/交接
```

关键文档：

| 文档 | 用途 |
| --- | --- |
| `docs/architecture.md` | 分层架构、数据库模型 |
| `docs/llm-research-core.md` | 本轮 LLM 研究核心：图谱/知识包/记忆/契约/抽取 + 论文实验设计 |
| `docs/knowledge-graph.md` | 图谱节点/边/命令/缺口分数/局限 |
| `docs/research-context.md` | 预算受限知识包：section、截断、API、消融建议 |
| `docs/research-memory.md` | 研究记忆：schema、提炼规则、检索、生命周期 |
| `docs/claim-contracts.md` | 声明契约：类型、检查项、否定扫描、实测 |
| `docs/kb-extraction.md` | 文献抽取：候选 schema、校验、人工核验流程 |
| `docs/literature-auto.md` | 文献自动更新：缺口查询、A–K 分类、auto.yaml、计划任务 |
| `docs/algorithm-coverage.md` | 21 个可分析算法、division/impossible/ARX/hash 边界与复现命令 |
| `docs/scorecard.md` | 研究就绪度评分卡（`symagent scorecard` 生成） |
| `docs/agent-sessions.md` | Agent 会话持久化：schema、恢复、Web、边界 |
| `docs/agent-evaluation.md` | Agent 评测：离线/真实 LLM 任务、评分、实测发现与局限 |
| `docs/agent-eval-offline.md` | 8/8 离线评测报告（生成） |
| `docs/agent-eval-live.md` | 4/4 真实 LLM 评测报告（生成） |
| `docs/agent-eval-blind.md` | 1/1 blind 游戏接口评测报告（生成） |
| `docs/agent-eval-all.md` | 13/13 综合评测报告（生成） |
| `docs/game-controller-docker.md` | Docker / token / 盲测边界 |
| `docs/agent-ablation.md` | 五模式消融：任务、指标、pilot 结果、边界 |
| `docs/agent-ablation-pilot.md` | 单任务消融 pilot（生成） |
| `docs/agent-ablation-matrix.md` | 10 任务 × 5 模式矩阵（生成，1 次/模式） |
| `docs/agent-ablation-repeat3.md` | 3 任务 × 5 模式 × 3 次重复（生成） |
| `docs/agent-ablation-full3.md` | 10 任务 × 5 模式 × 3 次完整矩阵（生成） |
| `docs/differential-game.md` | 安全游戏：differential/TKR/IND-CPA、controller、命令、实测、边界 |
| `docs/research-gaps.md` | 缺口雷达（`symagent gaps` 生成） |
| `docs/knowledge-graph-snapshot.md` | 图谱统计快照（`symagent graph --out` 生成） |
| `docs/plan-coverage.md` | 老师 PDF 任务逐项覆盖对照 |
| `docs/benchmark-report.md` | 攻击记录汇总（collected + promoted，当前 181 条） |
| `docs/verification-log.md` | 30+ 条重点攻击核验日志 |
| `docs/standards.md` | 44 条标准/规范说明 |
| `docs/sbox-report.md` | 28 个 S 盒逆表/DDT/LAT/DU/非线性度/代数次数 |
| `docs/test-vectors.md` | 123 组测试向量 |
| `docs/engine-comparison.md` | SAT vs CP-SAT vs SMT vs MILP 交叉验证与性能对比 |
| `docs/tool-integration.md` | 外部代码/工具接入清单与状态（mpt/XoodooSat/CLAASP 等） |
| `docs/thesis-experiment-warp-mpt.md` | 论文第 6 章素材：WARP × mpt 交叉验证与证据边界 |
| `docs/linear-search.md` | PRESENT 线性特征搜索方法/结果 |
| `docs/kb-update.md` | 手动加论文、官方 API 自动更新、历史回填、定时任务 |
| `docs/kb-coverage.md` | `symagent coverage` 生成的年度/方向覆盖与近年缺口报告 |
| `docs/db-audit.md` | `symagent db-audit` 生成的数据库完整性/重复/FTS/索引审计 |
| `docs/kb-report.md` | `symagent kb-report` 生成的字段完整性/按算法维护视图 |
| `docs/component-check.md` | `symagent component-check` 生成的组件结构/DDT/LAT 检查报告 |
| `docs/teacher-kb-coverage.md` | 老师 PDF 四大子库/任务模块逐项覆盖与剩余缺口 |
| `docs/sha3-verification.md` | SHA-3 记录摘要级/全文核验状态与 403 获取记录 |
| `docs/validation.md` | `symagent doctor` 生成的 validate 分组与测试向量覆盖报告 |
| `docs/frontier.md` | `symagent frontier` 生成的最新方向文献雷达 |
| `docs/frontier-notes.md` | 对 2026 前沿的解读、重复风险与差异化建议 |
| `docs/exploration-plan.md` | 跨方向迁移假设、KB 空白、在线风险与 pilot 结果 |
| `docs/autonomy-log.md` | `symagent loop` 的持久化假设状态/结果日志 |
| `docs/autonomy-worker.md` | 连续工作：手动 `loop --hybrid` / `agent --autonomous`；5h 自动任务已停 |
| `docs/llm-provider.md` | DeepSeek 接入、密钥存放、切换模型公司 |
| `docs/plans-evidence.md` | 研究计划、结构化 spec、证据链与哈希 |
| `docs/gift-analysis.md` | GIFT-64 差分/线性结果、复核与写作边界 |
| `docs/simon-analysis.md` | SIMON active-AND 差分特征 CP-SAT、复核与边界 |
| `docs/sm4-analysis.md` | SM4 DDT+线性层差分特征 CP-SAT、复核与边界 |
| `docs/clustering.md` | PRESENT/GIFT 差分 trail 聚类下界与 gap |
| `docs/gpu.md` | GPU 适用边界、GIFT 差分采样与实测结果 |
| `docs/experiments-summary.md` | 由数据库生成的实验最佳结果汇总 |
| `docs/novelty.md` | 多源重复风险扫描、风险标签与人工核对清单 |
| `docs/campaigns.md` | LLM+KB campaign、reflection、partial 语义与自主执行边界 |
| `docs/review.md` | rubric LLM 审稿、五项评分与审稿证据 |
| `docs/related-work-2026.md` | CLAASP/CryptoSMT/CASCADA/OCP、AI Scientist/Agent Laboratory/PaperBench 等借鉴报告 |
| `docs/results-summary.md` | 可写成果、不可声称结论、论文题目建议 |
| `docs/related-platforms.md` | 同方向平台/成果对比 |
| `docs/integrations.md` | Datasette/Zotero/arxiv/CLAASP 接入 |
| `docs/thesis-outline.md` | 论文提纲（有结果/无结果两套） |

## 5. 常用命令

```powershell
cd D:\毕设相关\symagent
chcp 65001
.\scripts\dev.ps1 status          # 交接巡检
.\scripts\dev.ps1 graph --focus cipher:sm4 --depth 2   # 知识图谱邻域
.\scripts\dev.ps1 graph --out docs\knowledge-graph-snapshot.md
.\scripts\dev.ps1 gaps --out docs\research-gaps.md
.\scripts\dev.ps1 context --cipher sm4 --method differential
.\scripts\dev.ps1 memory-sync
.\scripts\dev.ps1 memory --cipher sm4
.\scripts\dev.ps1 contract-check 49
.\scripts\dev.ps1 kb-extract --paper eprint-2026-1563 --engine heuristic --apply
.\scripts\dev.ps1 kb-candidates
.\scripts\dev.ps1 scorecard --out docs\scorecard.md
.\scripts\dev.ps1 agent-sessions
.\scripts\dev.ps1 agent-show <id>
.\scripts\dev.ps1 agent-compact <id> --max-chars 300000
.\scripts\dev.ps1 agent --session <id> --goal "继续..."
.\scripts\dev.ps1 agent-eval --suite offline
.\scripts\dev.ps1 agent-eval --suite live --limit 2
.\scripts\dev.ps1 agent-eval --suite blind
.\scripts\dev.ps1 agent-ablation --repeat 1 --out docs\agent-ablation-pilot.md
.\scripts\game_controller_docker.ps1 start   # 需要 Docker Desktop
.\scripts\dev.ps1 game-start --game differential --rounds 4 --threshold -16
.\scripts\dev.ps1 game-query <id> 0000000000000000
.\scripts\dev.ps1 game-submit <id> --input-diff ... --output-diff ... --samples 30000
.\scripts\dev.ps1 kb-candidates --promote <id> --reason "..."
.\scripts\dev.ps1 db-audit        # DB 完整性/重复/孤儿/FTS/索引审计
.\scripts\dev.ps1 db-backup       # 在线备份 SQLite
.\scripts\dev.ps1 doctor --verify --out docs\validation.md  # DB + validate + 实跑测试向量
.\scripts\dev.ps1 init            # 初始化 DB + 导入 KB
.\scripts\dev.ps1 verify          # 123 组测试向量
.\scripts\dev.ps1 demo            # 导入 + 校验 + PRESENT 实验
.\scripts\dev.ps1 web             # Flask 面板 :8000
.\scripts\dev.ps1 datasette       # SQL 探索 :8001
.\scripts\dev.ps1 mcp             # MCP stdio server
.\scripts\dev.ps1 arx --variant SPECK32/64 --rounds 5 --beam 20 --candidates 80
.\scripts\dev.ps1 paper-add --title "论文标题" --authors "作者" --year 2026 --url "https://..." --ingest
.\scripts\dev.ps1 paper-enrich --limit 20 --apply --ingest
.\scripts\dev.ps1 inbox
.\scripts\dev.ps1 paper-promote --slug eprint-2026-1234 --category "1.1" --subcategory "A" --ingest
.\scripts\dev.ps1 paper-remove --slug arxiv-2402-15779 --ingest
.\scripts\dev.ps1 ingest --prune
.\scripts\dev.ps1 update --limit 10 --ingest
.\scripts\dev.ps1 update --source all --query "GIFT differential cryptanalysis" --dry-run
.\scripts\dev.ps1 literature-auto --plan
.\scripts\dev.ps1 literature-auto --sources crossref,arxiv,openalex --out docs\literature-auto-report.md
.\scripts\dev.ps1 integral-eval --cipher present --rounds 7 --active-bits 0-15 --keys 2
.\scripts\dev.ps1 division-search --cipher present --rounds 6 --active-bits 0-15 --bits 0-7
.\scripts\dev.ps1 impossible-check --cipher present --rounds 3 --search-single-bit
.\scripts\dev.ps1 hash-diff --algorithm md5 --message 00 --diff 00 --samples 100
.\scripts\dev.ps1 hash-modify --block <128 hex> --step 0 --target-b 12345678
.\scripts\dev.ps1 key-recovery-plan --cipher present --rounds 4 --recovery-rounds 1 --key-bits 80
.\scripts\dev.ps1 boomerang-search --cipher present --upper-rounds 3 --lower-rounds 3
.\scripts\dev.ps1 dl-search --cipher present --differential-rounds 2 --linear-rounds 2
.\scripts\install_literature_task.ps1   # 注册每日 03:30 自动更新
.\scripts\dev.ps1 literature-backfill --start-year 2024 --end-year 2026 --prune --ingest
.\scripts\dev.ps1 coverage --out docs/kb-coverage.md
.\scripts\dev.ps1 frontier --since 2025-01-01 --limit 5
.\scripts\dev.ps1 explore --live --limit 12 --run-pilot 1
.\scripts\dev.ps1 loop --limit 20 --run-pilots 1 --hybrid
.\scripts\dev.ps1 loop --limit 5 --run-pilots 0 --no-fallback --run-approved 1
.\scripts\dev.ps1 campaign-start --title "SM4 gap" --goal "寻找未覆盖的 clustering 结构" --steps 3
.\scripts\dev.ps1 campaign-list
.\scripts\dev.ps1 campaign-run <slug> --autonomous --steps 1 --timeout 120
.\scripts\dev.ps1 campaign-observe <slug>
.\scripts\dev.ps1 campaign-branch <slug> --branches 2 --parent 12
.\scripts\dev.ps1 campaign-tree <slug>
.\scripts\dev.ps1 capabilities
.\scripts\dev.ps1 platform-gaps --out docs\platform-gaps.md
.\scripts\dev.ps1 attack-cost --attack <id>
.\scripts\dev.ps1 attack-cost --cipher present --probability-log2 -62 --key-bits 80 --block-bits 64 --guessed-key-bits 4 --distinguisher-rounds 14
# 手动 worker 可选；默认不后台跑
.\scripts\autonomy_worker.ps1 -Hours 5 -IntervalMinutes 30 -Literature
.\scripts\dev.ps1 llm
.\scripts\dev.ps1 llm --test
.\scripts\dev.ps1 usage
.\scripts\dev.ps1 agent --autonomous --max-tool-rounds 10 --max-tokens 20000 --max-seconds 1800
.\scripts\dev.ps1 plans
.\scripts\dev.ps1 plan-add --title "GIFT 3-round" --spec-file workspace\plan.json
.\scripts\dev.ps1 plan-approve 3
.\scripts\dev.ps1 plan-scaffold 3
.\scripts\dev.ps1 plan-fill 3 --run --attempts 2 --max-seconds 600 --max-tokens 12000
.\scripts\dev.ps1 plan-run 4
.\scripts\dev.ps1 plan-run-approved --limit 5
.\scripts\dev.ps1 evidence --plan 4
.\scripts\dev.ps1 evidence-verify --all
.\scripts\dev.ps1 evidence-sign --all
.\scripts\dev.ps1 experiments-summary
.\scripts\dev.ps1 experiments-summary --out docs\experiments-summary.md
.\scripts\dev.ps1 experiments-repair --minutes 30
.\scripts\dev.ps1 experiment-replay 31
.\scripts\dev.ps1 experiment-reproduce 35
.\scripts\dev.ps1 novelty 37 --since 2022-01-01
.\scripts\dev.ps1 review 49
.\scripts\dev.ps1 evidence-export --out data\exports\evidence-manifest.json
.\scripts\dev.ps1 gpu
.\scripts\dev.ps1 sample --cipher gift --rounds 4 --input-diff 0000f60000000000 --output-diff 4400220010000000 --samples 1000000 --record
.\scripts\dev.ps1 research --cipher simon --max-rounds 8 --timeout 30 --engine cpsat
.\scripts\dev.ps1 research --cipher sm4 --max-rounds 4 --timeout 60 --engine cpsat
.\scripts\update_kb.ps1 -Source github -Query "automatic cryptanalysis"
symagent search --cipher present --rounds 5 --engine cpsat --timeout 60
symagent search --cipher present --rounds 2 --engine milp --timeout 30
symagent compare --max-rounds 5 --timeout 30
symagent compare --max-rounds 3 --engines sat,cpsat,milp --timeout 30
symagent search --cipher present --rounds 3 --input-diff 0000000000090000 --output-diff 0000400400004004
symagent research --cipher present --max-rounds 5 --engine cpsat --timeout 60
.\scripts\dev.ps1 find "PRESENT linear"
.\scripts\dev.ps1 standards --algorithm SM4
.\scripts\dev.ps1 sbox
.\scripts\dev.ps1 benchmarks --cipher present
.\scripts\dev.ps1 validate
.\scripts\dev.ps1 kb-report --out docs\kb-report.md
.\scripts\dev.ps1 export --out data\exports\benchmarks.csv
```

文献采集：

```powershell
python scripts\search_eprint.py "SM4 linear" --limit 8 --require SM4 --append-draft kb\literature\inbox.yaml
.\scripts\dev.ps1 ingest
.\scripts\dev.ps1 inbox
```

## 6. 数据模型

### 知识表

- `papers`：文献/来源，category/subcategory 对应 A–K
- `standards`：标准号、机构、年份、状态、覆盖算法、scope、URL、verified
- `ciphers`、`cipher_variants`、`components`、`test_vectors`
- `attacks`：区分器/攻破轮数、Time/Data/Memory（log2）、模型、出处、verified
- `code_templates`：建模/文献/探索/智能体工具
- `tasks`：任务看板

### 实验表

- `experiments`：一次研究任务
- `runs`：逐轮运行
- `results`：结构化指标
- `events`：规划/执行/复核/异常日志

### 检索

- `search_docs`：FTS5（trigram）统一索引

### `verified` 语义

- **ciphers/test_vectors**：实现/向量确实通过校验；
- **attacks**：出处和指标已核对，**不代表平台复现了该攻击**；
- **standards**：标准号/标题/链接已核对；
- 不确定的一律 `verified: false`，并在 notes 说明。

## 7. 外部平台/后端

平台允许“用别人已有的平台”，不重复造轮子。`analysis/backends.py` 目前检测：

| 后端 | 状态 | 用途 |
| --- | --- | --- |
| PySAT | ✅ implemented | PRESENT SAT（`--engine sat`） |
| OR-Tools | ✅ implemented | PRESENT CP-SAT（`--engine cpsat`）；MILP 凸包待接 |
| Datasette | ✅ implemented | SQL 探索/CSV |
| Python | ✅ implemented | 运行时 |
| Z3 | ✅ implemented | PRESENT SMT（`--engine smt`）；bit-vector/ARX 待扩展 |
| MiniZinc | ⬜ planned | CP |
| CryptoSMT | 🟡 candidate | SAT/SMT 差分/线性 |
| CLAASP | 🟡 candidate | 自动生成 MILP/SAT/SMT/CP 模型 |
| zeroPlusPlus | 🟡 candidate | 积分/ID/ZC |
| Grain of Salt | 🟡 candidate | 流密码 SAT |
| YAARX | 🟡 candidate | ARX 差分 |
| Gurobi/SCIP/CryptoMiniSat/Kissat/CaDiCaL | 🟡 candidate | 求解器 |

查看：

```powershell
symagent backends
```

接入原则：

1. 外部工具只做“计算/检索”，结果回到 `runs/results/events`；
2. 平台仍做独立复核；
3. 记录版本/commit/命令/输出；
4. 注意许可证（CLAASP GPLv3；商业求解器单独授权）；
5. 重依赖（SageMath/CLAASP）用独立环境或 Docker。

自主探索：`symagent explore` 生成 Hash↔对称密码的迁移假设，并用 OpenAlex 做风险检查；`--run-pilot` 只跑目标结构上的 proxy pilot，不验证迁移假设本身。

文献自动更新（默认 `all`：ePrint + OpenAlex + Crossref + arXiv + GitHub；不接绕过人机验证的工具）：

```powershell
.\scripts\dev.ps1 update --source all --limit 10 --ingest
.\scripts\dev.ps1 update --source openalex,crossref,arxiv --query "PRESENT differential"
.\scripts\update_kb.ps1 -Source github -Query "automatic cryptanalysis"
```

详见 `docs/kb-update.md`。ePrint 遇到人机验证/限流不会中断，GitHub 搜索仍会继续。

已创建每周一 09:00（Asia/Shanghai）的 OpenCode 自动更新任务：`aut_255ca00d9001F95yxtFLUxLSKB`，运行 `update_kb.ps1 -Query "symmetric cryptanalysis" -Limit 5 -Source all`。

此前的两个 5h 自动任务已停止：`aut_259ddff0b001xBIeo9CybJK2Lu` 与 `aut_259e60717001lzBWTQ7f7TiAK4`。  
现在 `loop --hybrid` 与 `agent --autonomous` 作为手动命令使用，避免把“助手改进平台”误做成“平台自己跑 5h”。

同方向平台对比：

```text
docs/related-platforms.md
```

重点参考：

- **CryptanalysisBench**（NeurIPS 2026）：安全游戏评测 LLM 密码分析；
- **KryptoPilot**：知识增强 LLM 密码利用；
- **AlphaEvolve + ePrint 2025/2161**：LLM 进化式发现区分器；
- **CLAASP/CryptoSMT/zeroPlusPlus**：求解器/模型生成后端。

## 8. 已验证/已核验的内容

- **117/117 测试向量通过**：
  - 分组密码：AES、DES、SM4、SPECK、SIMON、PRESENT、GIFT-64、TEA、XTEA、TWINE、PRINCE、RECTANGLE、LED、CHAM、Piccolo、LBlock、MIDORI、SKINNY、CRAFT、WARP、SPARX、CLEFIA、Alzette；
  - 流密码/AEAD：ChaCha20、Salsa20、Trivium、Grain-128、ZUC、Ascon、Grain-128AEAD；
  - Hash/置换：MD5、SHA-1、SHA-224/256、SHA-512/224/256、SM3、SHA3-256/384/512、Keccak-256、SHAKE128/256、Gimli、Xoodoo、PHOTON。
- **S 盒**：9 个 S 盒的逆表/DDT/LAT/DU/非线性度/代数次数；
  - 修正 GIFT、RECTANGLE 的差分均匀性/线性偏差等 S 盒属性。
- **攻击记录**：181 条，128 条 `verified=true`；43/43 算法至少 1 条核验；含 4 条长消息 second-preimage；
  - 重点核验见 `docs/verification-log.md`。
- **标准**：44 条；GB/T 32907/32905/33133.1 已补官方链接。

## 9. 已知缺口 / 风险

### 数据

- 所有 43 个算法均已录入测试向量；个别档案中的附加变体（如 MIDORI-128、SKINNY-128/384）仍只有设计参数；
- MDS 矩阵/比特置换/轮常数表不完整；
- 攻击记录中只有 22 条有概率/相关值；积分平衡比特未填；
- 标准库中 ISO 具体页面、GB/T 38635、部分设计规范链接待补；
- 第二原像、CPA/KPA/CCA 细分不足；
- ePrint/GitHub/OpenAlex/Crossref/arXiv 自动采集可能遇到限流或 HTML/API 变化，入库前需人工复核；
- DBLP 当前返回 anti-bot 页面，未接入默认源；不绕过人机验证。

### 代码

- PRESENT 差分已有 SAT + CP-SAT + SMT 三后端完整闭环；SPECK 已有“精确模加差分概率 + beam search”基线，但还没有精确 SAT/MILP 最优搜索；
- ARX 精确 SAT/MILP、MILP 凸包、MiniZinc 模板未实现；
- 流密码/Hash 自动分析未实现；
- 密钥恢复自动化未实现；
- 智能体在线模式已用 DeepSeek 实测（`symagent llm --test`、`symagent agent`、`agent_sessions`）；
- 安全游戏已接 differential/scaled TKR/IND-CPA（本地 controller + Docker）；IND-CCA/forgery 与 AlphaEvolve 式 evolve 未实现。

### 质量

- `symagent validate` 当前 0 errors / 0 warnings；KS X 3246 与 eSTREAM Portfolio 已补核对说明；
- 部分攻击记录来自二级索引，`verified=false` 不能直接写论文结论；181 条中 128 条已核验；
- 知识图谱 120 个孤立文献节点（无攻击出处/标题/摘要算法名）；文献→算法边仍稀疏；
- 数据字段仍薄：probability_log2 74/172（概率类 74/74，已无算法级缺值）、access_model 50/172、balanced_bits 6/172、memory 41/172、data 91/172、papers abstract 140/276；组件、标准、平台实验与核验攻击覆盖面已补齐（0 个算法缺组件/标准/实验/能力/核验攻击）；
- 剩余 gap：形式化缺口雷达为空（0 个算法带 flag）；仍属数据质量边界的是 Xoodoo 只有 1 组测试向量、`access_model`/`balanced_bits` 稀疏、短消息/专用第二原像记录少；
- WARP 11/12 轮多出的 3 个位：2 个独立 64-key 集合 + 256 个伪随机密钥均复现，属于强经验证据；`scripts/warp_integral_proof.py` 的 SAT 证明尝试在 10/11 轮规模上超过 15 分钟/1GB，尚未拿到 `UNSAT`，因此仍不能写成“已证明”；
- XoodooSat：已在 WSL2 Ubuntu 中安装 `g++`/`make`/`cryptominisat`/`libm4ri-dev`/`python-sat` 并构建成功；`./xoodoo -a 0 -r 3 -w 20 -t 4 -m 0` 找到 weight 18/19 的 3 轮 trail core（实验 #108）；这是工具复现，不是新攻击；
- 新增 4 条 second-preimage 记录（MD5/SHA-1/SHA-256/SHA-512，长消息攻击）；
- 老师任务对照与剩余缺口见 `docs/teacher-kb-coverage.md`；S 盒逆表/DDT/LAT/代数次数已覆盖 28 个条目；
- 上下文包是词法检索 + 结构化查询，不是向量语义检索；
- 声明契约的文本扫描是否定感知的启发式，仍可能漏检/误检；
- 文献抽取：AES-128 4 轮条件线性密钥恢复已全文核对（ePrint 2026/1563）；SHA3-224/256 6 轮近碰撞、SHAKE256 4/5 轮碰撞仍为摘要级核验；ePrint PDF 返回 Cloudflare 403，全文状态见 `docs/sha3-verification.md`；10 条候选中 5 条提升、5 条标记 attacks 重复；
- 安全游戏已实现 differential / scaled TKR / IND-CPA（GIFT/PRESENT/SPECK）；IND-CCA/forgery 未实现，controller 仍是本地服务；
- 尚未实现 AlphaEvolve 式生成-评分-进化循环。

## 10. 建议的下一步（按优先级）

1. **论文实验章**：用 `docs/llm-research-core.md` 的 RQ1–RQ4/指标/消融，跑“无包 vs 全表 dump vs 包 vs 包+记忆+契约”的对比；agent-eval 作为工程评测，任务重复 3 次报告均值/方差；
2. **KB 数据补全**：算法级 gap 已清零；下一步重点补 `balanced_bits`（当前 6/172）、`access_model`（50/172）、data/memory 字段、论文摘要（140/276）和 Xoodoo 非零状态向量；
3. **文献抽取升级**：从摘要级升级到 PDF 全文分段；`kb-candidates --promote/--reject` 已可用，下一步加批量审核与去重；
4. **ARX 精确 SAT/MILP 模型**：在现有模加差分概率 + beam search 基线上做最优搜索；
5. **MILP 凸包 + OR-Tools**：在已有 CP-SAT 基础上补 MILP 凸包，做 PRESENT/AES 活跃 S 盒；
6. **CryptanalysisBench 安全游戏适配**：已做独立 controller + Docker/token + differential/scaled TKR/IND-CPA；下一步做 IND-CCA/forgery 与真正的盲测策略；
7. **AlphaEvolve 式生成-评分-进化循环**：生成候选区分器程序 → 平台评分 → 保留最优；
8. **多智能体角色分工**：literature scout / critic / writer，与现有 campaign/contract 结合；
9. **在线智能体长任务**：DeepSeek 已接通，下一步做工具调用长任务与失败恢复；
10. **测试向量维护**：当前 123 组全部通过（AES 已补到 4 组，含 AES-192/256 FIPS-197 C.2/C.3）；Xoodoo 仍只有 1 组全零状态向量，后续补非零状态向量到 2 组。

## 11. 接手检查清单

### 新增一个算法

1. `kb/ciphers/<slug>.yaml` 填参数/变体/组件/测试向量；
2. 如需实现：`src/symagent/ciphers/<slug>.py`，在 `ciphers/__init__.py` 注册；
3. `symagent ingest && symagent verify && symagent validate`；
4. 在 `kb/standards/standards.yaml` 补对应标准；
5. 在 `kb/benchmarks/collected.yaml`（或 build 脚本）补攻击记录。

### 新增一条攻击记录

1. 优先用 `scripts/build_benchmarks.py` 的 `SELECTIONS/EXTRA_MANUAL`；
2. 字段：cipher/variant/attack_type/model/rounds/time/data/memory/probability/source/year/verified/notes；
3. 有原文摘要/表格才 `verified: true`；
4. `symagent ingest && symagent bench` 检查。

### 新增一个外部后端

1. 在 `analysis/backends.py` 注册检测；
2. 在 `analysis/registry.py` 增加 `run_search` 分支；
3. 统一返回：rounds/status/active_sboxes/probability/trail/seconds/message；
4. 复核函数单独写；
5. 记录版本/命令/输出。

外部工具（mpt/XoodooSat/CLAASP 等）的登记、状态和 smoke test 约定见 `docs/tool-integration.md`；只有跑通最小示例并写入报告/证据后，才把状态从 `registered` 改为 `smoke-tested`。

### 不要破坏

- `data/symagent.sqlite3` 是实验记录，不要随意删除；
- YAML 是唯一事实源，改完必须 `ingest`；
- `verified` 不要为了“好看”改成 true；
- 报告是自动生成的，改模板要改 `research/report.py` / `build_benchmarks.py`。

## 12. Git 提交记录（最近）

```text
b4e5649 feat(analysis): quantify WARP mpt certification gap across cubes
9edb3a2 docs: record XoodooSat smoke test and prior-work check
cb7ab3a docs: record WARP prior-work commit
d5e95e0 data(kb): add WARP full-round and 33-round records
0a87e98 feat(analysis): add SAT proof attempt for WARP cube sums
111411e docs: refresh evidence count
9855b0f docs: record WARP-mpt chapter commit
e4ab3ac docs: add WARP-mpt experiment chapter and tool blockers
bf9ef6f data(kb): add WARP 21-round integral distinguisher record
d6a7946 feat(analysis): sweep WARP-mpt integral cross-checks
709371d feat(analysis): cross-check WARP integral properties against mpt
42b6ffd docs: refresh scorecard after mpt validation
588ec96 docs: record mpt validation commit
89dafbd docs: record mpt smoke test and 21-round WARP validation
813c002 data(kb): add 2022-2026 integral literature and tool templates
c8a173c docs: record gap-closure commit
fa93da3 data(kb): close probability and platform gaps
4f6281c data(kb): add second-preimage records and balanced-bit integral record
ef5ec80 docs: add six design-spec standards to standards report
4a6998c docs: record teacher coverage commit
474c5c2 feat(kb): add teacher coverage, S-box tables, templates, and attack metrics
e277ed2 feat(kb): add component checks, baseline experiments, and recent coverage
12e55e1 docs: update handover log
9d956a1 docs: record KB coverage commit
cc602c9 docs: log 15 new abstract-level verifications
7f08e94 data(kb): cover all ciphers with verified attacks and components
c7e3208 docs: refresh KB completeness report
3864b50 docs: record KB expansion commit
904a247 data(kb): expand verified coverage, add KB completeness report
be9fa7e docs: update handover commit log
3775362 docs(eval): record full 10-task x 3-repeat ablation
8f291df docs(web): add agent session API and validation snapshot
be2f160 feat(agent): compact long session traces
7d4d356 docs: record docker client integration
4d4c3b0 build(docker): verify controller image and document mirror build
9c93eb7 docs: record session/graph commit
0da7536 feat(agent): persist resumable sessions and link papers to ciphers
6b9b5b4 docs: record full-text/repeat3 commit
b84cacc data(kb): full-text verify AES record and add repeat-3 ablation
7ef1f22 docs: update handover commit log
1aa1954 docs: update README ablation summary
a9be512 docs: record container/blind/ablation commit
cb67437 feat(research): containerized game controller, blind eval, and 10-task ablation
0f8780d feat(research): add multi-game controller, ablation harness, and promote KB candidates
6a639ef feat(game): add GIFT-64 differential challenge and web page
110a865 feat(kb): mark extraction candidates already present in attacks
a75cdc0 docs: record web candidate/eval commit
2206153 feat(web): add candidate review and evaluation pages
e257131 docs: record KB extraction commit
a41fc3f data(kb): add SHA-3 extraction candidates and variant-aware dedupe
569e185 docs: record agent eval commit
15dbde6 feat(eval): add agent evaluation suite and candidate review workflow
58a7fdc docs: update handover commit log
69277bc fix(graph): escape mermaid labels
6bed80c docs: record LLM research core commit
5d6d312 feat(llm): add knowledge graph, research context, memory and claim contracts
8805c39 docs: record variant notes commit
69a3747 docs(kb): note implemented cipher variants
fda6395 feat(ciphers): complete all 42 reference implementations
8511157 data(kb): enrich paper URLs from Crossref
683ab26 feat(kb): add Crossref metadata enrichment overrides
7c1b98d feat(ciphers): add Piccolo reference implementation
867163c feat(ciphers): add TWINE PRINCE RECTANGLE LED CHAM
23069e0 feat(ciphers): add LEA and HIGHT reference implementations
dc9d636 feat(ciphers): add Camellia-192/256 official vectors
07ffea3 feat(ciphers): add Camellia reference implementation
7423e1e feat(health): run live vector verification in doctor
76469dc feat(health): add doctor report and validation page
21e9164 feat(ciphers): add ChaCha20/Salsa20 vectors and correct standards
f0e29cb feat(db): add audit, safe maintenance and paper aliases
8ae150a feat(analysis): add SM4 differential clustering bound
e0d6321 feat(campaign): add plan tree view and parent links
ffb9dcf feat(analysis): add Z3 SMT backend for PRESENT
239f97e feat(kb): add historical backfill and coverage gaps
227100b feat(campaign): add best-of-N branch plans
5bfa07e feat(compare): record cross-backend failure modes
af1d900 feat(analysis): extend endpoint scanning to differential hulls
947934a feat(analysis): scan multiple endpoints for linear hull clustering
b0bbbcf feat(campaign): auto-review experiment before reflection
3ac57ef feat(evidence): record seed and budget config summary
22168d6 feat(analysis): support same-weight linear-hull enumeration
4432d8f feat(analysis): add same-weight hull blocking and abstract context
5c88751 feat(agent): add campaign observer and capability matrix
9706a7b feat(review): add rubric-based LLM reviewer
c363d34 feat(campaign): budget plan runs and record diagnostic result
75127ab fix(plans): require approval for campaign plans
a3043d6 feat(agent): expose campaigns as tools and document partial runs
00fe9b8 feat(agent): add LLM+KB research campaigns and partial status
003ae92 fix(sm4): map fixed endpoints to little-endian bit order
e064859 feat(novelty): add manual review and SIMON hull scan
122bbf2 feat(novelty): add multi-source prior-art risk scans
3b70ad6 feat: add SM4 differential search, evidence signatures and direct pilots
45f489a docs: update handover after UI filters
6683c72 feat(web): filter plans by status
a1de100 feat(web): add evidence inventory page
22d9ed4 feat(web): expose experiment summary markdown
8412dad feat(report): generate experiment summary markdown
6a0b469 feat: add reproduction checks, evidence manifest and approved loop execution
5bf60c6 test: cover LLM fill loop and hardened prompt
4310a6d feat(web): show experiment overview and proxy plan badges
da9fabf feat(experiments): add summary, stale repair and filters
969860c fix: preserve exploration memory and tighten plan sandbox
72a2681 feat: add SIMON CP-SAT, evidence snapshots, replay and plan budgets
2ad5fc5 feat(llm): track token usage across agent, planner and fill
227dd98 feat(llm): add generation budget and safety guards
96dcab0 docs: update handover commit history
4c8df05 feat(plans): add LLM auto-fill and repair loop for scaffolds
3b37154 docs: update handover commit history
9fa6d23 feat(analysis): record GIFT hull experiments and update clustering docs
9de0bbd docs: update handover commit history
b7e52bf feat(analysis): record hull experiments with reports and evidence
9d190e8 docs: update handover commit history
c422dcf feat(plans): auto-create workspace-script child after scaffold
15ca9e3 docs: update handover commit history
f573ac0 feat(web): add evidence detail and experiment evidence table
aca0844 docs: update handover commit history
d962695 feat(analysis): add PRESENT linear clustering lower bound
76db4d4 docs: update handover commit history
f3ddbf4 feat(web): add plan approval, scaffold and run actions
44a8e41 docs: update handover commit history
f7b6c3e feat(plans): add workspace-script execution contract and evidence
99dc3cd docs: update handover commit history
443ae05 feat(plans): add approval, model scaffolds and richer evidence
acef4d4 docs: update handover commit history
1e20cde docs: switch autonomy to manual mode and document plans/evidence
bd8c5dc docs: update handover commit history
0647a02 feat(web): add plans and evidence views
0acafb8 docs: update handover commit history
99302da feat(research): add plans, evidence chain and terminal agent tools
c1ebd43 docs: update handover commit history
6061d2e feat(agent): expose autonomy tools and add LLM modeling mode
ce5189e docs: update handover commit history
78b614e feat(autonomy): add hybrid DeepSeek planning to the loop
ca4ea73 docs: update handover commit history
7ff670e feat(platform): add PRESENT hull, URCA template and provider config
fc9ce9f docs: update handover commit history
41fbe40 feat(llm): add DeepSeek provider, env-based keys and agent connectivity
51539e9 docs: update handover commit history
a091425 feat(autonomy): add persistent loop, 48h worker and GPU sampling
81c986e docs: update handover commit history
4595434 feat(analysis): add GIFT-64 differential trail clustering estimate
2125540 docs: update handover commit history
924ef57 docs: add GIFT-64 differential and linear analysis report
3b3f37c docs: update handover commit history
11901df feat(analysis): add GIFT-64 linear CP-SAT search
e18e703 docs: record GIFT 5-round experiment
0cfcb22 feat(analysis): add GIFT-64 CP-SAT differential search
175f9bc docs: update handover commit history
f66c1f6 feat(ciphers): add GIFT-64 reference implementation and vectors
e75b60b data(kb): add 2025-2026 hash cryptanalysis literature
2076cb1 feat(research): add cross-domain exploration hypotheses and proxy pilots
89a6813 docs: update handover commit history
8194794 docs: add extractable-results and novelty boundary summary
3ded4eb docs: update handover commit history
88ffc64 feat(research): add frontier radar and extend PRESENT CP-SAT benchmark
37dc9b4 feat(kb): add dry-run mode for literature updates
15839df docs: update handover commit history
c0a52e3 fix(kb): clean promoted paper notes
b1f1112 docs: update handover commit history
747cc52 data(kb): add SKINNY, SM4 and Ascon literature from official sources
8385c44 docs: update handover commit history
486f93b feat(kb): add ingest --prune and tighten arXiv relevance
8da4249 feat(kb): tighten relevance filtering and add paper removal workflow
7584988 feat(kb): add official literature APIs and crypto-domain filtering
6f2b98f docs: add weekly update automation to handover
706bf3e docs: record weekly literature update automation
1997f22 docs: update handover commit history
e6de299 feat(kb): add paper-promote workflow for reviewed drafts
3b6af10 docs: note automated literature review caveats
274ba9a docs: update handover for paper update workflow and TEA/XTEA
dcf4909 feat(kb): add paper self-service, auto-update, GitHub fallback and TEA/XTEA vectors
701d0b2 feat(analysis): add MILP transition-selector backend for PRESENT
edc60f2 feat(analysis): support fixed input/output differences in CP-SAT
8817ce1 feat(analysis): add PRESENT linear characteristic search
7ab4122 feat(analysis): add OR-Tools CP-SAT backend and engine cross-validation
fb42002 fix(research): make experiment pipeline and reports work for SPECK/ARX
6bb0ea4 feat(analysis): add ARX modular-addition DP and SPECK beam search
077be6e docs: add handover guide and external backend registry
652a77d feat: add SIMON implementation and related auto-research platform survey
2a34fea feat(kb): add hash/DES verification and 37 test vectors
```

## 13. 给接手的 AI 的上下文

如果你是接手的 AI/开发者，先做：

```powershell
cd D:\毕设相关\symagent
chcp 65001
.\scripts\dev.ps1 status
.\scripts\dev.ps1 validate
.\scripts\dev.ps1 verify
```

然后读：

1. `docs/plan-coverage.md`：老师要求 vs 现状；
2. `docs/architecture.md`：系统怎么分层；
3. `docs/related-platforms.md`：同方向已有平台；
4. `docs/handover.md`：本文件。

当前最安全、收益最高的任务是：

> **先跑 LLM 核心消融（无包/全表/包/包+记忆+契约），把结果写进论文实验章**；
> 同时按 `docs/research-gaps.md` 补 KB 的核验攻击/概率字段。
>
> 如果要做“平台亮点”，优先接 CryptanalysisBench 的安全游戏或 AlphaEvolve 式生成-评分循环。

不要先做大重构；平台骨架已经能跑，优先补数据和求解器覆盖。
