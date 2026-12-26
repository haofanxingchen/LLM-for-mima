# SymAgent 交接文档

> 更新时间：2026-12-24（2026-12 平台升级增量见下方“0. 最新增量”）
> 项目路径：`D:\毕设相关\symagent`
> 目的：让接手的人/AI 在 10 分钟内知道“做了什么、怎么跑、缺什么、下一步做什么”。

## 0. 最新增量（2026-12-24，参考 CipherLab 升级）

详细对照见 `docs/cipherlab-borrowings.md`，使用说明见 `docs/team.md`、`docs/living-memory.md`、`docs/async-compute.md`、`docs/library-and-distillation.md`。

| 新增模块/文件 | 作用 | 主要命令 | 测试 |
| --- | --- | --- | --- |
| `roles.py` + `kb/skills/*/SKILL.md`（7 套）+ `skills.py` | 8 个角色（lead/scout/theorist/experimenter/verifier/steward/critic/clean_room），工具白名单硬拦截 + isolation 过滤 + 技能包 | `symagent roles` / `skills` / `skill-show <name>`；`agent --role --skills` | `test_skills_roles.py` |
| `team.py` | 顺序多角色研究团队：黑板交接、步骤级检查点、`team-resume`、运行前后同步活记忆 | `symagent team --goal ... --roles ...` / `team-runs` / `team-show` / `team-resume` | `test_team.py` |
| `living_memory.py` | 有界活记忆（PRIMITIVES 4K / SYMBOLIC_CARDS 8K / GRAVEYARD 3K / ASSUMPTIONS 2.5K / ACTIVE_LEDGER 4K / CAMPAIGN_SUMMARY 4K / ARCHIVE_LOG 无上限）；超限报错+归档；从负结果/研究记忆/假设幂等同步 | `symagent living-memory [--sync] [--append ...] [--archive ...]`；工具 `living_memory_read/append` | `test_living_memory.py` |
| `library.py` | 内容寻址 PDF/TXT/MD 全文库（PyMuPDF/pypdf 分页）、页面检索、版本化知识卡 pending→approved/rejected/withdrawn、FTS 索引 | `library-add/list/search/read/card-add/card-review/cards`；Web `/library`；工具 `library_search/read/cards/card_add` | `test_library.py` |
| `async_compute.py` + `compute_worker.py` | 异步长程 Python 作业：detached worker、超时杀进程树、stdout/stderr/result.json/outputs 收集、并发上限 2、指纹去重、取消/等待 | `compute-submit/list/show/wait/cancel`；工具 `submit_compute_job` 等 | `test_async_compute.py` |
| `distill.py` | 蒸馏选材（A–K 均衡 + 证据强度评分）与导出（`papers.jsonl`/`tasks.jsonl`/`verification_refs.jsonl`/`dataset_card.md`/`manifest.json`） | `distill-select` / `distill-export`；Web `/distill` | `test_distill.py` |
| `agent/llm.py` + `agent/loop.py` + `agent/tools.py` | LLM 瞬时错误退避重试；loop_guard（连续重复调用、只读 2-周期振荡）；wall deadline 透传到工具/异步作业；`agent_sessions` 增 `role/team_run_id/isolation`；`ToolContext` 带角色/隔离/期限 | — | `test_loop_guard_and_tools.py`、`test_upgrade_web.py` |
| KB 增补 | `kb/literature/stream-ciphers.yaml` +7 篇流密码/置换基础文献（Salsa20/ChaCha/Grain v1/Grain-128/Gimli/Xoodoo/PHOTON）→ 论文 307→314；`kb/exploration/negative-results.yaml` 9 条平台真实负结果 | `symagent ingest && symagent validate`（0 errors / 0 warnings） | 现有 kb 测试 |
| 摘要/元数据补全层 | `scripts/fetch_eprint_abstracts.py` 补全 37 篇 ePrint 摘要（`eprint-abstracts.yaml`）；`scripts/fetch_arxiv_metadata.py` 经 arXiv API 严格标题匹配补 4 篇（`arxiv-enrichment.yaml`）；`scripts/fill_missing_urls.py` 补 7 条 URL（`url-fixes.yaml`，修正了短标题包含误匹配）；`kb._load_enrichment()` 支持 5 层合并（长摘要优先、分类层覆盖）且 `ingest_literature` 允许长摘要/分类覆盖短字段。`abstract≥80` 169→**210/314**，URL 300→**307/314** | `python scripts\\fetch_eprint_abstracts.py --ingest`；`python scripts\\fetch_arxiv_metadata.py --limit 60 --apply --ingest`；`python scripts\\fill_missing_urls.py --apply --ingest` | `validate` 0/0；现有 kb 测试 |
| A–K 分类层 | `scripts/classify_literature.py` 生成 `kb/literature/classification.yaml`：101 篇未分类 + 26 篇方法同义子类按关联攻击 `attack_type`/关键词归入 A–K（带 basis/confidence），未分类 101→0；A–K 论文 145→**282/314**；剩余 32 篇为 LLM/tool/github/MILP/unclassified 扩展子类 | `python scripts\\classify_literature.py --apply --ingest` | `validate` 0/0；`test_kb.py` 等 |
| 方法卡与全文归档 | 方法卡 26→**28**（新增 `algebraic-fast-correlation` F、`quantum-cryptanalysis` G）；`scripts/fetch_arxiv_pdfs.py` 归档 10 篇 arXiv PDF（187 页）到 `data/library/`；`library-card-auto --all` 生成 10 张 pending 摘要摘录卡 | `symagent method-cards`；`python scripts\\fetch_arxiv_pdfs.py --limit 20`；`symagent library-card-auto --all` | `test_method_cards.py`、`test_library.py` |
| 实跑团队 #1 | 真实 DeepSeek `team` 运行（scout→theorist→steward，session 1/2/3），检查点恢复成功；`team.py` 现在把 `max_rounds` 视为可交接状态而非暂停；按 steward 建议归档 GRAVEYARD、补写 ASSUMPTIONS/ACTIVE_LEDGER/SYMBOLIC_CARDS；修复 `memory.sync_experiments` 把 vector-verify 基线写成噪声记忆的问题（自动 retire 42 条） | `symagent team-show 1`；`symagent living-memory` | `test_memory.py`、`test_team.py` |
| 近期流密码文献补充 | `scripts/supplement_eprint.py` 从 ePrint 官方搜索/摘要页筛选 2024–2026 流密码论文，经标题信号/攻击关键词/标题去重后补 20 篇（`kb/literature/eprint-stream-2026.yaml`）；论文 314→**334**、A–K **302/334**、abstract≥80 **230/334**、URL **327/334**、2024+ **154**；F 类 21→31（Trivium/Grain/ChaCha/Salsa/ZUC/keystream/fast correlation/cube 等） | `python scripts\\supplement_eprint.py --limit 20 --apply --ingest` | `validate` 0/0；kb 测试 |
| 近期论文补充与全文升级 | `scripts/supplement_eprint.py` 累计补 29 篇流密码论文（含多变量相关/多样本快速相关/Grain v1 近碰撞/ChaCha PNB/LILLE/量子退火等）；`scripts/supplement_arxiv.py` 累计补 23 篇 2024–2026 arXiv 对称密码分析论文（Masked DL、AI Grinding、量子 Keccak/Even-Mansour、SHA-256 Programmatic SAT 碰撞、Gleeok-128、CryptoBench-SC 等；标题词边界 + 分析类关键词 + 排除 LDPC/格/协议误匹配）；下载 23 篇 OA PDF 归档并逐字核对第 1 页原文后批准 33 张 approved 原文摘录卡。论文 350→**366**（A–K **331/366**、abstract≥80 **262/366**、URL **359/366**、2024+ **178**）；library **33 篇/682 页/33 张 approved 卡** | `python scripts\\supplement_eprint.py --limit 15 --apply --ingest`；`python scripts\\supplement_arxiv.py --limit 10 --apply --with-pdf --ingest` | `validate` 0/0；kb 测试 |
| 蒸馏校验与 Web 全文阅读/卡片审核 | `distill.verify_outputs` + `symagent distill-verify`（schema/verified/数值冲突/证据等级/越界措辞，`--strict`）；Web `/library?q=` 全文检索、`/library/paper/<id>?page=N` 按页阅读、POST `/library/card/<id>/review` 审核知识卡（approve/reject/withdraw） | `symagent distill-verify outputs.jsonl --pack data/distill/pack-01 [--strict]` | `test_distill.py`、`test_upgrade_web.py` |
| 已生成的产物 | `data/memory/*.md` 已同步并含 team #1 结论（GRAVEYARD 2882/3072 接近上限，写入前先 `--archive`）；`docs/distill-selection.md`（候选 331，选 50 篇）；`data/distill/pack-01/` 重新导出（**25 fulltext / 24 abstract / 1 metadata**，625 分块，150 任务）；`data/library/` 33 篇/682 页/33 approved 卡；`docs/kb-report.md`、`docs/kb-coverage.md`、`docs/teacher-kb-gaps.md`、`docs/scorecard.md`、`docs/research-gaps.md`、`docs/knowledge-graph-snapshot.md` 已刷新 | — | — |

边界/未做：未接 Gemini/AGY CLI 与 Codex 网关（继续 OpenAI-compatible + 重试）；未接远端 Slurm；Windows 无 seccomp/RLIMIT（以独立目录+环境净化+超时/进程树终止为边界）；团队为顺序流水线而非并发调度；Web 仅只读浏览（不提供 Web 派发队列）。下一步建议：把选中的 20–30 篇关键 PDF `library-add` 归档并抽卡片 → 重新 `distill-export` 形成 fulltext 级语料；用 DeepSeek 跑一次真实 `symagent team ...` 做端到端演示。

## 1. 一句话概括

SymAgent 是一个面向**分组密码 / 流密码 / Hash** 的自动研究平台：用结构化知识库 + 参考算法动物园 + SAT/MILP/SMT/CP 求解器 + 实验数据库 + 独立复核 + Web 面板 + MCP/智能体，把“查资料 → 建模 → 求解 → 复核 → 记录 → 报告”串成可复现的流水线。

当前阶段：**平台 MVP 已完成，知识库已初具规模；23 个算法（PRESENT/GIFT/AES/SKINNY/SM4/SIMON/SPECK/RECTANGLE/TWINE/LED/MIDORI/LBLOCK/WARP/PICCOLO/CRAFT/DES/ASCON/LEA/CHAM/SPARX/MD5/SHA-1/SM3）均有可复核分析闭环，计划→执行→证据→重放/复现已打通。**

## 2. 当前状态快照

```text
SymAgent 0.1.0
root: D:\毕设相关\symagent
db:   D:\毕设相关\symagent\data\symagent.sqlite3

ciphers        43
standards      45
papers         307（2024+ 135；教材/综述/教程 10；I 5 / J 10）
attacks        188（143 verified；distinguisher_rounds 120/142；balanced_bits 22/23；access_model 188/188）
code_templates 56
method_cards   26（A–K 每类 ≥2）
test_vectors   121
tasks          122
verified ciphers 43
verified vectors 121

backends: 5/17 available, 5 implemented
validate: 0 errors, 0 warnings
db-audit: integrity=ok fts=787/787 dup_titles=6 indexes=25/25
evidence: 141
memory: 73 active / 14 retired（result/lesson/decision）
experiments: 115（含 43 vector-verify baseline + 统计复核）
platform: analysis 23/43（12 个分组/流密码 + WARP/Piccolo/CRAFT/DES/Ascon + LEA/CHAM/SPARX + MD5/SHA-1/SM3）；attack-cost 已接；记录一致性 188/188 无算术异常
graph: 1029 nodes / 1136 edges / 136 isolated（+268 mentions 边，+61 has_component 边，+102 supports 边，+24 implemented_by 边）
gap flags: 0（missing_probability / platform_behind_benchmark / stale_literature 全部清零）
scorecard: 91.67/100（KB / 证据 / 广度 / LLM 核心；广度含 baseline）
agent-eval: all 13/13（offline 8/8 + live 4/4 + blind 1/1；DeepSeek deepseek-chat，2026-12-11）
agent-ablation: 10 任务 × 3 次：baseline 22/30、dump 21/30、pack 27/30、pack+memory 27/30、pack+memory+contract 30/30
agent-eval blind: 1/1 pass（5.5k tokens，仅游戏工具）
game: controller 独立进程；GIFT-64 4 轮差分已知特征 estimate=2^-11.55, lower=2^-12.43, won；支持 PRESENT/SPECK、TKR、IND-CPA
latest experiment: #115 present-differential-...（partial）；#114/#112 为 PRESENT 统计复核，#113 为 PRESENT 差分搜索，#111 为 Bel-T-256 3 轮经验搜索，#110 为 Bel-T-256 2 轮复现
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
| 文献与方法论 | `kb/literature/` | 276 条；A–K 均有 4+ 条；新增 2023–2026 curated 文献、2024+ 覆盖层、老师 A–K 补充文献、重复别名表和 Crossref/OpenAlex 元数据补全层 |
| 算法与组件参数 | `kb/ciphers/` | 43 个算法（按老师五字段口径 43/43 完整）、62 个组件、28 个 S 盒条目（含逆表/DDT/LAT/代数次数）、121 组测试向量 |
| 标准/规范 | `kb/standards/standards.yaml` | 44 条（FIPS/GB/ISO/RFC/3GPP/eSTREAM/设计规范） |
| 最佳攻击基准 | `kb/benchmarks/collected.yaml` + `promoted.yaml` | 181 条；128 条已核验；43/43 算法至少 1 条核验；含 4 条 second-preimage |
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
| verified | 143/188 |
| papers with URL | 294/307 |
| papers with abstract≥80 | 162/307 |
| algorithms without verified attack | 0/42 |
| algorithms without components/standards/experiments/capability | 0/43 |

优先补：`balanced_bits`（积分区分器平衡比特）、`access_model`（CPA/KPA/CCA）、data/memory 字段（部分记录原文未给）、Xoodoo 非零状态向量；SHA-3 全文核验见 `docs/sha3-verification.md`。算法级缺口雷达已清零。

### 3.1.3 2026-12-12 新增：方法卡 / 统计复核 / 四子库审计

- **方法卡**：`kb/methods/method-cards.yaml`，26 张 A–K 方法卡（每类 ≥2）；`method_cards` 表 + FTS + `context` + agent 工具 + `symagent method-cards`。
- **统计复核**：`src/symagent/distinguisher.py` + `symagent distinguisher-eval`；差分/线性 fresh-key 两半验证，输出 `distinguisher_confirmed` / `candidate_only` / `inconclusive_low_data` / `no_signal`；`--record` 写入实验/证据。
- **闭环命令**：`symagent discover --cipher present --method differential --max-rounds 2`，串起“搜索 trail → 独立模型复核 → 统计确认”，生成两份关联实验和 discovery 报告。
- **老师四子库审计**：`src/symagent/teacher_audit.py` + `symagent teacher-audit`，生成 `docs/teacher-kb-gaps.md`（当前 43 complete / 0 partial / 0 missing）。
- **平台能力审计**：`src/symagent/platform_audit.py` + `symagent platform-gaps`，生成 `docs/platform-gaps.md`（23/43 有分析搜索、5/17 后端可用、188 条攻击记录算术一致性 0 异常）。
- **攻击成本估算**：`src/symagent/attack.py` + `symagent attack-cost`，支持差分/线性公式、实验记录、KB 攻击记录三种入口；明确记录假设与 `data_bound`/`no_gain`/`better_than_bruteforce` 结论。
- **密钥恢复规划**：`src/symagent/analysis/key_recovery.py` + `symagent key-recovery-plan`，从 PRESENT/GIFT/RECTANGLE 差分 trail 推活跃恢复 S 盒、猜测密钥位数和 Data/Time/Memory。
- **Boomerang / 差分-线性**：`analysis/boomerang.py`、`analysis/differential_linear.py`，上下 trail 共享中间差/掩码，输出 p²q² 与 p·c 估计（heuristic）。
- **文献自动更新**：`src/symagent/literature_auto.py` + `symagent literature-auto`，从 DB 缺口生成查询，调用 OpenAlex/Crossref/arXiv/ePrint，启发式分到 A–K 并写入 `kb/literature/auto.yaml`；`scripts/install_literature_task.ps1` 注册每日计划任务；`symagent loop --literature` 在自治循环开始前自动更新。
- **积分经验评估**：`src/symagent/analysis/integral_eval.py` + `symagent integral-eval`，PRESENT/GIFT 枚举活跃位集合，跨密钥/基值取平衡位交集；验证 PRESENT 5 轮 4 阶与 7 轮 16 阶 rightmost-bit 零和。
- **division property**：`src/symagent/analysis/division.py` + `symagent division-search`，PRESENT/GIFT/RECTANGLE 的 bit-based 搜索；PRESENT 6 轮低 5 位平衡，7 轮 bit0 不再由 BDP 证明。
- **不可能差分**：`src/symagent/analysis/impossible.py` + `symagent impossible-check`，固定端点 CP-SAT 判不可满足；支持单比特端点随机搜索。
- **ARX 扩展**：`src/symagent/analysis/arx_ciphers.py`，LEA/CHAM/SPARX 精确模加概率 + beam search（heuristic）。
- **Hash 层**：`src/symagent/analysis/hash_diff.py`，MD5/SHA-1/SM3 全摘要差分采样；MD5/SHA-1 纯 Python compression trace + 单步消息修改；SM3 compression trace 与 hashlib 对齐。
- **KB 补全**：新增 5 本教材/教程、8 篇 LLM/自动密码分析文献、8 个代码模板；补齐 PRESENT/GIFT/SKINNY/SIMON/SPECK/RECTANGLE/TWINE/LEA/TEA/XTEA/HIGHT/CHAM 的 spec 字段。
- **测试**：新增 `tests/test_distinguisher.py`、`tests/test_method_cards.py`、`tests/test_teacher_audit.py`；全量 `pytest` 通过。

### 3.2 参考算法实现

已实现并通过测试向量：

- **AES**（PyCryptodome）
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
| `docs/test-vectors.md` | 121 组测试向量 |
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
.\scripts\dev.ps1 verify          # 121 组测试向量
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
10. **测试向量维护**：当前 118 组全部通过；Salsa20 已补到 2 组，Xoodoo 仍只有 1 组全零状态向量，后续补非零状态向量到 2 组。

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
