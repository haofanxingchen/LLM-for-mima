# SymAgent · 智能体对称密码分析与设计平台

> 毕业设计项目：为分组密码 / 流密码 / Hash 的**自动研究**搭建一套可复现的基础设施。
> 数据库、知识库、求解器实验、智能体与可视化面板都在本仓库内，全部数据放在 **D 盘**。

## 1. 这个项目要做什么

目标不是一开始就“自动攻破某个密码”，而是先建好一个能持续产出研究结果的平台：

1. **知识库（KB）**：把文献、算法参数、S 盒、测试向量、最佳攻击记录、建模代码整理成结构化数据；
2. **算法动物园**：为每个目标算法提供可执行的参考实现，并用官方测试向量校验；
3. **自动求解器**：把密码学问题转成 SAT / MILP / SMT / CP 模型，自动搜索差分、线性、积分等路径；
4. **实验流水线**：`规划 → 搜索 → 独立复核 → 写数据库 → 与基准比较 → 生成报告`；
5. **研究智能体**：像 Codex / OpenCode 一样通过工具调用查知识库、跑实验、写代码、记录结论；
6. **可视化面板**：浏览算法档案、文献、基准、实验详情和任务进度。

如果跑出超越文献的结果，就写“结果章”；如果没有，就写“平台设计 + 复现实验 + 工程评测”。这套仓库按这个策略组织。

## 2. 当前已实现（MVP）

| 模块 | 状态 | 说明 |
| --- | --- | --- |
| SQLite 数据模型 | ✅ | 文献、算法、组件、测试向量、攻击、代码模板、实验、运行、结果、事件、任务 |
| YAML 知识库 | ✅ | `kb/` 为唯一事实源，`symagent ingest` 导入 SQLite |
| 标准文档库 | ✅ | `kb/standards/`，覆盖 FIPS/SP、GB/T、ISO/IEC、RFC、3GPP、eSTREAM、设计规范 |
| 文献自助维护 | ✅ | Web/CLI 添加论文；ePrint/OpenAlex/Crossref/arXiv/GitHub 自动更新到 inbox；不接绕过验证的爬虫 |
| 全文检索 | ✅ | SQLite FTS5（trigram）+ LIKE 回退，支持中英文；`symagent find` 与 Web 搜索页 |
| 数据校验 | ✅ | `symagent validate` 检查缺失来源、重复记录、空轮数、无测试向量等 |
| KB 完整性报告 | ✅ | `symagent kb-report`：字段覆盖率、按算法缺口、论文/标准完整性，输出 `docs/kb-report.md` |
| 文献自动更新 | ✅ | `symagent literature-auto`：从知识库缺口生成查询 → OpenAlex/Crossref/arXiv/ePrint → 去重 → A–K 启发式分类 → `kb/literature/auto.yaml` → ingest；支持 Windows 每日计划任务 |
| 摘要补全 | ✅ | `symagent paper-abstracts`：DOI/标题精确匹配 OpenAlex 补摘要，写入 enrichment 层并重新 ingest |
| 组件结构检查 | ✅ | `symagent component-check`：检查 S 盒/置换/常数表，计算 DDT/LAT/非线性度，输出 `docs/component-check.md` |
| 参考实现基线实验 | ✅ | `symagent verify --record`：为每个算法记录 `vector-verify` 实验，与密码分析实验区分 |
| Datasette 探索 | ✅ | `symagent datasette`，SQLite Web UI/API、facets、CSV 导出 |
| 参考实现 | ✅ | 43/43 算法、123 组测试向量全部通过（AES 含 FIPS-197 C.1/C.2/C.3）；AES、DES、SM4、SPECK、SIMON、PRESENT、GIFT-64、TEA、XTEA、Hash/XOF 及全部轻量级目标 |
| 方法卡知识层 | ✅ | `kb/methods/method-cards.yaml`：26 张 A–K 方法卡，A–K 每类至少 2 张；接入 SQLite/FTS、`context`、agent、Web 与 `symagent method-cards` |
| 检索优化 | ✅ | 一次 FTS 查询 + BM25 字段权重 + 中文规范化 + 标题锚点 + 统一短查询 LIKE；基准中位延迟 1–12ms |
| 统计区分器复核 | ✅ | `symagent distinguisher-eval`：差分/线性 fresh-key 两半验证、置信区间/p 值/数据复杂度；`--record` 写入实验/证据 |
| 积分区分器评估 | ✅ | `symagent integral-eval`：PRESENT/GIFT 枚举活跃位集合，跨密钥/基值取平衡位交集；已验证 PRESENT 7 轮 16 阶 rightmost-bit 零和 |
| division property | ✅ | `symagent division-search`：PRESENT/GIFT/RECTANGLE 的 bit-based division property；PRESENT 6 轮低 5 位平衡、7 轮 bit0 不再由 BDP 证明 |
| AES Square/积分攻击 | ✅ | `symagent aes-attack` + `analysis/aes_integral.py`：纯 Python reduced-round AES-128/192/256 参考模型；3 完整轮积分区分器（AES-128/192/256，1 活跃字节 → 16 字节平衡）；4 轮 AES-128 Square 积分密钥恢复（末轮密钥 + 反向密钥编排恢复主密钥，独立 re-encryption 复核）；`--mode plan` 输出 4–14 轮最新文献景观（Polytopic Sieving、partial sums+FFT、mixture differential、7 轮 DS-MitM cross-ratio、AES-192/256 impossible polytopic、9–10 轮 MITM/biclique 等）；明确边界 4/10 轮，不冒充完整 AES 破解 |
| AES 10 轮故障模型 DFA | ✅ | `analysis/aes_fault.py` + `symagent aes-attack --mode fault --rounds 10`：在**单比特末轮输入故障注入模型**下，80 个故障密文恢复完整 10 轮 AES-128 末轮密钥与主密钥（独立 re-encryption/密钥编排/故障重放复核）；契约 `fault-key-recovery` 强制标注“不是黑盒 AES 破解”；实验/报告/证据/重放已接入 |
| AES 黑盒 10 轮方法组合审计 | ✅ | `analysis/aes_blackbox_campaign.py` + `symagent aes-attack --mode campaign --rounds 10`：单密钥黑盒模型下枚举 8 类方法组合，运行 10 轮积分/wide-trail 探针与局部反演预印本 arXiv:2608.22904 小规模复现与成本审计；结论 `no_practical_blackbox_break`（未恢复密钥，负结果），契约 `blackbox-campaign` 强制边界；实验 #128/#129，契约 #113 pass；详见 `docs/aes-blackbox-10-round-campaign.md` |
| AES 跨密码方法迁移实验 | ✅ | `analysis/aes_method_transfer.py` + `symagent aes-attack --mode transfer --rounds 10`：迁移并实测 cube/高阶差分、yoyo game、subspace trail、value-MITM 字节依赖和限时 SAT；3 轮积分对照/4 轮 yoyo/2 轮 subspace trail 成立但分别止步，10 轮 CNF 超时；结论 `no_practical_blackbox_break`（负结果，未恢复密钥），契约 `method-transfer`；实验 #130/#131、#132/#133、#136/#137、#138/#139、#140/#141、#142/#143、#144/#145、#146/#147、#148/#149、#150/#151、#152/#153、#154/#155、#156/#157、#158/#159、#160/#161、#162/#163 与第十七阶段 #164/#165（structured/large cube、wide-trail 差分/线性界、SAT 部分密钥缩放、6–10 轮末轮剥离/boomerang 界、impossible differential 与 key-schedule 线性/仿射桥接、S-box 二次关系/方程规模、key-schedule 稀疏差分 activity 4 活跃 S 盒、精确 byte-XOR 模型与 DDT 可实现 4 活跃 S 盒 2^-24 trail + 具体密钥见证、fixed key-schedule trail 下 10 轮 related-key cipher 差分 activity 下界 ≥22（实测对偶界 30–38）与单 trail DP ≤2^-132 负界、内部差分/列对称与旋转对称迁移审计、BCT boomerang uniformity=6 与 switch prob 2^-5.415、Z3 证明全 8 个 4 连续周期 2 对称轮密钥窗口 UNSAT（最长 3 连续/状态对称最多 2 完整轮）、4 项结构拼接评估、related-key boomerang 分拆 3+7/5+5/7+3 下界合计 36/38/35 活跃 S 盒且标准 boomerang 数据下界 2^432/2^456/2^420、slide/自相似审计：key-schedule 不动点给出恰好 10 个弱密钥/单相等轮密钥对、最大连续相等轮密钥数 2、无 3 连续相等、弱密钥类占比 2^-124.68，AES S-box DLCT 精确计算：max|DLCT|=32（normalized bias 2^-3，hist {8:21420,16:18870,24:13260,32:3315}，非零/零对 56865/8160），与 LAT max=32 同阶、mixture/exchange 精确恒等式审计：Lemma1/Lemma2/Theorem1/4-round exchange-difference relation 全部 48/48 匹配、S-box 代数免疫审计：8 个坐标 AI=4，255 个非零线性组合 AI 直方图 {4:255}，无 degree≤3 零化子、中国玄学/术数启发式对照审计：梅花易数/六爻/奇门/干支五行/先后天八卦 5 种映射统计与随机一致、阴阳/太极/五行生克/洛书对宫/卦变 5 种对立启发式在 key-byte 排名、互补对排名、Hamming、10 轮 cube 上统计与随机一致，S-box 对立匹配 2/0/2/256、key-schedule 互补轮匹配(除 K0)=0、密文互补 Hamming=62.81/128 无互补关系），契约 #121/#129/#133/#137/#141/#145/#149/#153/#157/#161/#165/#169/#173/#177/#181/#185 pass；详见 `docs/aes-method-transfer-lab.md` |
| AES 5 轮 Retracing Boomerang / Yoyo 全密钥恢复 | ✅ | `analysis/aes_retracing_boomerang.py` + `symagent aes-attack --mode retracing --rounds 5`：复现公开 5/10 轮 AES-128 全密钥恢复（ACC 模型；数据 2^15 / 时间 2^16.5 / 内存 2^9；Dunkelman–Keller–Ronen–Shamir EUROCRYPT 2020 / J. Cryptol. 2024）；四个列旋转恢复全部 16 字节主密钥并独立 re-encryption 复核；**公共 5 轮基线复现，不是 10 轮完整 AES 破解**；实验 #134/重放 #135，契约 `reduced-round-key-recovery` #125 pass；详见 `docs/aes-5-round-retracing-boomerang.md` |
| 不可能差分证明与自动搜索 | ✅ | `symagent impossible-check`：固定端点差分用 CP-SAT 判不可满足；`auto_search` ternary miss-in-the-middle + 有界 CP-SAT 端点扫描兜底 + 认证（PRESENT/GIFT/RECTANGLE/SKINNY/LED/MIDORI） |
| ARX 差分 | ✅ | `symagent search`：LEA/CHAM/SPARX 模加概率精确 + beam search（heuristic） |
| 经验差分采样 | ✅ | `symagent empirical-diff`：任意参考实现；block 用 plaintext 差分，stream/AEAD 用 nonce-keystream 差分，hash 用摘要差分；明确标记 empirical |
| Hash 差分 | ✅ | `symagent hash-diff`：MD5/SHA-1/SM3 全摘要 XOR 差分采样；`symagent hash-modify`：MD5/SHA-1/SHA-256/SHA-512/SM3 单步消息修改（SM3 仅 steps 0-15）；五者 compression trace 均与 hashlib 对齐 |
| 闭环发现 | ✅ | `symagent discover`：搜索 trail → 独立模型复核 → 统计确认，生成两份关联实验与 discovery 报告 |
| 老师四子库审计 | ✅ | `symagent teacher-audit`：A–K、算法字段、攻击字段、可执行覆盖，生成 `docs/teacher-kb-gaps.md` |
| 平台能力审计 | ✅ | `symagent platform-gaps`：从 live capability registry 统计分析搜索/方法家族/后端/记录一致性，生成 `docs/platform-gaps.md` |
| 攻击成本估算 | ✅ | `symagent attack-cost`：差分/线性区分器或 KB 攻击记录 → Data/Time/Memory、成功率与暴力搜索差距；明确记录公式假设 |
| 密钥恢复规划 | ✅ | `symagent key-recovery-plan`：从 PRESENT/GIFT/RECTANGLE 差分 trail 推活跃恢复 S 盒、猜测密钥位数、Data/Time/Memory 与暴力搜索差距 |
| Boomerang / DL | ✅ | `symagent boomerang-search` / `dl-search`：上/下差分共享中间差，或差分+线性共享中间掩码，输出 p²q² / p·c 估计 |
| 自动搜索 | ✅ | PRESENT 差分 SAT/CP-SAT/SMT/MILP + 线性 CP-SAT；GIFT-64 差分/线性 CP-SAT；SIMON active-AND 差分/线性；SM4 DDT/LAT + 线性层差分/线性与 5 轮聚类下界；SPECK 模加差分 DP + beam search + linear；AES active-byte/wide-trail 下界；RECTANGLE/SKINNY/LED/MIDORI 通用 SPN 差分/线性；TWINE GFN 差分/线性；LBlock Feistel 差分/线性；WARP 32-nibble GFN 差分/线性；Piccolo-64 Feistel F-DDT beam；CRAFT 线性先行 SPN 差分；DES 6-bit S-box DDT + Feistel beam；Ascon 320-bit 5-bit S-box 差分/线性；PRINCE forward 1-5 轮 + 完整 12-step core 差分；PHOTON 144-bit 4-bit S-box 差分/线性；LEA/CHAM/SPARX ARX 模加概率 + beam search + linear；TEA/XTEA/Gimli bit-expr linear；ChaCha20/Salsa20 quarter-round linear；bit_expr 参考实现→bit-expression DAG→CP-SAT 线性模型；trail_graph 分层 mask 图 linear-hull 聚类 |
| 独立复核 | ✅ | 对求解器输出重新计算 DDT/LAT 概率、pLayer 与模加概率，避免只信模型 |
| 实验流水线 | ✅ | 逐轮搜索、路径 JSON、Markdown 报告、基准对比、事件日志；research/hull/sample 都可入库并按配置重放 |
| Web 面板 | ✅ | 算法库 / 文献库 / 基准库 / 实验 / 研究计划 / 证据 / LLM 用量 / 任务 / API |
| 工具调用智能体 | 🟡 | OpenAI-compatible 工具调用骨架；离线模式可用，在线模式需配置 Key 实测 |
| MCP Server | ✅ | `symagent mcp`，stdio JSON-RPC，供 OpenCode/Codex 调用 KB 与实验 |
| 知识图谱 | ✅ | `graph.py`：算法/文献/攻击/标准/实验/计划/假设/能力节点与 provenance 边；`symagent graph`、`symagent gaps` |
| 研究上下文包 | ✅ | `research/context.py`：预算受限的知识包（档案/基准/缺口/记忆/文献/标准/契约），agent/campaign 自动加载 |
| 研究记忆 | ✅ | `memory.py`：从实验/计划/reflection 提炼 result/lesson/decision，支持检索/归档 |
| 声明契约 | ✅ | `contracts.py`：14 类声明契约（含 AES reduced-round 积分密钥恢复 `integral-key-recovery`、fault-model 10 轮 DFA `fault-key-recovery`、黑盒 10 轮负结果 `blackbox-campaign`、跨密码方法迁移负结果 `method-transfer` 与 5 轮 retracing boomerang 复现 `reduced-round-key-recovery`，强制边界/复核并拦截越界声明）；独立复核/证据/基准/novelty/复现/越界文本检查，campaign 自动调用 |
| 文献结构化抽取 | 🟡 | `kb_extract.py`：LLM/保守正则从摘要提出攻击记录候选，写 `candidates.yaml`，永不自动 verified |
| 中英术语检索 | ✅ | `kb/terms.yaml` + FTS/LIKE 别名扩展（差分↔differential、聚类↔hull/clustering 等） |
| 研究就绪度评分卡 | ✅ | `scorecard.py`：KB/证据/实验广度/LLM 核心四个维度，透明子分数与建议 |
| Agent 会话 | ✅ | `agent_sessions` + `agent --session`：完整消息轨迹、token/tool 统计、Web 审计、可恢复、旧工具输出压缩 |
| 沙箱与异步计算 | ✅ | `sandbox.py` + `async_compute.py`：环境脱敏/进程组/超时取消/输出上限；SQLite `compute_jobs` 持久化异步作业、并发配额与 cancel |
| 多角色隔离与 board | ✅ | `roles.py`：lead/coordinator/researcher/steward/clean_room/zero_import 工具白名单、路径隔离、共享 board、`agent --role/--isolation` |
| 有界活记忆 | ✅ | `live_memory.py`：PRIMITIVES/SYMBOLIC_CARDS/GRAVEYARD/ASSUMPTIONS/ACTIVE_LEDGER/CAMPAIGN_SUMMARY/ARCHIVE_LOG 硬预算、clean-room 可见性、增量哈希注入 |
| PDF 全文与知识卡 | ✅ | `library.py`：PDF/Markdown/text/HTML/code 页/节提取、页级检索/分页精读、pending/approved/rejected/revoked 卡片审批、K1/K2/K3 类型、depends_on 依赖与依赖追踪撤销（`pypdf` 可选） |
| 统一上下文文件系统 | ✅ | `context_fs.py`：`symagent://` URIs 覆盖 resources（ciphers/methods/papers/standards/pdf/cards/experiments）、memories、skills；目录 L0/L1 摘要、L0/L1/L2 分层读取、目录感知检索、检索轨迹 `retrieval_traces` |
| 过程技能包 | ✅ | `skills.py` + `kb/skills/*/SKILL.md`：7 套 role-scoped playbook（hypothesis/zero-import-verification/knowledge-steward/paradigm-shift/compute-engineering/context-librarian/aes-cryptanalysis）、YAML frontmatter、allowed-tools、完整性 manifest/revision、`load_skill` |
| 会话归档与记忆抽取 | ✅ | `session_memory.py`：`agent-commit` 归档 messages.jsonl + overview/abstract + `memory_diff.json`，确定性抽取 experiment/oracle/review/outcome/lesson 到 `research_memory`，重复提交幂等跳过 |
| Pinned Oracle 与复核门 | ✅ | `oracle.py` + `oracles/` + `configs/challenges/`：SHA-256 固定 oracle 脚本、不可变回执链、independent review、报告归档门禁 |
| Agent Checkpoints | ✅ | `checkpoints.py`：会话快照/列表/恢复，终态自动保存，每会话最多 64 条 |
| 模型网关容错 | ✅ | `agent/llm.py`：重试/退避/Retry-After、宽松 JSON 提取、`chat_json` 修复、`llm --diagnose` 脱敏诊断 |
| 便携环境体检 | ✅ | `scripts/verify_portable_env.py`：依赖/目录/数据库/验证/oracle 哈希/AES 4 轮 Square 冒烟/可选冒烟测试检查 |
| Agent 评测 | ✅ | `evals.py`：8 项离线检查 + 4 个 live 任务 + 1 个 blind 游戏任务；独立内存 DB，不污染实验库 |
| 上下文消融 | ✅ | `ablation.py`：五模式 × 10 任务 × 3 次；通过率 22/21/27/27/30 of 30 |
| 安全游戏 | ✅ | `game.py` + `game_controller.py`：differential/TKR/IND-CPA；GIFT/PRESENT/SPECK reduced rounds；独立 controller，key 不落 SQLite |
| Game 容器 | ✅ | Dockerfile + compose + token；WSL Docker 实测 health/session/query/submit won |
| ARX 搜索 | 🟡 | 已实现模加差分精确概率（carry DP）+ SPECK beam search；SAT/MILP 精确建模待补 |
| 线性搜索 | ✅ | PRESENT/GIFT-64 线性特征 CP-SAT 搜索，带相关性独立复核 |
| 聚类估计 | 🟡 | PRESENT/GIFT 差分+线性 trail 枚举；PRESENT 4 轮差分 gap≈0.34 bit、5 轮线性 gap≈0.32 bit |
| GPU 采样 | 🟡 | GIFT-64 位切片 PyTorch/CUDA 固定差分概率估计；`--record` 写入实验/报告/证据，可重放 |
| 连续自主工作 | 🟡 | 手动 `symagent loop --hybrid` / `agent --autonomous`；不默认后台跑 |
| LLM 提供商 | ✅ | DeepSeek 已接入；`providers.yaml` + `.env` 可切换 OpenAI/Moonshot/Qwen/Ollama |
| LLM 建模智能体 | 🟡 | `agent --autonomous`：前端雷达 → 选方向 → `create_plan/scaffold/fill_plan` → 执行 → 记录任务；有 token/时间预算 |
| 计划/证据链 | ✅ | `plans` + `evidence`；计划 spec 校验、审批后批量执行；LLM 填写/修复 + 失败反馈；证据不可变快照、git/source 哈希、`evidence-verify`；`experiment-replay` |
| 积分/回旋镖 | 🟡 | PRESENT/GIFT/RECTANGLE division property + impossible 证明；AES 3 轮积分区分器与 4 轮 Square 密钥恢复已可运行（`aes_integral.py`，reduced-round 边界）；回旋镖/差分-线性只有 SPN planner 估计 |
| Hash 碰撞/原像 | 🟡 | MD5/SHA-1/SHA-256/SHA-512/SM3 全摘要差分采样 + 单步消息修改；完整碰撞路径/SHA-1/SM3 全轮修改待补 |
| 密钥恢复自动化 | 🟡 | PRESENT/GIFT/RECTANGLE trail 成本规划；AES 4 轮 Square 端到端密钥恢复（含独立复核 + 专用契约）；通用 5+ 轮自动拼接未实现 |

**当前知识库规模**：43 个算法档案（按老师五字段口径 43/43 完整）、45 条标准/规范、342 条文献/来源（2024+ 160 条；2026-12 新增 2024–2026 AES 最新文献、9–10 轮/DFA 文献、Tao–Wu 2015 biclique 改进、retracing boomerang 5 轮文献、Sule–Telangi 2026 局部反演预印本审计记录，及 2025/462、2026/1050、2025/1542、2026/1999、2024/064 等 I/J/F 类新文献）、216 条结构化攻击记录（170 条已核验，AES 33 条/30 verified；43/43 算法至少 1 条；含 AES reduced-round/9–10 轮文献景观与平台复现记录、Ascon-Hash256 3 轮 preimage/collision 记录）、62 个算法组件、28 个 S 盒条目、123 组测试向量（全部通过校验；AES 增补 FIPS-197 C.2/C.3 向量）、56 个代码/工具模板、26 张方法卡（A–K 每类 ≥2）、122 项任务、165 个实验（43 个 vector-verify baseline + 122 个结构模型/复现/计划实验，含 AES 4 轮 Square 实验 #124/重放 #125、AES 10 轮 fault-model DFA #126/#127、AES 黑盒 10 轮方法组合负结果 #128/#129、跨密码方法迁移 #130/#131、#132/#133、#136/#137、#138/#139、#140/#141、#142/#143、#144/#145、#146/#147、#148/#149、#150/#151、#152/#153、#154/#155、#156/#157、#158/#159、#160/#161、#162/#163、#164/#165、5 轮 retracing boomerang 全密钥恢复 #134/重放 #135）、10 个研究计划（全部 done）；另含 165 条活跃研究记忆、5 条抽取提升记录（1 条全文本核验 + 4 条摘要级）、5 条已标记为 attacks 重复的候选。

> **模型边界**：43 个结构模型里有完整分组/Hash compression 模型，也有 reduced-round 或 component 模型（SHA-3 1 轮、Grain 16 拍、Trivium 70 拍、ZUC 单次 F、ChaCha/Salsa 单 quarter-round、BELT 首轮等）。每个结果都带 `model_boundary` 字段，平台不会把 reduced-round/component 结果写成完整 cipher 结论。
>
> **方法规划层**：没有专用特征/证明模型的算法族由 `analysis/method_plans.py` 提供 `generic method-planner`（`kind=method-plan`、`status=implemented-planner`）；平台方法族覆盖统计包含规划层，但报告会单独标出 `planner_ciphers`，不把规划结果当作已验证 trail/证明。
攻击记录覆盖 AES、PRESENT、GIFT、SKINNY、SIMON、SPECK、SM4、DES、LEA、HIGHT、CHAM、TWINE、CLEFIA、Camellia、LBlock、Piccolo、WARP、CRAFT、Trivium、Grain、ZUC、ChaCha20、Salsa20、Ascon、MD5/SHA-1/SHA-256/SM3/SHA3。
汇总报告：`docs/benchmark-report.md`；核验日志：`docs/verification-log.md`；标准清单：`docs/standards.md`；S 盒报告：`docs/sbox-report.md`；测试向量清单：`docs/test-vectors.md`；计划覆盖对照：`docs/plan-coverage.md`；求解后端对比：`docs/engine-comparison.md`；线性搜索：`docs/linear-search.md`；文献更新：`docs/kb-update.md`；文献覆盖：`docs/kb-coverage.md`；数据库审计：`docs/db-audit.md`；验证覆盖：`docs/validation.md`；KB 完整性：`docs/kb-report.md`；组件检查：`docs/component-check.md`；老师任务覆盖：`docs/teacher-kb-coverage.md`；SHA-3 全文状态：`docs/sha3-verification.md`；LLM 研究核心：`docs/llm-research-core.md`；知识图谱：`docs/knowledge-graph.md`、`docs/knowledge-graph-snapshot.md`、`kb/graph/README.md`、`kb/graph/knowledge_graph.json`、`docs/research-gaps.md`；研究上下文：`docs/research-context.md`；研究记忆：`docs/research-memory.md`；声明契约：`docs/claim-contracts.md`；文献抽取：`docs/kb-extraction.md`；评分卡：`docs/scorecard.md`；Agent 会话：`docs/agent-sessions.md`；Agent 评测：`docs/agent-evaluation.md`、`docs/agent-eval-offline.md`、`docs/agent-eval-live.md`、`docs/agent-eval-blind.md`、`docs/agent-eval-all.md`；Agent 消融：`docs/agent-ablation.md`、`docs/agent-ablation-pilot.md`、`docs/agent-ablation-matrix.md`、`docs/agent-ablation-repeat3.md`、`docs/agent-ablation-full3.md`；安全游戏：`docs/differential-game.md`、`docs/game-controller-docker.md`；最新方向雷达：`docs/frontier.md`、`docs/frontier-notes.md`；跨方向假设：`docs/exploration-plan.md`；自主循环：`docs/autonomy-log.md`、`docs/autonomy-worker.md`；GIFT 分析：`docs/gift-analysis.md`；SIMON 差分：`docs/simon-analysis.md`；SM4 差分：`docs/sm4-analysis.md`；聚类估计：`docs/clustering.md`；GPU：`docs/gpu.md`；LLM 提供商：`docs/llm-provider.md`；计划/证据：`docs/plans-evidence.md`；实验汇总：`docs/experiments-summary.md`；新颖性风险：`docs/novelty.md`；LLM campaign：`docs/campaigns.md`；审稿：`docs/review.md`；成果边界：`docs/results-summary.md`；生成脚本：`scripts/build_benchmarks.py`；原始索引：`data/external/cryptarena/`；平台优化方案：`docs/platform-optimization-2026-12.md`；老师四子库严格审计：`docs/teacher-kb-gaps.md`；平台能力与缺口：`docs/platform-gaps.md`；算法分析覆盖：`docs/algorithm-coverage.md`；文献自动更新：`docs/literature-auto.md`、`docs/literature-auto-plan.md`、`docs/literature-auto-report.md`；方法卡说明：`docs/method-cards.md`；检索优化：`docs/search-optimization.md`；智能体平台升级：`docs/agent-platform-upgrades.md`；CipherLab/OpenViking 借鉴笔记：`docs/openviking-cipherlab-borrowings.md`；AES 可执行攻击与路线：`docs/aes-cryptanalysis.md`；AES 最新文献调研（2024–2026）：`docs/aes-latest-literature-2026-12.md`；AES 9–10 轮攻关记录：`docs/aes-9-10-rounds.md`；AES 黑盒 10 轮方法组合负结果审计：`docs/aes-blackbox-10-round-campaign.md`；AES 跨密码方法迁移实验：`docs/aes-method-transfer-lab.md`；AES 5 轮 retracing boomerang 全密钥恢复：`docs/aes-5-round-retracing-boomerang.md`；知识库更新记录：`docs/kb-update-2026-12-24.md`。

### 最新攻击记录速览（节选）

| 算法 | 最佳结果（口径见报告） |
| --- | --- |
| AES-128 | Biclique 全 10 轮，2^126.18（原论文；Tao–Wu 2015 改进到 2^126.01 时间/2^72 数据；全码本类 2^125.56） |
| PRESENT-80 | Biclique 全 31 轮，2^79.49；线性 28/31，2^77.4；统计饱和 24/31，2^57 |
| PRESENT-128 | 差分-线性 18/31，2^124；线性 30/31（2026，待核） |
| GIFT-64 | 相关密钥矩形 26/28，2^110.06；线性 19/28，2^127.11 |
| SKINNY-128/384 | 相关 tweakey 矩形 32/56，2^357.37 |
| SIMON128/256 | 线性壳 53/72，2^248 |
| SPECK32/64 | 差分 15/22，2^63.39；48/72、48/96、64/128、96/96、96/144 已补 |
| SM4 | 多线性 25/32，2^125.95（2026）；线性 24/32，相关度 2^-60 |
| CRAFT | 单密钥全 32/32，2^121 时间 / 2^120 存储（2026，首个全轮攻击） |
| Trivium | 立方攻击 845/1152，复杂度 <2^56（2025） |
| Ascon-128 | 条件立方 7/12，2^103.9 |
| SHA-256 | 实用碰撞 38/64，2^54.8；39/64 估计 2^108.8 |
| SM3 | 实用碰撞 23/64，2^54.5（2026） |

> 这些是“文献/索引中的最佳记录”，不是本平台已经复现的结果；`verified` 语义见 `docs/benchmark-curation.md`。

## 3. 快速开始

> 需要 Python 3.10+。项目已在 `D:\毕设相关\symagent` 建好虚拟环境。

```powershell
cd D:\毕设相关\symagent
.\.venv\Scripts\activate

# 安装为可编辑包（只需一次）
pip install -e .

# 1) 初始化数据库并导入知识库
symagent init

# 2) 用官方测试向量校验算法实现
symagent verify

# 3) 一键演示：导入 + 校验 + PRESENT 1..4 轮差分特征搜索
symagent demo

# 4) 启动 Web 面板
symagent web
# 浏览器打开 http://127.0.0.1:8000
# 研究上下文/图谱/记忆/契约：http://127.0.0.1:8000/research
# 文献抽取候选：http://127.0.0.1:8000/candidates
# 评测/评分卡：http://127.0.0.1:8000/eval
# 差分挑战：http://127.0.0.1:8000/games
```

常用命令：

```powershell
symagent status                          # 交接巡检：统计/后端/最近实验/告警
symagent graph --focus cipher:sm4 --depth 2   # 知识图谱邻域/出处链
symagent graph --focus cipher:gift --mermaid  # 导出 Mermaid
symagent gaps --out docs/research-gaps.md     # 缺口雷达：核验/实验/标准/文献
symagent context --cipher sm4 --method differential  # LLM 知识包
symagent memory-sync                     # 从实验/计划提炼研究记忆
symagent memory --cipher sm4             # 查看相关记忆
symagent contract-check 49               # 声明契约/证据覆盖检查
symagent kb-extract --paper eprint-2026-1563 --engine heuristic --apply  # 抽取候选
symagent kb-candidates                   # 查看待核验候选
symagent scorecard --out docs/scorecard.md  # 研究就绪度评分卡
symagent agent-sessions                     # 查看持久化 Agent 会话
symagent agent-show 3                       # 查看消息轨迹
symagent agent-compact 3                    # 压缩旧工具输出
symagent agent --session 3 --goal "继续..." # 恢复会话
symagent agent-eval --suite offline         # Agent 离线评测（无需 Key）
symagent agent-eval --suite live --limit 2  # 真实 LLM 任务（可选）
symagent agent-eval --suite blind            # 仅 oracle 的盲测接口
symagent agent-ablation --repeat 1           # 上下文/记忆/契约消融
symagent game-start --game differential --rounds 4 --threshold -16  # 差分挑战
symagent game-start --game tkr --cipher present --rounds 3 --key-bits 16  # scaled TKR
symagent game-replay <id> --trials 3        # 新 key 独立重放
symagent game-list                          # 查看挑战会话
symagent db-audit                        # 数据库完整性/重复/孤儿/FTS/索引审计
symagent db-audit --fix-indexes --fix-stale --fix-fts --optimize --vacuum
                                          # 安全维护（不删除论文/攻击/计划/证据）
symagent experiments-backfill             # 为旧 vector-verify 实验补 runs/results 行
symagent db-backup                       # SQLite 在线备份到 data/backups/
symagent doctor --verify --out docs/validation.md # DB + validate + 实跑测试向量综合体检
symagent doctor --strict                 # warning 也返回非零，适合 CI
symagent paper-add --title "论文标题" --authors "作者" --year 2026 --url "https://..." --ingest
symagent paper-enrich --limit 20          # Crossref 精确标题匹配，dry-run 补 URL/摘要
symagent paper-enrich --limit 20 --apply --ingest
                                          # 写入 enrichment.yaml 并导入
symagent update --limit 10 --ingest      # 自动更新官方源文献草稿
symagent literature-backfill --start-year 2024 --end-year 2026 --prune --ingest
                                          # 回填 2024–2026 文献，去重并导入
symagent coverage --out docs/kb-coverage.md
                                          # 年度/方向覆盖统计与近年缺口
symagent frontier --since 2025-01-01     # 按方向生成最新文献雷达
symagent explore --live --run-pilot 1    # 生成跨方向假设，跑一个 proxy pilot
symagent llm                             # 查看当前 LLM 提供商/模型
symagent llm --test                      # 测试 DeepSeek/OpenAI 等连通性
symagent usage                           # 查看 LLM token 使用统计
symagent agent --autonomous --max-tool-rounds 10  # LLM 自主建模/验证一轮
symagent plans                            # 查看 LLM/人工研究计划
symagent plan-approve <id>                # 审批 LLM 计划
symagent plan-run <id>                    # 执行结构化计划并写证据
symagent plan-scaffold <id>               # 为 needs_model 计划生成模型骨架
symagent plan-fill <id> --run --attempts 2 # LLM 填写骨架并执行/修复（有时间/token 预算）
symagent plan-run-approved --limit 5   # 批量执行已审批计划
symagent plan-from-gaps --limit 6      # 按 gap radar 生成 needs_model 计划
symagent evidence-verify --all         # 校验证据文件 sha256/不可变快照/本地签名
symagent evidence-sign --all           # 为历史证据补本地 HMAC 签名
symagent experiments-summary           # 按算法/方法汇总最佳实验
symagent experiments-summary --out docs/experiments-summary.md  # 生成 Markdown 汇总
symagent experiments-repair            # 修复中断后残留的 running 实验
symagent experiment-replay 31          # 按保存的配置重放实验
symagent experiment-reproduce 35       # 重放并对比关键结果，记录复现证据
symagent novelty 37 --since 2022-01-01 # 多源检查重复/新颖性风险
symagent review 49                      # rubric LLM 审稿（只读）
symagent evidence-export               # 导出证据清单 JSON
symagent loop --limit 20 --run-pilots 1 --hybrid  # 自主循环 + DeepSeek 规划
symagent loop --limit 20 --run-pilots 1 --literature  # 先自动更新文献，再生成假设/跑 pilot
symagent loop --limit 5 --run-pilots 0 --no-fallback --run-approved 1 # 执行已审批计划
symagent campaign-start --title "SM4 gap" --goal "寻找未覆盖的 clustering 结构" --steps 3
symagent campaign-run <slug> --autonomous --steps 1 --timeout 120
symagent campaign-observe <slug>       # 只读分析，不执行
symagent campaign-branch <slug> --branches 2  # LLM 生成 best-of-N 分支
symagent campaign-tree <slug>           # 查看计划树/最佳叶子
symagent capabilities                  # 算法/方法/后端/验证器能力矩阵
.\scripts\autonomy_worker.ps1 -Hours 5     # 手动 5 小时 worker（也可 48）
symagent backends                        # 查看外部求解器/平台是否可用
symagent ciphers                         # 列出算法
symagent standards --algorithm SM4       # 查看算法对应的标准/规范
symagent sbox                            # 查看 S 盒 DU/LAT/逆表属性
symagent cipher present                  # 查看一个算法的结构化档案
symagent benchmarks --cipher present     # 查看某算法的最佳攻击基准
symagent method-cards                    # 列出 26 张 A–K 方法卡
symagent method-cards --slug differential --json
python scripts\bench_search.py --repeat 20  # 检索延迟基准（median/p95）
symagent literature-auto --plan                       # 按知识库缺口生成文献检索计划
symagent literature-auto --sources crossref,arxiv,openalex --out docs/literature-auto-report.md
                                                      # 检索 → 分类 → auto.yaml → ingest
symagent teacher-audit --out docs/teacher-kb-gaps.md  # 老师四子库严格覆盖审计
symagent platform-gaps --out docs/platform-gaps.md   # 平台能力/方法覆盖/求解层缺口审计
symagent attack-cost --attack <id>                  # 攻击记录 → Data/Time/Memory 估算
symagent attack-cost --cipher present --probability-log2 -62 --key-bits 80 --block-bits 64 \
  --guessed-key-bits 4 --distinguisher-rounds 14 --key-recovery-rounds 2
symagent distinguisher-eval --cipher present --rounds 1 --method differential \
  --input-diff 0b00000000000000 --output-diff 4000000000000000 --samples 20000
symagent distinguisher-eval --cipher present --rounds 1 --method linear \
  --input-mask 00b0000000000000 --output-mask 2000000000000000 --samples 20000 --record
symagent discover --cipher present --method differential --max-rounds 2 --samples 20000
                                          # 搜索 trail → 独立复核 → fresh-key 统计确认
symagent integral-eval --cipher present --rounds 7 --active-bits 0-15
                                          # 经验积分区分器：跨密钥/基值取平衡位交集
symagent aes-attack --mode distinguish --rounds 3 --trials 3 --seed 1
                                          # AES 3 个完整轮积分区分器：1 活跃字节 → 16 字节平衡
symagent aes-attack --rounds 4 --sets 3 --seed 42
                                          # AES-128 4 轮 Square 积分密钥恢复（末轮+主密钥，独立复核）
symagent aes-attack --mode plan --rounds 5
                                          # 5+ 轮边界/复杂度规划（当前 not_implemented，明确不覆盖全轮）
symagent aes-attack --rounds 4 --sets 3 --seed 42 --record
                                          # 写实验/报告/证据（含专用 integral-key-recovery 契约）
symagent division-search --cipher present --rounds 6 --active-bits 0-15 --bits 0-7
                                          # bit-based division property
symagent impossible-check --cipher present --rounds 3 --search-single-bit
                                          # 搜索/证明不可能差分
symagent search --cipher lea --method differential --rounds 3
                                          # LEA/CHAM/SPARX ARX beam search
symagent search --cipher tea --method differential --rounds 1
symagent search --cipher clefia --method differential --rounds 2
symagent search --cipher camellia --method differential --rounds 2
symagent search --cipher gimli --method differential --rounds 4
symagent search --cipher grain-128 --method differential --rounds 16
symagent search --cipher trivium --method differential --rounds 70
symagent search --cipher zuc --method differential --rounds 1
symagent search --cipher sha3 --method differential --rounds 1
                                          # 结构/reduced-round 模型；结果带 model_boundary
symagent empirical-diff --cipher clefia --samples 200
symagent empirical-diff --cipher chacha20 --samples 200
symagent empirical-diff --cipher sha3 --variant SHA3-256 --samples 200
symagent hash-diff --algorithm md5 --message 0000000000000000 \
  --diff 0000000000000000 --samples 100 --target 00000000000000000000000000000000
symagent hash-modify --block <128 hex chars> --step 0 --target-b 12345678
                                          # MD5 单步消息修改
symagent key-recovery-plan --cipher present --rounds 4 --recovery-rounds 1 --key-bits 80
                                          # trail → 密钥恢复成本规划
symagent boomerang-search --cipher present --upper-rounds 3 --lower-rounds 3
symagent dl-search --cipher present --differential-rounds 2 --linear-rounds 2
symagent find "PRESENT linear"           # FTS5 全文检索知识库
symagent validate                        # 检查知识库数据质量
symagent kb-report --out docs/kb-report.md  # 字段完整性/维护视图
symagent component-check --out docs/component-check.md  # 组件结构/DDT/LAT
symagent verify --record                 # 校验向量并记录 baseline 实验
symagent paper-abstracts --limit 100 --apply --ingest  # OpenAlex 补缺失摘要
symagent inbox                           # 查看待分类的文献草稿
symagent datasette --port 8001           # Datasette SQL 探索/CSV/facets
symagent export --out data\exports\benchmarks.csv   # 导出 CSV 给 Excel/论文
symagent methods                         # 查看已实现/计划中的搜索方法

# 从 ePrint 检索候选论文（生成草稿，人工分类）
python scripts\search_eprint.py "SM4 linear" --limit 5 --append-draft kb\literature\inbox.yaml
symagent search --cipher present --rounds 4 --timeout 60
symagent search --cipher present --rounds 5 --engine cpsat --timeout 60
symagent search --cipher present --rounds 2 --engine milp --timeout 30
symagent search --cipher present --method linear --rounds 4 --timeout 30
symagent research --cipher gift --max-rounds 4 --timeout 30
symagent research --cipher gift --method linear --max-rounds 7 --timeout 60
symagent research --cipher simon --max-rounds 8 --timeout 30 --engine cpsat
symagent research --cipher sm4 --max-rounds 4 --timeout 60 --engine cpsat
symagent hull --cipher gift --rounds 4 --max-trails 5 --timeout 60
symagent hull --cipher simon --rounds 8 --max-trails 4 --timeout 60
symagent hull --cipher present --rounds 5 --max-trails 20 --same-weight --record
symagent hull --cipher sm4 --rounds 5 --max-trails 4 --same-weight --record
symagent hull --cipher present --method linear --rounds 5 --max-trails 20 --same-weight --endpoint-attempts 5 --record
symagent gpu
symagent sample --cipher gift --rounds 4 --input-diff 0000f60000000000 --output-diff 4400220010000000 --samples 1000000 --record
symagent search --cipher present --rounds 3 --input-diff 0000000000090000 --output-diff 0000400400004004
symagent compare --max-rounds 5 --timeout 30
symagent compare --max-rounds 2 --engines sat,cpsat --timeout 20 --record   # SAT vs CP-SAT 交叉验证
symagent compare --max-rounds 3 --engines sat,cpsat,smt --timeout 30 --record # 三后端交叉验证
symagent compare --max-rounds 3 --engines sat,cpsat,milp --timeout 30
symagent arx --variant SPECK32/64 --rounds 5 --beam 20 --candidates 80
symagent research --cipher present --max-rounds 5 --engine cpsat --timeout 60
symagent experiments                     # 列出实验
symagent experiment 1                    # 查看实验详情
symagent agent --offline                 # 离线研究循环
symagent mcp                             # 启动 MCP stdio server（OpenCode/Codex）
```

## 4. 目录结构

```
symagent/
├─ configs/platform.yaml        # 平台配置（LLM、求解器、Web）
├─ kb/                          # 知识库（YAML 唯一事实源）
│  ├─ ciphers/                  # 算法、组件、测试向量
│  ├─ literature/index.yaml     # 文献与类别 A–K
│  ├─ benchmarks/               # 最佳攻击记录 + candidates.yaml（待核验抽取候选）
│  ├─ code/templates.yaml       # MILP/SAT/CP/智能体参考仓库
│  ├─ terms.yaml                # 中英术语/方法别名（检索扩展）
│  └─ tasks.yaml                # 毕设任务看板
├─ src/symagent/
│  ├─ ciphers/                  # AES/SM4/SPECK/PRESENT 参考实现
│  ├─ analysis/                 # SAT 差分模型、搜索注册表
│  ├─ research/                 # 实验流水线、报告生成、context.py（知识包）
│  ├─ agent/                    # 工具调用智能体（OpenAI-compatible）
│  ├─ graph.py                  # 知识图谱 + 缺口雷达
│  ├─ memory.py                 # 研究记忆
│  ├─ contracts.py              # 声明契约/证据门
│  ├─ kb_extract.py             # 文献结构化抽取候选
│  ├─ scorecard.py              # 研究就绪度评分卡
│  ├─ game.py / game_controller.py  # 安全游戏 client + 独立 controller
│  ├─ ablation.py               # 上下文/记忆/契约消融
│  ├─ web/                      # Flask 面板（/research、/candidates、/eval、/games）
│  ├─ db.py / kb.py / cli.py
├─ data/                        # SQLite、路径 JSON、报告（不提交 git）
├─ workspace/                   # 智能体工作区
├─ tests/                       # 单元测试
└─ docs/                        # 架构、任务分解、论文提纲、参考文献
```

## 5. 自动研究循环

```text
┌────────────┐     ┌────────────┐     ┌────────────┐     ┌────────────┐
│  Planner   │ ──▶ │  Executor  │ ──▶ │  Verifier  │ ──▶ │  Contract  │
│ 知识包/图谱│     │ SAT/MILP   │     │ 独立复核   │     │ 声明/证据门│
└────────────┘     └────────────┘     └────────────┘     └────────────┘
       ▲                                                        │
       │            ┌────────────┐     ┌────────────┐          │
       └────────────│  Memory    │◀────│  Recorder  │◀─────────┘
                    │ 经验/教训  │     │ DB + 报告  │
                    └────────────┘     └────────────┘
```

- **Planner**：读取知识包/图谱/记忆，选择目标轮数与目标函数；
- **Executor**：构建 SAT/MILP/SMT/CP 模型并求解；
- **Verifier**：重新计算 DDT/LAT 概率、pLayer/线性层传播、模加概率，拒绝“求解器说对但其实不对”；
- **Contract**：检查复核/证据/基准/novelty/复现/越界文本，决定能写什么；
- **Recorder**：把配置、模型、路径、概率、耗时、复核结论写入 SQLite，并生成 Markdown 报告；
- **Memory**：从实验/计划/reflection 提炼 result/lesson/decision，供下一轮检索。

详细设计见 [`docs/auto-research.md`](docs/auto-research.md)。

## 5.1 LLM 研究核心（本轮新增）

平台现在把 LLM 的“研究上下文”显式化为五层：

| 层 | 模块 | 作用 |
| --- | --- | --- |
| 知识组织 | `graph.py` | 算法/文献/攻击/标准/实验/计划/假设/能力 + provenance 边；缺口雷达 |
| 方法知识 | `kb/methods/` + `method_cards` | 26 张可执行方法卡：适用条件、复杂度、建模、复核、陷阱、工具、论文 |
| 知识加载 | `research/context.py` | 预算受限知识包：档案、方法卡、已验证基准、缺口、记忆、文献、标准、契约 |
| 统计复核 | `distinguisher.py` | 差分/线性 fresh-key 两半验证；confirmed/candidate/inconclusive；可写入实验/证据 |
| 经验复用 | `memory.py` | 从实验/计划/reflection 提炼 result/lesson/decision |
| 声明边界 | `contracts.py` | 独立复核、证据、基准、novelty、复现、越界文本检查 |
| 知识增长 | `kb_extract.py` | 摘要→攻击记录候选→人工核验，永不自动 verified |
| 评测 | `evals.py` + `scorecard.py` | 离线确定性检查、真实 LLM 只读任务、平台就绪度评分 |

工作流：

```text
用户目标 → get_research_context + get_method_card + get_research_memory
        → campaign/plan → 求解器 → 独立模型复核 → 统计复核（fresh-key）
        → 实验/报告 → contract-check → novelty/review → reflection
        → memory-sync → 下一步
```

详见 [`docs/llm-research-core.md`](docs/llm-research-core.md)、[`docs/knowledge-graph.md`](docs/knowledge-graph.md)、[`docs/research-context.md`](docs/research-context.md)、[`docs/research-memory.md`](docs/research-memory.md)、[`docs/claim-contracts.md`](docs/claim-contracts.md)、[`docs/kb-extraction.md`](docs/kb-extraction.md)。

平台工程评测：`symagent scorecard --out docs/scorecard.md`，当前总分 92.72/100（KB、证据、广度、LLM 核心四维；具体分项见报告）。这是就绪度，不是安全性指标；广度含 vector-verify 基线，证据维度只统计密码分析实验。

## 6. 知识库怎么加

以算法为例，在 `kb/ciphers/` 新建 YAML：

```yaml
cipher:
  slug: my-cipher
  name: MyCipher
  family: block
  structure: SPN
  block_bits: 64
  key_bits: 128
  rounds: 20
  verified: false
  description: "..."
  spec:
    round_function: "..."
variants:
  - {name: MyCipher-128, block_bits: 64, key_bits: 128, rounds: 20}
components:
  - kind: sbox
    name: MyCipher S-box
    spec: {bits: 4, table: [12, 5, 6, 11, 9, 0, 10, 13, 3, 14, 15, 8, 4, 7, 1, 2]}
test_vectors:
  - variant: MyCipher-128
    key_hex: "..."
    plaintext_hex: "..."
    ciphertext_hex: "..."
    source: "..."
    verified: false
```

然后：

```powershell
symagent ingest
symagent verify          # 如果平台有该算法实现，会自动更新 verified
```

基准攻击记录放在 `kb/benchmarks/*.yaml`，文献放在 `kb/literature/index.yaml`。**没有核验的记录必须写 `verified: false` 并在 `notes` 里说明待补。**

## 7. 数据与路径

- 数据库：`data/symagent.sqlite3`
- 路径 JSON：`data/artifacts/<experiment-slug>/round-<r>.json`
- Markdown 报告：`data/reports/<experiment-slug>.md`
- 智能体工作区：`workspace/`
- 原始任务 PDF：`docs/source/智能体对称密码分析与设计领域知识库搭建的基本任务分解.pdf`

C 盘空间紧张，所有运行数据默认都写到项目目录（D 盘）。如需改路径，设置环境变量 `SYMAGENT_DATA` / `SYMAGENT_DB`。

## 8. 配置 LLM 智能体（可选）

复制 `.env.example` 为 `.env`，或在 PowerShell 中设置：

```powershell
$env:SYMAGENT_LLM_BASE_URL="https://api.deepseek.com/v1"
$env:SYMAGENT_LLM_API_KEY="sk-..."
$env:SYMAGENT_LLM_MODEL="deepseek-chat"
symagent agent --goal "先查 PRESENT 的已知差分记录，再决定是否跑 4 轮搜索并写入实验库。"
```

也支持本地 Ollama（`http://127.0.0.1:11434/v1`）或其他 OpenAI-compatible 服务。没有配置 Key 时，`symagent agent` 会自动退化为离线研究循环。

## 9. 参考项目

- **CryptoSMT** — SAT/SMT 对称密码分析框架：<https://github.com/kste/cryptosmt>
- **CLAASP** — 自动生成 MILP/SAT/SMT/CP 模型：<https://github.com/ranea/CLAASP>
- **YAARX** — ARX 差分分析工具箱：<https://github.com/vesselinv/yaarx>
- **Grain of Salt** — 流密码 SAT 建模：<https://github.com/msoos/grain-of-salt>
- **DKG** — 双层知识图谱 + LLM 抽取 + 闭环分析：<https://eprint.iacr.org/2026/2838>
- **MechCrypto** — 任务契约 + 类型化 provenance + 独立验证门：<https://eprint.iacr.org/2026/3050>
- **CryptanalysisBench** — 安全游戏 + 自动验证的 LLM 密码分析基准：<https://arxiv.org/abs/2607.18538>
- **KryptoPilot** — 细粒度知识增强 + 持久 workspace + 成本路由：<https://arxiv.org/abs/2601.09129>
- **Pilot–Sailor** — LLM 提命题/证明计划 + proof assistant 验证门：<https://eprint.iacr.org/2026/1687>
- **AlphaEvolve / PHILOX–THREEFRY** — LLM 进化式区分器发现：<https://eprint.iacr.org/2025/2161>
- **zero / mpt / splitandcancel / Boomerang / Autoguess** — 积分、回旋镖、MitM/猜测基自动化工具
- **Generic key recovery (ePrint 2024/288)** — 区分器到外围密钥恢复的自动拼接与复杂度核算
- **OpenCode / Codex CLI** — 工具调用型编码智能体的交互与沙箱设计参考
- **The AI Scientist / Agent Laboratory** — 自动科研流水线与 human-in-the-loop 设计参考

完整列表见 [`docs/references.md`](docs/references.md)。可改装项目的接入建议见 [`docs/integrations.md`](docs/integrations.md)（Datasette、Zotero MCP、arxiv-mcp-server、CLAASP 等）；同方向平台对比见 [`docs/related-platforms.md`](docs/related-platforms.md)（CryptoSMT、CLAASP、AlphaEvolve、KryptoPilot、CryptanalysisBench）。

## 10. 论文写作策略

- **有结果**：结果章写“在 PRESENT/SPECK 等目标上，平台自动搜索到的差分/线性路径与文献对比”，并明确复核与局限性；
- **无结果**：论文主线写“面向对称密码自动研究的领域知识库与多智能体平台”，章节包括需求分析、架构设计、数据库与知识建模、求解器接口、实验流水线、可视化、工程评测与案例分析。

提纲见 [`docs/thesis-outline.md`](docs/thesis-outline.md)，任务分解见 [`docs/task-plan.md`](docs/task-plan.md)。交接/续作请先读 [`docs/handover.md`](docs/handover.md)。
