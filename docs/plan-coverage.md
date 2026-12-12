# 老师任务分解覆盖对照表

> 对照文件：`docs/source/智能体对称密码分析与设计领域知识库搭建的基本任务分解.pdf`
> 更新时间：2026-12
> 状态：✅ 已覆盖；🟡 有基础档案/部分内容，待补；⬜ 未开始。

## 1. 总体完成度

| 模块 | 要求 | 当前 | 状态 |
| --- | --- | --- | --- |
| 子库一：文献与方法论 | A–K 类文献、综述、教材 | 276 条文献/来源，A–K 全部有 4+ 条目；支持 user/inbox/github | ✅ |
| 子库二：算法与组件参数 | 四类算法规范 + S 盒/线性层/测试向量 | 42 个算法档案、44 条标准/规范、61 个组件、119 组测试向量 | ✅/🟡 |
| 子库三：最佳攻击基准 | 区分器、密钥恢复、Hash 攻击表 | 181 条攻击记录、128 条已核验，42/43 算法至少 1 条；含 4 条 second-preimage | ✅/🟡 |
| 子库四：自动化建模与代码 | MILP/SAT/SMT/CP 模板与仓库 | 47 个模板；PRESENT SAT/CP-SAT/MILP + 线性 CP-SAT；GIFT 差分/线性；SIMON active-AND；SM4 DDT+线性层；SPECK ARX 基线 | ✅/🟡 |
| 平台工程 | 数据库、检索、实验流水线、面板、智能体 | 全部可运行 | ✅ |
| 标准文档库 | FIPS/GB/ISO/RFC/设计规范 | 44 条，部分链接待补 | ✅/🟡 |

### 本轮补充

- 新增 LLM 研究核心：知识图谱（`graph.py`）+ 预算受限知识包（`research/context.py`）+ 研究记忆（`memory.py`）+ 声明契约（`contracts.py`）+ 文献结构化抽取（`kb_extract.py`）。
- 新增中英术语检索：`kb/terms.yaml` 让“差分/聚类/密钥恢复”等中文查询召回英文文献。
- 新增 Web `/research` 页面：知识包、缺口雷达、图谱邻域、研究记忆、声明契约一页展示。
- 新增 agent 工具：`get_research_context` / `get_knowledge_graph` / `get_research_memory` / `check_claim_contract` / `extract_kb_record`；campaign 每步自动契约检查。
- 生成 `docs/research-gaps.md` 与 `docs/knowledge-graph-snapshot.md`：把“该补什么”变成可复现报告。
- 补齐 PDF 算法清单中的 13 个缺失算法：LED、MIDORI、PRINCE、RECTANGLE、TEA、XTEA、SPARX、Alzette、Salsa20、SHA-512、PHOTON、Gimli、Xoodoo。
- 新增 16 条设计规范标准（44 条标准/规范总数）；补 GB/T 32907/32905/33133.1 官方链接。
- 批量计算 9 个 S 盒的逆表/DDT/LAT/DU/非线性度/代数次数；修正 GIFT、RECTANGLE 的 DU 为 6。
- 新增 SHAKE128/SHA3-384/SHAKE256/SHA3-512 最新碰撞记录、Trivium 852 轮弱密钥记录。
- 新增算法详情页的“对应标准/规范”区域。
- 批量补 Hash 测试向量（MD5/SHA-1/SHA-256/SHA-512/SM3/SHA3/SHAKE），并实现 Hash/DES/SIMON 校验适配器；补 TEA/XTEA/GIFT-64/ChaCha20/Salsa20/Camellia/LEA/HIGHT/TWINE/PRINCE/RECTANGLE/LED/CHAM/Piccolo/LBlock/MIDORI/SKINNY/CRAFT/WARP/SPARX/CLEFIA/Alzette/Trivium/Grain-128/ZUC/Ascon/Grain-128AEAD/Gimli/Xoodoo/PHOTON 向量后当前 118/119 组全部通过。
- 新增同方向平台调研 `docs/related-platforms.md`：CryptoSMT/CLAASP/YAARX/zeroPlusPlus/AlphaEvolve/KryptoPilot/CryptanalysisBench/ACTS。
- 新增 ARX 分析：模加 XOR 差分概率的精确 carry DP + SPECK 差分轨迹 beam search（`symagent arx`），带独立复核。
- 新增 OR-Tools CP-SAT 后端：PRESENT 差分特征改用独立 CP 模型（`--engine cpsat`），1–4 轮与 SAT 一致，5 轮约 9s 求得 2^-20。
- 新增 `symagent compare` 与 `docs/engine-comparison.md`：SAT/CP-SAT 逐轮交叉验证，1–4 轮完全一致，5 轮 CP-SAT 胜出。
- 新增 PRESENT 线性特征搜索 `analysis/present_linear.py`：LAT + pLayer 的 CP-SAT 模型，1–5 轮均求得最优（2^-1..2^-8），带相关性符号与独立复核。
- 新增 PRESENT 差分 MILP 后端 `analysis/present_milp.py`：DDT 转移选择器 + 二进制状态位，1–2 轮与 SAT/CP-SAT 完全一致；3 轮起明显变慢。
- 新增文献自助维护：`symagent paper-add` / Web 添加页；`symagent update` 默认从 ePrint + OpenAlex + Crossref + arXiv + GitHub 采集（不接绕过人机验证的爬虫）；`paper-promote` 把草稿提升到 user.yaml；文档 `docs/kb-update.md`。
- 新增 `symagent frontier`：按 10 个方向扫描 2025+ 文献，生成 `docs/frontier.md`；解读与防重复建议见 `docs/frontier-notes.md`。
- CP-SAT 差分特征扩展到 10 轮：PRESENT 10 轮 2^-41、20 个活跃 S 盒、26.65s；SAT 6 轮 30s 超时。作为复现/后端比较，不声称新攻击。
- 新增 `docs/results-summary.md`：区分可写成论文的工程/复现成果与不可声称“首次”的结论。
- 新增 `symagent explore`：Hash↔对称密码的迁移假设矩阵，结合 KB 空白、OpenAlex 最新风险和 proxy pilot，输出 `docs/exploration-plan.md`。
- 新增 GIFT-64 参考实现与 CP-SAT 差分/线性模型：差分 1–5 轮 optimal（5 轮 2^-17），线性 1–7 轮 optimal（7 轮 2^-13），均有独立复核。实验 #13/#15 已入库；详见 `docs/gift-analysis.md`。
- 新增 PRESENT/GIFT 差分与线性 trail 聚类估计：PRESENT 4 轮差分 gap≈0.34 bit；PRESENT 5 轮线性 best=2^-8、sum_sq=2^-15.68、gap≈0.32 bit。
- 新增 GPU 差分采样：GIFT-64 PyTorch 位切片/CUDA，3 轮对齐单 trail，4 轮略高于单 trail；`symagent gpu/sample`。
- 新增连续自主循环：`symagent loop --hybrid` + `autonomy_worker.ps1`（手动/可选）；确定性执行 + DeepSeek 规划下一步；不默认后台跑。
- 新增 LLM 提供商层：DeepSeek 已接通（`deepseek-chat`），`providers.yaml` + gitignored `.env` 支持切换 OpenAI/Moonshot/Qwen/Ollama；`symagent llm --test` 已验证。
- 新增 hybrid 自主循环：`symagent loop --hybrid` 用 DeepSeek 规划下一步；只有 direct pilot 可标 executable，否则自动改为 needs_model。
- 新增 LLM 建模智能体：`agent --autonomous` 可查前沿、读假设、在 workspace 写原型、运行、记录任务；不能直接改 src/。
- 新增计划/证据链：`plans` 与 `evidence` 表；LLM 计划需审批，`plan-scaffold` 生成 workspace 模型骨架；`plan-fill` 让 DeepSeek 自动填写并在失败后修复；`workspace_script` 执行 model.py 并要求 `{ok,result,verification}` JSON 合同；证据包含配置哈希、报告 sha256、git commit、Python/求解器版本。
- 新增 TEA/XTEA 参考实现与 7 组公开测试向量；新增 GIFT-64 参考实现与 3 组向量；`verified_ciphers` 升到 42，测试向量升到 117/117。
- 新增 SIMON active-AND 差分特征 CP-SAT：`analysis/simon_diff.py`；8 轮 weight=18（实验 #31），带结构复核；边界见 `docs/simon-analysis.md`。
- 新增 SM4 差分特征：8-bit DDT + 32-bit 线性层 CP-SAT；4 轮 weight=6（实验 #37），带 DDT/L/x4 复核；边界见 `docs/sm4-analysis.md`。
- 新增 `differential-characteristic` direct pilot：PRESENT/GIFT/SIMON/SM4/SPECK 可直接跑差分基线，减少 fallback。
- 新增 `sample --record`：GIFT 固定差分 Monte Carlo 也写 experiments/报告/证据；`plan-run sample` 走同一路径。
- 新增 `experiment-replay`：从 `config_json` 重放 research/hull/sample 实验，并记录 `replay_of`。
- 新增证据完整性：`evidence-verify --all` 重算 sha256；报告/生成代码复制到 `data/evidence/` 不可变快照；记录 `git_dirty` 与源码树哈希。
- 新增计划治理：spec 字段/范围校验、`plan-fill --max-seconds/--max-tokens`、`plan-run-approved` 批量执行已审批计划；workspace 执行环境剔除密钥变量。
- 新增复现检查：`experiment-reproduce` 重放并对比轮数/概率/下界/gap/活跃盒/输入输出差分，写 `reproduction_check` 证据。
- 新增证据清单：`evidence-export` 导出 payload/路径/sha256/关联对象/完整性状态，清单自身也有 sha256。
- 新增自主循环执行边界：`loop --run-approved 1` / worker `-RunApproved`，只执行人工审批过的计划。
- 2026-12-11 收口：`gaps` 缺口雷达清零。补齐 10 个算法的 33 条概率/相关字段（GIFT/AES/ChaCha20/CHAM/LEA/PRESENT/SIMON/SKINNY/SPARX/SPECK），概率类 73/73；GIFT 差分 hull 跑到 19 轮，清除最后的 `platform_behind_benchmark`；Salsa20 增加 eSTREAM 256-bit verified 向量，测试向量 118/118。
- 2026-12-11 追加：新增 7 篇 2022–2026 积分/工具论文（What to Guess、On Extending Integral Distinguishers、DCC division-property、Fast MILP、AlgSAT/XoodooSat、Piccolo integral 等）；新增 5 个 GitHub 模板（mpt、MILP Division Property、Fast MILP Division、XoodooSat、XKCP），模板 47 条；新增 8 条攻击记录（含 WARP 21 轮 integral），攻击 181 条（136 verified）；`balanced_bits` 1→6，`access_model` 35→50。

## 2. 模块一：文献 A–K

| 方向 | 类别 | 条数 | 状态 | 备注 |
| --- | --- | ---: | --- | --- |
| 1.1-A 差分及变体 | A | 23 | ✅ | 经典/不可能/截断/旋转异或 |
| 1.1-B 线性/零相关 | B | 9 | ✅ | Matsui、Bogdanov-Rijmen、多维/线性壳 |
| 1.1-C 差分-线性 | C | 8 | ✅ | Langford-Hellman、DL Revisited、DLCT |
| 1.1-D 回旋镖/矩形 | D | 6 | ✅ | 含 impossible boomerang |
| 1.1-E 积分/可分性 | E | 10 | ✅ | Knudsen-Wagner、Todo division property |
| 1.1-F 代数/立方/流密码 | F | 8 | ✅ | Trivium/Grain/ZUC 相关 |
| 1.1-G MitM/不变子空间/相关密钥 | G | 8 | ✅ | Biclique/Invariant/MitM auto-search |
| 1.2-H Hash 模差分碰撞 | H | 14 | ✅ | MD5/SHA-1/SM3/SHA-3 |
| 1.2-I 回弹/Super-Sbox | I | 4 | ✅ | Grøstl/Keccak/Ascon |
| 1.2-J 原像/第二原像 | J | 8 | ✅ | Preimage/Herding/Dithered |
| 1.3-K 设计理论 | K | 16 | ✅ | 宽轨迹/ARX/Sponge |
| 模块四 | MILP/SAT/CP | 42 | ✅/🟡 | 模板/仓库增加，实际可执行代码仍少 |

**结论**：A–K 均有条目，但 B/C/E/G/I/J 的深度不足；论文正文引用时应优先补每类 2–3 篇近五年代表工作。

## 3. 模块二：算法与组件

### 3.1 四类算法覆盖

| 类别 | 老师要求 | 当前 | 状态 |
| --- | --- | --- | --- |
| SPN | AES、PRESENT、GIFT、SKINNY、CRAFT、LED、MIDORI、PRINCE、RECTANGLE | 全部有档案；LED/MIDORI/PRINCE/RECTANGLE 为基础桩 | ✅/🟡 |
| Feistel | DES、SM4、SIMON、TWINE、CLEFIA、Camellia、LBlock、Piccolo、WARP | 全部有档案 | ✅/🟡 |
| ARX | SPECK、LEA、HIGHT、CHAM、TEA/XTEA、SPARX、Alzette | 全部有档案；SPARX/Alzette 待补参数 | ✅/🟡 |
| 流密码 | Trivium、Grain-128AEAD、ZUC、ChaCha20、Salsa20 | 全部有档案 | ✅/🟡 |
| Hash/AEAD | MD5、SHA-1、SHA-256/512、SHA-3/Keccak、SM3、Ascon、PHOTON、Gimli、Xoodoo | 全部有档案；PHOTON/Gimli/Xoodoo 为桩 | ✅/🟡 |

### 3.2 核心字段

| 字段 | 当前 | 状态 |
| --- | --- | --- |
| 分组/密钥长度、总轮数、结构 | 42 个算法均有 | ✅ |
| 单轮函数精确表达式 | 核心算法有，桩算法为概述 | 🟡 |
| 轮密钥加位置、轮常数 | AES/PRESENT/SM4/SPECK 有；其余部分 | 🟡 |
| 密钥编排 | AES/SM4/PRESENT/SPECK 有代码；其余为公式概述 | 🟡 |
| S 盒 + 逆 S 盒 | 28 个 S 盒条目（21 个组件，LBlock 展开为 8 个）已计算逆表；见 `docs/sbox-report.md` | ✅ |
| DDT/LAT、差分均匀度、线性偏差、代数次数 | 28 个 S 盒全部计算；修正了零掩码导致的线性偏差错误；AES/SM4 非线性度 112、DU 4 | ✅ |
| MDS 矩阵/本原多项式 | AES/SM4/PHOTON/CLEFIA 等核心 SPN 有；其余部分 | ✅/🟡 |
| 比特置换/移位常数 | PRESENT/GIFT/SKINNY/TWINE/WARP/CRAFT 已有组件表 | ✅/🟡 |
| 官方测试向量 2–3 组 | 119 组向量全部通过代码校验；AES/DES/SM4/SPECK/SIMON/PRESENT/GIFT-64/TEA/XTEA/ChaCha20/Salsa20/Camellia/LEA/HIGHT/TWINE/PRINCE/RECTANGLE/LED/CHAM/Piccolo/LBlock/MIDORI/SKINNY/CRAFT/WARP/SPARX/CLEFIA/Alzette/Trivium/Grain-128/ZUC/Ascon/Grain-128AEAD/Gimli/Xoodoo/PHOTON/Hash | ✅/🟡 |

**最明显的缺口**：S 盒逆表/DDT/LAT 已补齐 28 个；Xoodoo 仍只有 1 组全零状态参考向量，需补非零状态向量到 2 组。

## 4. 模块三：最佳攻击基准

| 要求 | 当前 | 状态 |
| --- | --- | --- |
| 区分器轮数 | 181 条记录中部分有 | ✅/🟡 |
| 概率/线性相关/积分平衡比特 | 75/181 有概率/相关（概率类 74/74）；`balanced_bits` 已填 9/181 | 🟡 |
| 单/相关密钥、CPA/KPA/CCA | `model` 有单/相关密钥；新增 `access_model` 列，已填 59/181 | 🟡 |
| 密钥恢复 Time/Data/Memory | 多数有；部分为 null | ✅/🟡 |
| Hash 碰撞/原像/第二原像 | 碰撞/原像有；新增 MD5/SHA-1/SHA-256/SHA-512 长消息 second-preimage 记录 | ✅/🟡 |
| 出处 | 每條有 source_slug；部分为索引待核 | ✅/🟡 |

**最明显的缺口**：`probability_log2` 概率类已 73/73，无算法级缺值；`access_model` 59/181、`balanced_bits` 9/181；第二原像已补 4 条长消息记录，但仍缺短消息/专用攻击。

## 5. 模块四：自动化建模与代码

| 要求 | 当前 | 状态 |
| --- | --- | --- |
| MILP：DDT/LAT 凸包、差分/线性/不可能/可分性 | DDT 转移选择器 MILP 已实现（`--engine milp`），1–2 轮与 SAT/CP-SAT 一致；凸包不等式待补 | ✅/🟡 |
| SAT/SMT：ARX 模加、SPN/Feistel 比特级 | PRESENT SAT 已实现；ARX 已实现模加差分精确概率 + SPECK beam search；精确 SAT/MILP 待补 | ✅/🟡 |
| 线性分析：LAT、相关性、线性特征 | PRESENT 线性特征 CP-SAT 已实现，1–5 轮最优 + 独立复核 | ✅ |
| CP：MiniZinc/OR-Tools、综合工具 | OR-Tools CP-SAT 已接入 PRESENT 差分/线性特征（`--engine cpsat`）；MiniZinc 待接 | ✅/🟡 |
| Hash 模差分/消息修改/MitM | 只有文献条目 | ⬜/🟡 |
| 代码仓库 README/commit/运行说明 | `kb/code/templates.yaml` 42 条；新增 sboxU、sboxanalyzer、Boomerang、Automated MITM、Impossible key-recovery、zero、MILP-SPECK、CryptoSMT-Boomerang、CryptoMiniSat/CaDiCaL/Kissat | ✅/🟡 |

**最明显的缺口**：MILP 凸包脚本、ARX 精确 SAT/MILP 模型、MiniZinc 模板还没有可执行代码。当前有 PRESENT 差分 SAT + CP-SAT 双后端完整闭环 + SPECK 差分 DP/beam 基线；模板库已补到 42 条，但多数是候选/参考，不是平台内可直接运行的实现。

## 6. 标准文档库

| 类别 | 当前 | 状态 |
| --- | --- | --- |
| NIST FIPS/SP | FIPS 197/180-4/202/46-3、SP 800-38A/38D/800-232 | ✅ |
| 中国 GB/T / 3GPP | SM4/SM3/ZUC/工作模式、TS 35.221 | ✅/🟡 链接待补 |
| ISO/IEC | 18033-3、29192-2、10118-3、29167-21/22 | ✅/🟡 具体页面待补 |
| IETF RFC | MD5/Camellia/ChaCha20/SM4-TLS | ✅ |
| 设计规范 | SIMON/SPECK/PRESENT/GIFT/SKINNY、LED/MIDORI/PRINCE/RECTANGLE/TEA/SPARX/Alzette/PHOTON/Gimli/Xoodoo | ✅/🟡 链接待补 |

## 7. 平台工程

| 能力 | 当前 | 状态 |
| --- | --- | --- |
| SQLite 数据库 | 知识表 + 实验表 + 标准表 | ✅ |
| FTS5 检索 | 中英文、按类型过滤 | ✅ |
| 数据校验 | `symagent validate` | ✅ |
| KB 完整性 | `symagent kb-report --out docs/kb-report.md` | ✅ 字段覆盖率/按算法缺口 |
| 实验流水线 | PRESENT 差分 SAT/CP-SAT/MILP + 线性 CP-SAT 闭环 | ✅ |
| Web 面板 | 算法/标准/文献/基准/实验/任务/搜索/添加论文 | ✅ |
| Datasette | `symagent datasette` | ✅ |
| MCP | `symagent mcp` | ✅ |
| 智能体 | 工具调用骨架 + 离线模式 + context/graph/memory/contract 工具 | ✅/🟡 在线模式需实测 |
| Agent 会话 | `agent_sessions` + `agent --session` + Web `/agent-sessions` | ✅ 完整消息/恢复/压缩 |
| 文献采集 | ePrint + OpenAlex/Crossref/arXiv + GitHub + user/inbox/github | ✅ |
| 知识图谱 | `graph.py` + `symagent graph/gaps` + Web `/research` | ✅ |
| 研究上下文 | `research/context.py`，预算受限、带 provenance/契约 | ✅ |
| 研究记忆 | `research_memory` 表 + `memory-sync` + agent 检索 | ✅ |
| 声明契约 | 复核/证据/基准/novelty/复现/越界文本检查 | ✅ |
| 文献抽取 | 摘要→候选→`candidates.yaml`，人工核验后入库；自动标记 attacks 重复 | ✅ 10 条（5 promoted/verified / 5 duplicate） |
| 研究评分卡 | `scorecard.py`：KB/证据/广度/LLM 核心四维 | ✅ 91.75/100 |
| 差分挑战 | `game.py` + `game_controller.py`：differential/TKR/IND-CPA，GIFT/PRESENT/SPECK | ✅ 4 轮已知特征 won；controller 独立进程 |
| 上下文消融 | `ablation.py`：baseline/dump/pack/pack_memory/pack_memory_contract | ✅ 10 任务×3 次：22/21/27/27/30 of 30 |

## 8. 建议补的顺序

1. **测试向量**：119 组已通过；Salsa20 已补到 2 组，Xoodoo 仍只有 1 组，继续补非零状态向量；
2. **S 盒**：28 个条目已计算逆表/DDT/LAT/DU/非线性度/代数次数；后续补 8 比特 S 盒的完整 DDT/LAT JSON；
3. **代码模板**：42 条仓库/模板已登记；下一步把 sboxU/sboxanalyzer/Boomerang/MITM/Impossible 工具实际接入 `analysis/`；
4. **概率/相关/积分平衡比特**：概率类已 73/73；继续补 `balanced_bits`（9/181）和 `access_model`（59/181）；
5. **标准官方链接**：GB/ISO/LEA 的稳定 URL；
6. **在线智能体实测**：配置 LLM Key，跑一次“查 KB → 跑实验 → 写报告”的端到端演示。

> 结论：老师计划里的“算法清单”和“标准清单”已经补齐到 42 个算法、44 条标准、61 个组件、119 组向量、275 条文献、47 个代码模板；S 盒逆表/DDT/LAT/代数次数已批量补齐到 28 个条目。算法级缺口雷达已清零；当前主要数据质量边界是 `balanced_bits`/`access_model` 稀疏、Xoodoo 仍只有 1 组向量、MILP 凸包/ARX 精确模型。
