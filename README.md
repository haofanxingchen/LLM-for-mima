# SymAgent · 智能体对称密码分析与自主研究平台

> **一句话说出你的研究目标，让 AI 自动检索知识库、自主规划多步求解方案、调用密码分析工具并输出可复核证据报告。**
> 覆盖 **175 个已核验算法（408 组官方 KAT 100% 通过）**、**690 篇结构化文献（690/690 篇 100% 可运行复现 + 全库 BibTeX 导出）**、**135 项国际/国密标准**、**423 条攻击基准（100% 绑定论文出处、区分器轮数与积分平衡位 100% 完整）**、**56/56 张可执行方法卡（100.0% 全部已实现）**、**85 个代码/求解器模板**、**751 套 `SKILL.md` 技能包**、**20 个统一 SPN / 28 个 CipherDAG 形式化求解器（4 格式导出 + 形式化 UNSAT 证明）**、**9 大可调分组密码 TWEAKEY CP-SAT 活跃 S 盒证明器（SK vs TK1/TK2/TK3）**、**24×8-bit & 30×4-bit S 盒与 12 层宽轨迹 MDS 交互审计矩阵（`/sbox-explorer`）**、**Wave-1/2/3 全栈密码分析与 7 大可复现科学基准报告（`/benchmarks-report`）**、**全算法攻击轮数（`/attack-rounds`）、横向对比器（`/compare`）与全论文知识图谱（`/graph`，1,694 节点 / 5,726 边 / 0 孤立）**、**35 个高级 Agent 引擎** 与 **27 个原生 MCP 2.3 工具**。

> 📖 **完整上手手册**：请阅读 [《SymAgent 用户指南》](docs/用户指南.md) —— 安装部署、Web 副驾 / 可视化工作台 / 命令行三种用法、典型研究实战与常见问题排查。

---

## ⚡ 30 秒快速上手（打开即 Web，可视化 + 命令行双模式）

### 1. 首次安装与初始化

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1        # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
pip install -e .

symagent init                       # 初始化 SQLite 并导入 kb/ 知识库（首次必须）
symagent doctor                     # 体检：数据库 / 知识库 / 175 算法 408 组测试向量
```

### 2. 启动使用

- **双击即开 Web（Windows）**：双击仓库根目录 [启动SymAgent.bat](启动SymAgent.bat)，自动启动服务并在浏览器打开 `http://127.0.0.1:8000`。
- **命令行一键打开 Web**：直接运行 `symagent`（无参数）或 `symagent web`（加 `--no-browser` 不自动弹窗）。
- **纯命令行工作**：

```powershell
symagent quickstart                 # 查看实时规模与常用示例
symagent ask "帮我全面分析 SPECK32 的差分、线性与进化区分器，并导出 SAT CNF 和 SMT-LIB2 模型"
symagent ask "对比 PRESENT 和 GIFT 的 S 盒分支数、回旋镖均匀度与仿射等价性"
symagent ask                        # 进入交互式多轮副驾（输入 1/2/3 一键追问）
```

> **离线可用 & LLM 自动升级**：不配置任何 API Key 时，智能副驾自动使用内置自主规划与求解引擎（`local` 模式）零配置运行；复制 `.env.example` 为 `.env` 填入 DeepSeek / OpenAI / Qwen / Ollama Key 后，`auto` 模式自动切换为完整 LLM ReAct 智能体。

---

## 🧩 三大一体化工作模式

1. **✨ 智能副驾（Web `/copilot` · CLI `symagent ask`）**：自然语言描述目标 → 自动解析算法与意图 → 语义检索知识库 → 规划多步实验 → 调用真实求解器并独立核验 → 输出中文报告（支持一键导出 `.md` 报告与推荐追问）。
2. **🎛️ 可视化操作工作台与交互仪表盘（Web `/workbench` · `/attack-rounds` · `/compare` · `/sbox-explorer` · `/benchmarks-report`）**：鼠标点选运行 **175 算法 KAT 验签**、**28 预设 CLAASP `CipherDAG`** 差分/线性/雪崩分析、**4 格式形式化模型编译与一键下载**（`.cnf` / `.smt2` / `.lp` / `.mzn`）、**9 大可调密码 TWEAKEY CP-SAT 证明**、**Wave-1/2/3 全栈密码分析套件**、**24×8-bit & 30×4-bit S 盒与 12 层宽轨迹 MDS 交互矩阵**、**690 篇论文一键复现与 BibTeX 导出（`/api/bibliography.bib`）**、**175 算法攻击轮数与横向对比器** 与 **7 大可复现科学基准可视化报告**。
3. **⌨️ 命令行工作台（Web `/console` · 任意页面 `` Ctrl+` `` · 本地终端）**：网页内嵌安全终端与本地 `symagent` CLI（含 `spn-hull`、`rebound`、`mitm-dag`、`empirical-verify`、`audit-sboxes-8bit`、`dag-prove`、`wide-trail`、`tweakey`、`cond-cube`、`dfa-cpa`、`quantum-eval`、`hash-collision`、`neural-dist`、`alg-ao`、`export-bibtex`、`attack-frontier` 等子命令）完全一致，随时无缝切换。

---

## 📊 平台核心能力全景

| 维度 | 当前实测规模 | 代表能力与模块 |
| --- | --- | --- |
| **参考算法动物园** | **175/175 算法 · 408/408 KAT** | 完整覆盖 **NIST SP 800-38A–F + ISO 19772 全模式**（GCM/GCM-SIV/GMAC/CMAC/CCM/SIV/EAX/XTS/KW/KWP/OCB2/OCB3）、**NIST SP 800-185 4/4 全套**（cSHAKE/KMAC/TupleHash/ParallelHash）+ FIPS 202 SHAKE128/256 + **NIST SP 800-232 (2025) Ascon-XOF128/Hash256**、**NIST LWC 10/10 + 二轮代表**、**CAESAR 全优胜**、**eSTREAM 100%**、**TLS AEAD 套件**（Camellia-GCM/ARIA-GCM/SM4-GCM）、**KDF/MAC**（HMAC-SHA-1/256/512, HKDF, PBKDF2）、DESX/SHACAL-1/MIBS 及现代 ZK/FHE（Arion/Tip5/Monolith/Poseidon2/PASTA-3 等，详见 [175 算法攻击轮数总表](docs/cipher_attack_rounds.md) 与 `/attack-rounds` · `/compare`） |
| **自动化求解与导出** | **20 SPN · 28 DAG · 9 TWEAKEY** | `CipherDAG` 精确差分/精确线性/完备 CP-SAT 不可能差分与零相关形式化证明；**9 大可调分组密码 TWEAKEY CP-SAT 活跃 S 盒证明（精确复现 Deoxys ToSC 2017 & SKINNY CRYPTO 2016 表）**；一键导出并实时验证 DIMACS CNF（PySAT）/ SMT-LIB2（Z3）/ CPLEX LP / MiniZinc |
| **高级分析与审计引擎** | **35 个引擎 · 24×8b & 30×4b S 盒 · 12 MDS** | **Wave-1**：SPN 差分/线性壳聚类、Rebound/Super-Sbox、CipherDAG MitM/Biclique、Fresh-Key 实测校准、24×8b & 30×4b S 盒交互矩阵（`/sbox-explorer`）；**Wave-2**：12 扩散层宽轨迹 MDS 与 4r CP-SAT、9 密码 TWEAKEY CP-SAT、Ascon/Trivium 条件立方、AES-128 物理 DFA/CPA/SIFA、13 原语后量子 Grover MAXDEPTH；**Wave-3**：MD4 多步修改/SHA-256 中立比特/可扩展二原像/16 叶钻石放牧、Gohr 纯 Python MLP 5r/6r 神经区分器密钥恢复、Courtois-Meier & Meier-Staffelbach 流密码代数与 7 原语 AO/ZK CICO FreeLunch |
| **知识库与论文复现** | **690 文献 · 690/690 复现 · 751 技能** | 覆盖 A–K 全方向；**135 项国际/国密标准**；**56/56 张方法卡（100.0% 全部已实现）**；**85 个代码/求解器模板**；**690/690 篇 100% 可一键运行复现 + 全库 BibTeX（[`docs/bibliography.bib`](docs/bibliography.bib)）**；**751 套 `SKILL.md` 技能包**；**全论文语义知识图谱（1,694 节点 / 5,726 边 / 0 孤立，`/graph` + `docs/paper_knowledge_graph.html`）** |
| **多智能体与 MCP 2.3** | **82 工具 · 27 MCP 工具 · 独立盲审** | 8 角色硬白名单与隔离（`standard`/`clean_room`/`zero_import`）、Web 后台串行队列（`/team`）、**两阶段 SHA-256 不可变首稿盲审（`/reviews`）**、长程自主探索循环（`/missions`）、有界活记忆、全文文献库、异步长程计算、证据链哈希校验与 **MCP Server 2.3（27 工具）** |

---

## 🗂️ 目录结构

```text
symagent/
├─ 启动SymAgent.bat            # Windows 一键双击启动 Web 工作台
├─ configs/                     # platform.yaml / providers.yaml（求解器与 LLM 提供商配置）
├─ kb/                          # 知识库唯一事实源（ciphers / literature / standards / benchmarks / methods / skills）
├─ src/symagent/
│  ├─ ciphers/                  # 175 个官方 KAT 核验参考算法实现（408/408 向量）
│  ├─ analysis/                 # Wave-1/2/3 + TWEAKEY 全栈密码分析引擎（56/56 方法卡）+ 690 篇实时复现套件
│  ├─ agent/                    # ReAct 循环、82 工具（35 高级引擎）、枚举自纠、反空转护栏、会话管理
│  ├─ mcp_server.py             # 原生零依赖 MCP Server 2.3（27 工具）
│  ├─ copilot.py                # 智能副驾引擎
│  ├─ web_console.py            # 可视化工作台 & 网页命令行后端
│  ├─ web_jobs.py               # Web 后台串行任务队列
│  ├─ blind_review.py           # 两阶段不可变首稿独立盲审协议
│  ├─ semantic_search.py        # 离线跨语种语义 + FTS5 混合检索
│  ├─ roles.py / team.py / skills.py / living_memory.py / library.py / async_compute.py / distill.py
│  └─ web/                      # Flask Web 界面（app.py / templates / static）
├─ scripts/                     # 文献补全/分类与数据构建脚本
├─ tests/                       # 自动化回归测试套件（pytest）
├─ docs/                        # 用户指南与平台/知识库审计报告
└─ data/                        # 运行时 SQLite、实验报告与证据（默认 .gitignore 忽略）
```

---

## 📚 文档与工程纪律

- **使用说明**：[《SymAgent 用户指南》](docs/用户指南.md)
- **核心专题**：[7 大科学基准与可复现证据报告](docs/platform_research_benchmarks.md) · [175 算法攻击轮数与论文出处总表](docs/cipher_attack_rounds.md) · [全 690 篇论文知识图谱](docs/paper_knowledge_graph.md) · [全库 690 篇 BibTeX 文献库](docs/bibliography.bib) · [多角色团队](docs/team.md) · [有界活记忆](docs/living-memory.md) · [全文库与蒸馏](docs/library-and-distillation.md) · [异步长程计算](docs/async-compute.md) · [CipherLab 借鉴对照](docs/cipherlab-borrowings.md) · [平台能力审计](docs/platform-gaps.md) · [知识库四子库审计](docs/teacher-kb-gaps.md)
- **科学边界**：所有缩减轮、小域与经验采样结论均显式标注 `model_boundary` / `scope_boundary`，不外推为全轮破译；负结果同样入库留痕。
