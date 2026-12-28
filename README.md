# SymAgent · 智能体对称密码分析与自主研究平台

> **一句话说出你的研究目标，让 AI 自动检索知识库、自主规划多步求解方案、调用密码分析工具并输出可复核证据报告。**
> 覆盖 **130 个已核验算法（311 组官方 KAT 100% 通过）**、**602 篇结构化文献（602/602 篇 100% 可运行复现）**、**101 项国际/国密标准**、**341 条攻击基准（100% 绑定论文出处、区分器轮数与积分平衡位 100% 完整）**、**56 张可执行方法卡（42 项已实现）**、**78 个代码/求解器模板**、**663 套 `SKILL.md` 技能包**、**18 个统一 SPN / 26 个 CipherDAG 形式化求解器（4 格式导出 + 形式化 UNSAT 证明）**、**19 个真实 8-bit S 盒 FWHT+ANF 审计器**、**SPN Hull 聚类 / Rebound / MitM / Fresh-Key 实测引擎**、**交互式攻击轮数总览（`/attack-rounds`）与全论文知识图谱（`/graph`）**、**78 个 Agent 工具** 与 **19 个原生 MCP 2.0 工具**。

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
symagent doctor                     # 体检：数据库 / 知识库 / 130 算法 311 组测试向量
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
2. **🎛️ 可视化操作工作台（Web `/workbench` & `/attack-rounds`）**：鼠标点选运行 **130 算法 KAT 验签**、**26 预设 CLAASP `CipherDAG`** 差分/线性/雪崩分析、**4 格式形式化模型编译与一键下载**（`.cnf` / `.smt2` / `.lp` / `.mzn`）、**SPN Hull 聚类 / Rebound 回弹 / MitM / 新鲜密钥实测 / 19×8-bit S 盒审计 / 形式化 UNSAT 证明**、`sboxU` 4-bit S 盒对比与仿射等价判定、**602 篇论文一键复现**、**130 算法攻击轮数与论文出处交互总览（支持 CSV/JSON 导出）** 与跨语种语义检索。
3. **⌨️ 命令行工作台（Web `/console` · 任意页面 `` Ctrl+` `` · 本地终端）**：网页内嵌安全终端与本地 `symagent` CLI（含 `spn-hull`、`rebound`、`mitm-dag`、`empirical-verify`、`audit-sboxes-8bit`、`dag-prove`、`attack-frontier` 等子命令）完全一致，随时无缝切换。

---

## 📊 平台核心能力全景

| 维度 | 当前实测规模 | 代表能力与模块 |
| --- | --- | --- |
| **参考算法动物园** | **130/130 算法 · 311/311 KAT** | 完整覆盖 **NIST LWC 10/10 决赛算法**（Ascon/Elephant/GIFT-COFB/Grain-128AEAD/ISAP/PHOTON-Beetle/Romulus/SPARKLE/TinyJAMBU/Xoodyak）、**CAESAR 全优胜组合**（AEGIS-128L/Deoxys-II/MORUS/OCB3/Ascon/ACORN）、**eSTREAM 100% 最终组合**（HC-128/Rabbit/Salsa20/SOSEMANUK/Grain/MICKEY/Trivium）、AES/SHA-3/NESSIE/国密/GOST/经典里程碑及现代低延迟/ZK/FHE（PRINCEv2/QARMAv2/Orthros/KLEIN/Monolith/Poseidon/GMiMC/Kreyvium 等，详见 [130 算法攻击轮数与论文出处总表](docs/cipher_attack_rounds.md) 与 Web `/attack-rounds`） |
| **自动化求解与导出** | **18 SPN · 26 CipherDAG · 4 格式** | `CipherDAG`（含 `AND`/`SHIFT`/`ROT`/`ADD`/`SBOX`/`LINEAR`）精确差分/精确线性（Wallén 自动机）/完备 CP-SAT 不可能差分与零相关形式化证明；一键导出并实时验证 DIMACS CNF（PySAT）/ SMT-LIB2（Z3）/ CPLEX LP / MiniZinc |
| **高级分析与审计引擎** | **27 个引擎 · 19×8-bit S 盒** | **通用 SPN 差分/线性壳聚类（`spn_hull`）**、**自动化 Rebound/Super-Sbox 入站求解（`rebound_analyzer`）**、**CipherDAG MitM/Biclique（`mitm_analyzer`）**、**Fresh-Key 差分/DL/回旋镖实测校准（`empirical_verifier`）**、**19 个真实 8-bit S 盒 FWHT+Möbius ANF 审计**、`sboxU` 4-bit 仿射等价、AlphaEvolve 进化区分器与 5 项盲测发现基准（5/5） |
| **知识库与论文复现** | **602 文献 · 602/602 复现 · 663 技能** | 覆盖 A–K 全方向（含 24 篇 Category I 回弹文献、11 部权威专著教材、2024–2026 顶会前沿）；**101 项国际/国密标准**；**56 张方法卡（42 项已实现）**；**78 个代码/求解器模板**；**602/602 篇 100% 可一键运行复现**；**663 套 `SKILL.md` 技能包**；**全论文语义知识图谱（1,452 节点 / 5,056 边，`/graph` + `docs/paper_knowledge_graph.html`）** |
| **多智能体与 MCP 2.0** | **78 工具 · 19 MCP 工具 · 独立盲审** | 8 角色硬白名单与隔离（`standard`/`clean_room`/`zero_import`）、Web 后台串行队列（`/team`）、**两阶段 SHA-256 不可变首稿盲审（`/reviews`）**、长程自主探索循环（`/missions`）、有界活记忆、全文文献库、异步长程计算、证据链哈希校验与 **MCP Server 2.0（19 工具）** |

---

## 🗂️ 目录结构

```text
symagent/
├─ 启动SymAgent.bat            # Windows 一键双击启动 Web 工作台
├─ configs/                     # platform.yaml / providers.yaml（求解器与 LLM 提供商配置）
├─ kb/                          # 知识库唯一事实源（ciphers / literature / standards / benchmarks / methods / skills）
├─ src/symagent/
│  ├─ ciphers/                  # 130 个官方 KAT 核验参考算法实现
│  ├─ analysis/                 # 差分/线性/SPN壳/Rebound/MitM/实测校准/8-bit S盒/CipherDAG/4格式导出/进化区分器/602 篇复现套件
│  ├─ agent/                    # ReAct 循环、78 工具（27 高级引擎）、枚举自纠、反空转护栏、会话管理
│  ├─ mcp_server.py             # 原生零依赖 MCP Server 2.0（19 工具）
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
- **核心专题**：[科学基准与可复现证据报告](docs/platform_research_benchmarks.md) · [130 算法攻击轮数与论文出处总表](docs/cipher_attack_rounds.md) · [全 602 篇论文知识图谱](docs/paper_knowledge_graph.md) · [多角色团队](docs/team.md) · [有界活记忆](docs/living-memory.md) · [全文库与蒸馏](docs/library-and-distillation.md) · [异步长程计算](docs/async-compute.md) · [CipherLab 借鉴对照](docs/cipherlab-borrowings.md) · [平台能力审计](docs/platform-gaps.md) · [知识库四子库审计](docs/teacher-kb-gaps.md)
- **科学边界**：所有缩减轮、小域与经验采样结论均显式标注 `model_boundary` / `scope_boundary`，不外推为全轮破译；负结果同样入库留痕。
