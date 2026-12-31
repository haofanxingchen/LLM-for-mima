# SymAgent · 智能体对称密码分析与自主研究平台

> **一句话说出你的研究目标，让 AI 自动检索知识库、自主规划多步求解方案、调用密码分析工具并输出可复核证据报告。**
> 覆盖 **356 个已核验算法（774 组官方/参考 KAT 100% 通过，含 HCTR2 / AEGIS-128X2 / Ciminion / Neptune / Schwaemm256-128 / Rocca）**、**1,050 篇严格去重结构化文献（1,050/1,050 篇 100% 可运行复现，Tier-1/2 占比 83.3%，含 318 篇 2024–2026 前沿文献）**、**15 份官方 NIST/IETF PDF·RFC 全文归档与 60 张核准知识卡（`/library` 支持拖拽上传 PDF、待审卡提炼与全文攻击轮数 KB Diff 抽取）**、**245 项国际/国密标准**、**691 条 100% 已核验攻击基准（0 条未核验，100% 绑定论文出处、含 20+ 旗舰算法多方法演化曲线 `/attack-rounds`）**、**56/56 张可执行方法卡（100.0% 全部已实现）**、**175 个代码/求解器模板**、**1,116 套 `SKILL.md` 技能包**、**立项前/研究中自主查资料与价值评估闭环（`/research-gate` · `symagent assess-research`：本地 KB + 在线 ePrint/OpenAlex/Crossref/arXiv/DBLP + GRAVEYARD 死路，5 维透明评分与 `GO/PIVOT/BASELINE_ONLY/STOP` 研判）与 AI 首席研究员自主建组统筹台（`/director` · `symagent director`：只需提一个主题，AI 自动查重、按领域动态生成 3–6 名专业研究员、分配任务、实时审阅并在发现重复/缺口时动态增派专家、强制配齐 Clean-Room 核查员并汇总核验研究报告）**、**永久 17 维度深层知识库取证引擎（`symagent kb-audit` / `/db-audit`，17/17 零异常，已接入 GitHub Actions CI）**、**20 个统一 SPN / 40 个 CipherDAG 形式化求解器 + 24 密码跨架构自动化密钥恢复缝合与 ToSC 级差分/线性联合 CP-SAT 寻优 + SVG/LaTeX TikZ 传播图生成（`/key-recovery-lab`，7 合 1 全核验）+ 4 架构自定义密码零代码体检工作台（`/designer`：SPN / ARX / Feistel / 8-bit S 盒）+ ZK/FHE 素域 ($\mathbb{F}_p$) 代数次数/CICO/Gröbner 实验室（`/zk-algebraic-lab`）**、**SymAgent-Eval-40 智能体 8 维消融评测（`/eval-bench`，Config A 25.0% → B 65.0% → C 100.0%，支持 `--live-llm`）**、**DeepSeek V3/R1 全栈深度适配（双模型路由 · `hybrid-deepseek` 混合编排 · Failover 容灾链 · 保 KV 缓存压缩 · `/copilot` 多轮会话续聊 & 内嵌 SVG/TikZ 渲染 · `/team` SSE 流与单步重试 · `/settings` 脱敏配置中心）**、**论文/毕设附录包一键导出（14 文件含 LaTeX `booktabs` 表 + SVG/TikZ 图 + 1,050 BibTeX + SHA-256 清单 `.zip`）、可选 `SYMAGENT_WEB_TOKEN` 鉴权 + 全局 `Ctrl+K` 速跳与 Docker 容器部署**、**21 大可复现科学基准**、**86 个 Agent 工具** 与 **50 个原生 MCP 2.7 工具**。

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
symagent doctor                     # 体检：数据库 / 知识库 / 350 算法 762 组测试向量
symagent kb-audit                   # 17 维度深层知识库真实性、摘要/期刊卫生、语义去重、全平台图谱零孤立与标准时效性核查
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
2. **🎛️ 可视化操作工作台与交互仪表盘（Web `/workbench` · `/designer` · `/key-recovery-lab` · `/zk-algebraic-lab` · `/formal-studio` · `/mode-lab` · `/fpe-lab` · `/sponge-lab` · `/telecom-kdf-lab` · `/quantum-lab` · `/masking-lab` · `/committing-lab` · `/db-audit` · `/attack-rounds` · `/compare` · `/sbox-explorer` · `/tweakey-explorer` · `/arx-explorer` · `/benchmarks-report` · 任意页 `Ctrl+K` 速跳）**：鼠标点选运行 **350 算法 KAT 验签**、**自定义 SPN 密码零代码安全体检（`/designer`）**、**24 算法跨架构密钥恢复缝合 & 差分/线性 Joint CP-SAT 寻优 + SVG/LaTeX TikZ 论文传播图（`/key-recovery-lab`）**、**17 维度深层知识库与全平台图谱取证审计（`/db-audit`）**、**九大实时攻防实验室**、**40 预设 CLAASP `CipherDAG`** 差分/线性/雪崩分析、**4 格式形式化模型实时编译预览与一键下载（`/formal-studio`）**、**14 算法不可能差分与零相关自动证明矩阵**、**1,050 篇论文一键复现与 BibTeX 导出（`/api/bibliography.bib`）** 与 **20 大可复现科学基准可视化报告**。
3. **⌨️ 命令行工作台（Web `/console` · 任意页面 `` Ctrl+` `` · 本地终端）**：网页内嵌安全终端与本地 `symagent` CLI（含 `kb-audit`、`mode-lab`、`fpe-lab`、`sponge-lab`、`telecom-kdf-lab`、`quantum-lab`、`masking-lab`、`committing-lab`、`slide-rx`、`invariant`、`spn-hull`、`rebound`、`mitm-dag`、`empirical-verify`、`audit-sboxes-8bit`、`dag-prove`、`impossible-zc`、`wide-trail`、`tweakey`、`arx-dl`、`connectivity`、`cond-cube`、`dfa-cpa`、`quantum-eval`、`hash-collision`、`neural-dist`、`alg-ao`、`export-bibtex`、`attack-frontier` 等子命令）完全一致，随时无缝切换。

---

## 📊 平台核心能力全景

| 维度 | 当前实测规模 | 代表能力与模块 |
| --- | --- | --- |
| **参考算法动物园** | **356/356 算法 · 774/774 KAT** | 达成 **356 算法前沿全覆盖**（新增 **HCTR2** NIST Accordion 宽分组、**AEGIS-128X2** 双通道 SIMD AEAD、**Ciminion** & **Neptune** ZK 素域置换、**Schwaemm256-128** NIST LWC 决赛 AEAD、初代 **Rocca** 对照）+ **NIST SP 800-38A/B/C/D/E/F 全系列 AES-192 & 后量子 L5 AES-256 套件**、**国密 SM4 全栈**、**GOST R 34.13-2015 全 5 模式**、**3GPP 通信 MAC**、**NIST SP 800-232 Ascon 全系列**、**FIPS 202 SHA-3/SHAKE**、**AEGIS RFC 10032** 及 **ZK/STARK 原语**（详见 [攻击轮数总表](docs/cipher_attack_rounds.md) 与 `/attack-rounds` · `/compare`） |
| **自动化求解与导出** | **20 SPN · 40 DAG · 14 ID/ZC · 9 TWEAKEY** | `CipherDAG` **40 预设**（20 SPN + 20 ARX/AND-RX/Sponge/GFN/Feistel）精确差分/线性与 4 格式导出（`.cnf`/`.smt2`/`.lp`/`.mzn`）；**端到端自动化密钥恢复缝合引擎（`/key-recovery-lab` · `symagent key-recovery`）**；**ZK/FHE 素域 ($\mathbb{F}_p$) 牛顿插值、Hilbert-Macaulay Gröbner F4/F5 + FreeLunch 与小域 CICO-1 求根器（`/zk-algebraic-lab` · `symagent zk-algebraic`）**；14 算法不可能差分/零相关与 9 大可调密码 TWEAKEY CP-SAT 证明器 |
| **高级分析与消融评测** | **51 引擎 · 九大实验室 · Eval-40** | Wave-1–15 全栈引擎 + **九大实时攻防实验室**（`/mode-lab` · `/fpe-lab` · `/sponge-lab` · `/telecom-kdf-lab` · `/quantum-lab` · `/masking-lab` 含真实功耗轨迹 TVLA Welch t-test & CPA 相关性峰 · `/committing-lab` · `/key-recovery-lab` · `/zk-algebraic-lab`）+ **17 维知识库深度取证（`symagent kb-audit`）** + **SymAgent-Eval-40 智能体消融评测基准（`/eval-bench`，Config A 25.0% → B 65.0% → C 100.0%，[消融报告](docs/symagent_eval_ablation.md)）** + **SHA-256 预计算冷启动磁盘缓存（>1,000× 提速）** |
| **知识库与论文复现** | **1,050 文献 · 15 PDF/30 卡 · 685 攻击** | **1,050/1,050 篇严格唯一验证文献 & 3 级深度复现分级（Tier-1/2/3）**（含 318 篇 2024–2026 前沿）；**15 份官方 NIST/IETF 全文文档与 30 张页级蒸馏核准知识卡（`/library`）**；**245 项标准**；**685 条攻击基准（含 20+ 核心算法多方法演化曲线）**；**56/56 方法卡**；**175 模板**；**1,116 套 `SKILL.md`**；**零孤立多维筛选/子图导出知识图谱（`/graph` 支持 Tier/年份/方法/算法筛选与 JSON/DOT 导出，全论文图谱 2,589 节点 / 9,286 边 / 0 孤立；全平台图谱 5,862 节点 / 14,791 边 / 0 孤立）** |
| **AI 自主科研团队与 DeepSeek / MCP 2.7** | **86 Agent 工具 · AI 首席研究员 · 50 MCP** | **AI 首席研究员自主建组/派单/统筹台（`/director` · `symagent director`：提主题自动建组、审阅、动态增派专家、Clean-Room 核查与汇总报告）** + **立项自主查重与科研价值雷达（`/research-gate` · `symagent assess-research`）** + DeepSeek V3/R1 双模型路由与容灾链、`/copilot` 多轮续聊 & 内嵌 SVG/TikZ、`/settings` 配置中心、`/designer` 4 架构自定义密码体检、`/library` PDF 攻击抽取 KB Diff、论文附录 `.zip`（14 文件）、`Dockerfile` 与 **MCP Server 2.7（50 工具）** |

---

## 🗂️ 目录结构

```text
symagent/
├─ 启动SymAgent.bat            # Windows 一键双击启动 Web 工作台
├─ configs/                     # platform.yaml / providers.yaml（求解器与 LLM 提供商配置）
├─ kb/                          # 知识库唯一事实源（ciphers / literature / standards / benchmarks / methods / skills）
├─ src/symagent/
│  ├─ ciphers/                  # 356 个 KAT 核验参考算法实现（774/774 向量）
│  ├─ analysis/                 # Wave-1–19 全栈引擎（含 17 维 kb_freshness_auditor + 4 架构自定义密码审计器 + 九大实时攻防实验室 + 40 CipherDAG）+ 1,050 篇 3 级深度复现套件
│  ├─ agent/                    # ReAct 循环、86 Agent 工具（含 AI 首席研究员统筹、自主立项查重与 51 高级引擎）、DeepSeek 容灾链/缓存压缩、反空转护栏
│  ├─ director.py               # AI 首席研究员：提主题自动查重、动态生成研究员团队、分配任务、实时审阅增派与报告统筹（/director）
│  ├─ prior_art.py              # 立项前/研究中自主查重、5 源在线文献检索与 5 维科研价值评估引擎（/research-gate）
│  ├─ mcp_server.py             # 原生零依赖 MCP Server 2.7（50 工具）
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
- **核心专题**：[20 大科学基准与可复现证据报告](docs/platform_research_benchmarks.md) · [SymAgent-Eval-40 智能体消融评测报告](docs/symagent_eval_ablation.md) · [350 算法攻击轮数与论文出处总表](docs/cipher_attack_rounds.md) · [全 1,050 篇论文知识图谱](docs/paper_knowledge_graph.md) · [全库 1,050 篇 BibTeX 文献库](docs/bibliography.bib) · [多角色团队](docs/team.md) · [有界活记忆](docs/living-memory.md) · [全文库与蒸馏](docs/library-and-distillation.md) · [异步长程计算](docs/async-compute.md) · [CipherLab 借鉴对照](docs/cipherlab-borrowings.md) · [平台能力审计](docs/platform-gaps.md) · [知识库四子库审计](docs/teacher-kb-gaps.md)
- **科学边界**：所有缩减轮、小域与经验采样结论均显式标注 `model_boundary` / `scope_boundary`，不外推为全轮破译；负结果同样入库留痕。
