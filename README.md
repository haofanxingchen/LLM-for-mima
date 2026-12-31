# SymAgent · 智能体对称密码分析与自主研究平台

> **一句话说出你的研究目标，让 AI 自动检索知识库、自主规划多步求解方案、调用密码分析工具并输出可复核证据报告。**
> 覆盖 **380 个已核验算法（822 组官方/参考 KAT 100% 通过，全部标明 5 级使用定位：⭐ 常用 153 / 🔥 热门 87 / ⛔ 废弃 45 / 🕰️ 遗留 56 / 🔬 学术 39，内置机器可调用能力索引 `cipher_action_index`、中文/国际标准别名解析与废弃算法自动迁移顾问）**、**1,050 篇严格去重结构化文献（0 短摘要 · 1,050/1,050 篇 100% 可运行复现 & 100% 规范分类零未分类、2024–2026 零空白缺口子类，Tier-1/2 占比 83.3%，含 318 篇 2024–2026 前沿文献）**、**15 份官方 NIST/IETF PDF·RFC 全文归档与 60 张核准知识卡（`/library`）**、**275 项国际/国密标准（380/380 算法 100.0% 标准关联）**、**832 条 100% 已核验攻击基准（0 未核验、100.0% 概率/模型/积分平衡位覆盖、0 个 2019+ 现代薄覆盖算法、知识库工程就绪度评分卡 100.0/100.0，100% 绑定论文出处，含安全裕度分布柱状图 `/attack-rounds`、全库家族×方法安全热力图 `/heatmap`、一键密码组合安全评估 `/portfolio` 与单算法历年 SOTA 演化 SVG 时间线 `/ciphers/<slug>`）**、**62/62 张可执行方法卡（100.0% 全部已实现）**、**92 条双语密码学术语**、**175 个代码/求解器模板**、**1,116 套 `SKILL.md` 技能包**、**全链路零门槛自动化科研闭环（Wave-22–58）：通用一键全自动密码分析工作台（`/auto-analyze` · `symagent auto 国密SM4`）+ 每日自动科研简报与批量合规审计中心（`/briefing` · `symagent briefing` / `batch-audit`）+ 机器可调用智能选型与别名解析 API（`/api/kb/resolve` · `/api/kb/pick` · `/api/kb/cipher/<alias>/manifest` · `/api/kb/migration/<alias>` · `symagent pick`）+ 380 算法实时加解密与 SAC 雪崩调试器（`/playground` · `symagent playground`）+ 8 大权威组合一键安全评估引擎（`/portfolio` · `symagent portfolio`）+ 一键单算法综合安全体检档案（`/ciphers/<slug>/dossier` · `symagent dossier`）+ 交互式家族×攻击方法安全热力图（`/heatmap` · `symagent heatmap`）+ AI 首席研究员单员 Clean-Room 隔离重试、成本遥测与一键归档课题工作台（`/director`）+ Overleaf 论文草稿自动内嵌 1-to-1 BibTeX 对齐的 SOTA `booktabs` 对比表（`paper_drafter.py`）+ 实时评分卡与一键基线核验（`/scorecard`）+ 首启零配置自动建库 + 全局实时任务/预警铃铛（🔔）+ 智能空白猎手（`symagent gap-hunter`）+ 多论文综述（`/lit-review`）+ 持久科研课题项目工作台（`/projects`）+ 立项自主查重雷达（`/research-gate`）+ 无人值守批量科研流水线（`symagent autopipeline`）**、**永久 17 维度深层知识库取证引擎（`symagent kb-audit` / `/db-audit`，17/17 零异常，已接入 CI）**、**24 个统一 SPN（100% 接入密钥恢复与精确 BCT/DLCT 三明治评估） / 52 个 `CipherDAG`（含 ChiLow-32/ChiChi/Vistrutah/TinyJAMBU/BipBip/SCARF）形式化求解器 + 28 个真实 8-bit S 盒 FWHT/ANF + 11 大 TWEAKEY + 16 算法 ID/ZC 证明器 + 24 个后量子 MAXDEPTH 模型 + 36 密码跨架构自动化密钥恢复缝合 & 精确 BCT/DLCT 三明治评估 + SVG/LaTeX TikZ 传播图（`/key-recovery-lab`）+ 4 架构自定义密码零代码体检（`/designer`）+ ZK/FHE 素域 ($\mathbb{F}_p$) 代数实验室（`/zk-algebraic-lab`）**、**SymAgent-Eval-40 智能体 8 维消融评测（`/eval-bench`，Config A 25.0% → B 65.0% → C 100.0%）**、**DeepSeek V3/R1 全栈深度适配（双模型路由 · `hybrid-deepseek` 混合编排 · Failover 容灾链 · 保 KV 缓存压缩 · 交互式成本模拟器 `/usage` · `SYMAGENT_MAX_COST_USD`/`SYMAGENT_DAILY_BUDGET_USD` 费用熔断护栏）**、**论文/毕设附录包一键导出 + 全局 `Ctrl+K` 速跳与 Docker 部署**、**21 大可复现科学基准**、**99 个 Agent 工具** 与 **67 个原生 MCP 2.9 工具**。

> 📖 **完整上手手册**：请阅读 [《SymAgent 用户指南》](docs/用户指南.md) —— 安装部署、Web 副驾 / 可视化工作台 / 命令行三种用法、典型研究实战与常见问题排查。

---

## ⚡ 30 秒快速上手（打开即 Web，可视化 + 命令行双模式）

### 1. 首次安装与初始化

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1        # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
pip install -e .

symagent init                       # 可选：手动初始化 SQLite；若忘记运行，首次启动 Web/CLI 会自动零配置建库！
symagent doctor --check-cache       # 体检：数据库 / 知识库 / 380 算法 822 组测试向量 / 11 项预计算缓存
symagent kb-audit                   # 17 维度深层知识库真实性、摘要/期刊卫生、语义去重、全平台图谱零孤立与标准时效性核查
symagent gap-hunter                 # 🎯 智能知识库与科研空白猎手（当前 KB 就绪度 100.0%，0 现代薄覆盖算法）
symagent auto 国密SM4               # 🤖 通用一键全自动分析（支持中文简称/标准号/自动匹配全部求解器与迁移建议）
symagent pick --status hot --solver spn_cpsat  # 🧭 按 5 级定位 + 可执行求解器 + 抗量子能力精准选型
symagent briefing                   # 📰 一键生成今日科研健康全景、前沿切入点与废弃迁移警戒简报
symagent batch-audit --ciphers 国密SM4,Triple-DES,MD5  # 📦 批量合规、KAT 与 SAC 雪崩审计（支持 --out-csv / --out-md）
symagent dossier present            # 🛡️ 一键生成单算法综合安全体检档案（KAT/前沿/求解器/BCT-DLCT三明治/Overleaf LaTeX/BibTeX）
symagent playground chilow --sweep 8 # ⚡ 380 算法实时加解密/哈希与单比特翻转 SAC 雪崩调试器
symagent portfolio --preset nist-lwc-finalists # 📊 8 大权威密码组合（NIST LWC/国密/ZK/后量子/5G 等）一键安全审计与 LaTeX 导出
symagent heatmap                    # 🗺️ 查看全库 380 算法家族 × 10 大攻击方法安全热力图（支持 --out-csv / --out-tex）
symagent budget                     # 💰 查看 DeepSeek/LLM 预算护栏与 AI 科研团队行前费用预估
```

### 2. 启动使用

- **双击即开 Web（Windows）**：双击仓库根目录 [启动SymAgent.bat](启动SymAgent.bat)，自动启动服务并在浏览器打开 `http://127.0.0.1:8000`。
- **命令行一键打开 Web**：直接运行 `symagent`（无参数）或 `symagent web`（加 `--no-browser` 不自动弹窗）。
- **纯命令行工作**：

```powershell
symagent recommend-topics           # 🎯 AI 自动挖掘 380 算法×832 攻击空白，推荐今天最值得研究的课题
symagent lit-review --ciphers aes,sm4,ascon --out-tex related.tex --out-bib related.bib  # 📚 多论文综述与 Overleaf LaTeX 对比表
symagent project create "Ascon-AEAD128 安全评估" --ciphers ascon,ascon-80pq               # 📁 创建持久科研课题并导出 SHA-256 .zip 包
symagent director "研究 Ascon-AEAD128 的差分-线性与密钥承诺安全边界" --export-zip data/ascon_bundle.zip
symagent draft-paper 1 --style zh_thesis --out data/ascon_overleaf.zip  # 📑 一键导出 Overleaf 可编译论文包 (.zip)
symagent autopipeline --top 2 --mode local --style zh_thesis            # 🚀 全自动无人值守批量科研流水线
symagent watch add "Ascon-AEAD128 differential-linear"                  # 🔔 课题防撞车监控（支持 `watch schedule`）
symagent inbox triage               # 📥 AI 文献草稿箱智能分诊（相关性评分/查重/自动分类/一键批处理）
symagent kb-sync                    # 🔄 一键同步知识库：导入 + FTS5 + BibTeX + 图谱 + 攻击轮数表 + 17 维审计
symagent ask "帮我全面分析 SPECK32 的差分、线性与进化区分器，并导出 SAT CNF 和 SMT-LIB2 模型"
symagent ask                        # 进入交互式多轮副驾（输入 1/2/3 一键追问）
```

> **离线可用 & LLM 自动升级**：不配置任何 API Key 时，智能副驾自动使用内置自主规划与求解引擎（`local` 模式）零配置运行；复制 `.env.example` 为 `.env` 填入 DeepSeek / OpenAI / Qwen / Ollama Key 后，`auto` 模式自动切换为完整 LLM ReAct 智能体。

---

## 🧩 三大一体化工作模式

1. **✨ 智能副驾（Web `/copilot` · CLI `symagent ask`）**：自然语言描述目标 → 自动解析算法与意图 → 语义检索知识库 → 规划多步实验 → 调用真实求解器并独立核验 → 输出中文报告（支持一键导出 `.md` 报告与推荐追问）。
2. **🎛️ 可视化操作工作台与交互仪表盘（Web `/workbench` · `/playground` · `/portfolio` · `/heatmap` · `/ciphers/<slug>/dossier` · `/scorecard` · `/designer` · `/key-recovery-lab` · `/zk-algebraic-lab` · `/formal-studio` · `/mode-lab` · `/fpe-lab` · `/sponge-lab` · `/telecom-kdf-lab` · `/quantum-lab` · `/masking-lab` · `/committing-lab` · `/db-audit` · `/attack-rounds` · `/compare` · `/sbox-explorer` · `/tweakey-explorer` · `/arx-explorer` · `/benchmarks-report` · 任意页 `Ctrl+K` 速跳与 `?` 快捷键）**：鼠标点选运行 **380 算法实时加解密与 SAC 雪崩调试器（`/playground`）**、**8 大权威密码组合一键安全评估（`/portfolio`）**、**单算法一键安全体检档案（`/ciphers/<slug>/dossier`）**、**全库家族×攻击方法安全热力图（`/heatmap`）**、**自定义 4 架构新密码零代码安全体检（`/designer`）**、**36 算法跨架构密钥恢复缝合（100% 覆盖 24 SPN）& 精确 BCT/DLCT 三明治评估 + SVG/LaTeX TikZ 论文传播图（`/key-recovery-lab`）**、**17 维度深层知识库与全平台图谱取证审计（`/db-audit`，含一键 `kb-sync`）**、**九大实时攻防实验室**、**52 预设 CLAASP `CipherDAG`** 差分/线性/雪崩分析、**4 格式形式化模型实时编译预览与一键下载（`/formal-studio`）**、**16 算法不可能差分与零相关自动证明矩阵**、**1,050 篇论文一键复现与 BibTeX 导出（`/api/bibliography.bib`）**、**全局深/浅主题、表格多列排序与 UTF-8 CSV 导出、多选算法对比托盘与科研收藏夹**及 **21 大可复现科学基准可视化报告**。
3. **⌨️ 命令行工作台（Web `/console` · 任意页面 `` Ctrl+` `` · 本地终端）**：网页内嵌安全终端与本地 `symagent` CLI（含 `kb-audit`、`mode-lab`、`fpe-lab`、`sponge-lab`、`telecom-kdf-lab`、`quantum-lab`、`masking-lab`、`committing-lab`、`slide-rx`、`invariant`、`spn-hull`、`rebound`、`mitm-dag`、`empirical-verify`、`audit-sboxes-8bit`、`dag-prove`、`impossible-zc`、`wide-trail`、`tweakey`、`arx-dl`、`connectivity`、`cond-cube`、`dfa-cpa`、`quantum-eval`、`hash-collision`、`neural-dist`、`alg-ao`、`export-bibtex`、`attack-frontier` 等子命令）完全一致，随时无缝切换。

---

## 📊 平台核心能力全景

| 维度 | 当前实测规模 | 代表能力与模块 |
| --- | --- | --- |
| **参考算法动物园** | **380/380 算法 · 822/822 KAT** | 达成 **380 算法前沿全覆盖**（新增 **Vistrutah-256** 宽分组 TBC、**ChiLow-32 / ChiChi** EUROCRYPT 2025 超低延迟二次 $\chi$ 密码、**QARMAv2-128**、**Poseidon2-BabyBear** STARK 哈希、**ISAP-K-128A / TinyJAMBU-256 / Romulus-H** NIST LWC 变体 + Esch256/Esch384/TurboSHAKE256/COLM/AEZ/Grendel/SCARF/BipBip）+ 全库 **380/380 实时加解密与雪崩调试器（`/playground`）** + **8 大权威组合一键安全评估（`/portfolio`）**（详见 [攻击轮数总表](docs/cipher_attack_rounds.md) 与 `/attack-rounds` · `/heatmap` · `/compare`） |
| **自动化求解与导出** | **24 SPN · 52 DAG · 36 KR · 28 S-box · 11 TK · 16 ID/ZC · 24 PQ** | **24 个统一 SPN（100% 接入密钥恢复缝合与精确 BCT/DLCT 三明治评估）** 与 **`CipherDAG` 52 预设**（新增 `chilow-32`/`chichi-slice`/`vistrutah-slice`/`tinyjambu-step`）精确差分/线性与 4 格式导出（`.cnf`/`.smt2`/`.lp`/`.mzn`）；**28 个真实 8-bit S 盒 FWHT/ANF**；**11 大 TWEAKEY 证明器**；**16 算法不可能差分/零相关证明器**；**24 个后量子 MAXDEPTH 模型**（新增 `vistrutah-256`/`qarmav2-128`/`tinyjambu-256`/`isap-k-128a`）；**36 密码跨架构端到端密钥恢复缝合 + 精确 BCT/DLCT 三明治引擎（`/api/key-recovery/sandwich.json`）**；**ZK/FHE 素域 ($\mathbb{F}_p$) Gröbner/CICO（`/zk-algebraic-lab`）** |
| **高级分析与消融评测** | **51 引擎 · 九大实验室 · Eval-40** | Wave-1–52 全栈引擎 + **380 算法实时加解密与雪崩调试（`/playground`）** + **一键密码组合安全评估（`/portfolio`）** + **一键单算法综合安全体检档案（`/ciphers/<slug>/dossier`）** + **家族×方法安全热力图（`/heatmap`）** + **九大实时攻防实验室** + **17 维知识库深度取证（`symagent kb-audit`）** + **SymAgent-Eval-40 智能体消融评测基准（`/eval-bench`，Config A 25.0% → B 65.0% → C 100.0%，[消融报告](docs/symagent_eval_ablation.md)）** + **SHA-256 预计算冷启动磁盘缓存（11/11 就绪，>1,000× 提速）** |
| **知识库与论文复现** | **1,050 文献 · 275 标准(100%) · 832 攻击 · 62 方法卡** | **知识库工程就绪度评分卡 100.0/100.0**（标准关联 **100.0%** · 测试向量 **100.0%** · 概率/攻击模型/积分平衡位覆盖 **100.0%** · 2019+ 现代薄覆盖算法 **0**）；**1,050/1,050 篇唯一验证文献（0 短摘要 · 100% 规范分类零未分类、2024–2026 零空白子类）& 3 级深度复现分级（Tier-1/2/3）**（含 318 篇 2024–2026 前沿）；**15 份全文 PDF/60 卡**；**275 项标准**；**832 条 100% 已核验攻击基准**；**62/62 已实现方法卡**；**92 双语术语**；**175 模板**；**1,116 套 `SKILL.md`**；**零孤立知识图谱（2,524 节点 / 9,369 边）** |
| **AI 自主科研团队与 DeepSeek / MCP 2.9** | **99 Agent 工具 · 67 MCP · 一键自动化中枢** | **380 算法机器可调用索引 `cipher_action_index`（5 级定位 + 中文/标准别名解析 + 自动迁移建议）** + **通用一键全自动分析（`/auto-analyze` · `symagent auto`）** + **每日科研简报与批量合规审计（`/briefing` · `symagent briefing`/`batch-audit`）** + **380 算法实时雪崩调试（`playground`）** + **8 大组合安全评估（`portfolio`）** + **一键单算法安全体检档案（`dossier`）** + **交互式安全热力图（`heatmap`）** + **AI 首席研究员统筹台（`/director`，含保持 Clean-Room 隔离的单员重试、成本遥测与一键归档课题）** + **Overleaf 论文草稿引擎（内嵌 SOTA 对比表 + 1-to-1 BibTeX + `reproduce.py`）** + **实时评分卡与一键基线核验（`/scorecard`）** + **DeepSeek V3/R1 交互式团队成本模拟器（`/usage`）与费用熔断护栏** + **99 Agent 工具** 与 **67 个原生 MCP 2.9 工具** |

---

## 🗂️ 目录结构

```text
symagent/
├─ 启动SymAgent.bat            # Windows 一键双击启动 Web 工作台
├─ configs/                     # platform.yaml / providers.yaml（求解器与 LLM 提供商配置）
├─ kb/                          # 知识库唯一事实源（ciphers / literature / standards / benchmarks / methods / skills）
├─ src/symagent/
│  ├─ ciphers/                  # 380 个 KAT 核验参考算法实现（822/822 向量）
│  ├─ analysis/                 # Wave-1–52 全栈引擎（含 17 维 kb_freshness_auditor + 24 SPN + 52 CipherDAG + 28 S-box + 11 TWEAKEY + 16 ID/ZC + 24 Quantum + 36 KR 缝合 & 精确 BCT/DLCT 三明治 + 九大实验室）+ 1,050 篇复现套件
│  ├─ agent/                    # ReAct 循环、99 Agent 工具、DeepSeek 容灾链/缓存压缩/预算熔断护栏
│  ├─ lifecycle.py              # 380 算法 5 级使用定位体系（⭐ 常用 / 🔥 热门 / ⛔ 废弃 / 🕰️ 遗留 / 🔬 学术）
│  ├─ kb_dispatch.py            # 机器可调用 cipher_action_index、中文/标准别名解析、废弃迁移顾问与通用一键全自动分析（/auto-analyze）
│  ├─ automation_hub.py         # 每日自动科研简报与批量合规/KAT/SAC 雪崩审计中心（/briefing · symagent briefing/batch-audit）
│  ├─ playground.py             # 380 算法实时加解密/哈希与比特翻转 SAC 雪崩调试器（/playground · symagent playground）
│  ├─ portfolio.py              # 8 大权威组合与自定义列表一键安全评估引擎（/portfolio · CSV/Overleaf LaTeX 导出）
│  ├─ dossier.py                # 一键单算法综合安全体检档案引擎（KAT/前沿/实时求解器/BCT-DLCT 三明治/Overleaf LaTeX/1-to-1 BibTeX）
│  ├─ heatmap.py                # 交互式家族 × 攻击方法安全热力图引擎（/heatmap · CSV/Overleaf LaTeX 导出）
│  ├─ lit_review.py             # 自动化多论文综述与 Overleaf booktabs LaTeX 对比表引擎（/lit-review）
│  ├─ projects.py               # 持久科研课题项目工作台与 SHA-256 科研交付包导出器（/projects）
│  ├─ notifications.py          # 全局实时任务/预警铃铛中心与智能空白猎手（/api/notifications · /api/gaps）
│  ├─ director.py               # AI 首席研究员：提主题自动查重、并行 DAG 波次执行、单员 Clean-Room 重试、成本遥测、一键归档课题与 ZIP 交付包
│  ├─ paper_drafter.py          # 一键 Overleaf LaTeX 论文草稿生成器（zh_thesis/iacr_lncs/ieee_trans + 自动内嵌 SOTA 对比表 + 100% 1-to-1 references.bib + reproduce.py）
│  ├─ autopipeline.py           # 全自动无人值守科研流水线（自动选题 → Watchlist → AI 团队并行求解 → 复现包 + Overleaf 论文包 + SUMMARY.md）
│  ├─ kb_sync.py                # 一键全量知识库同步流水线（YAML 导入 + FTS5 + BibTeX + 图谱 + cipher_attack_rounds.md + 分类规范化 + 17 维审计）
│  ├─ inbox_curator.py          # AI 文献草稿箱智能分诊器（0-100 相关性评分、KB 查重、分类推断与一键批量清理/转正）
│  ├─ activity.py               # 跨模块最近研究动态时间线与持久科研收藏夹（首页与 Ctrl+K 优先联动）
│  ├─ prior_art.py              # 立项前自主查重、5 源在线文献检索、AI 选题推荐与草稿箱转正入库（/research-gate）
│  ├─ watchlist.py              # 课题防撞车监控列表：去重监控、5 源在线巡检预警与 OS 定时任务命令生成（symagent watch）
│  ├─ mcp_server.py             # 原生零依赖 MCP Server 2.9（64 工具）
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
- **核心专题**：[21 大科学基准与可复现证据报告](docs/platform_research_benchmarks.md) · [SymAgent-Eval-40 智能体消融评测报告](docs/symagent_eval_ablation.md) · [380 算法攻击轮数与论文出处总表](docs/cipher_attack_rounds.md) · [全 1,050 篇论文知识图谱](docs/paper_knowledge_graph.md) · [全库 1,050 篇 BibTeX 文献库](docs/bibliography.bib) · [多角色团队](docs/team.md) · [有界活记忆](docs/living-memory.md) · [全文库与蒸馏](docs/library-and-distillation.md) · [异步长程计算](docs/async-compute.md) · [CipherLab 借鉴对照](docs/cipherlab-borrowings.md) · [平台能力审计](docs/platform-gaps.md) · [知识库四子库审计](docs/teacher-kb-gaps.md)
- **科学边界**：所有缩减轮、小域与经验采样结论均显式标注 `model_boundary` / `scope_boundary`，不外推为全轮破译；负结果同样入库留痕。
