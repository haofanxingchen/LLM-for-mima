# SymAgent · 智能体对称密码分析与自主研究平台

> **一句话说出你的研究目标，让 AI 自动检索知识库、自主规划多步求解方案、调用密码分析工具并输出可复核证据报告。**
> 覆盖 **100 个已核验算法（251 组 KAT）**、**534 篇结构化文献**、**68 项国际/国密标准**、**301 条攻击基准（100% 绑定论文出处、区分器轮数与积分平衡位 100% 完整）**、**534/534 篇可运行论文复现（100% 覆盖）**、**45 张可执行方法卡**、**595 套 `SKILL.md` 技能包**、**14 个统一 SPN/CipherDAG 自动化求解器（四格式形式化导出）**、**全论文交互式知识图谱（`/graph`）**、**78 个 Agent 工具** 与 **13 个原生 MCP 工具**。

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
symagent doctor                     # 体检：数据库 / 知识库 / 100 算法 251 组测试向量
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
2. **🎛️ 可视化操作工作台（Web `/workbench`）**：鼠标点选运行 56 算法 KAT 验签、CLAASP `CipherDAG` 差分/线性/雪崩分析、**4 格式形式化模型编译与一键下载**（`.cnf` / `.smt2` / `.lp` / `.mzn`）、`sboxU` S 盒对比与仿射等价判定、80 篇论文一键复现、跨语种语义检索与 13 项前沿专题。
3. **⌨️ 命令行工作台（Web `/console` · 任意页面 `` Ctrl+` `` · 本地终端）**：网页内嵌安全终端与本地 `symagent` CLI 完全一致，随时无缝切换。

---

## 📊 平台核心能力全景

| 维度 | 当前实测规模 | 代表能力与模块 |
| --- | --- | --- |
| **参考算法动物园** | **100/100 算法 · 251/251 KAT** | AES / DES / SM4 / ARIA / PRESENT / GIFT / GIFT-COFB / SKINNY / MANTIS / SPECK / SIMON / KASUMI / IDEA / Blowfish / KATAN / AEGIS-128L / Ascon / ChaCha20-Poly1305 / SNOW 3G / SNOW-V / RC4 / MD4 / SHA-2/3 / MiMC / Poseidon2 等（详见 [100 算法攻击轮数与论文出处总表](docs/cipher_attack_rounds.md)） |
| **自动化求解与导出** | **CLAASP 级 IR + 4 格式导出** | `CipherDAG` 精确差分/精确线性（Wallén 模加自动机）/雪崩 SAC+BIC；一键导出并实时验证 DIMACS CNF（PySAT）/ SMT-LIB2（Z3）/ CPLEX LP / MiniZinc |
| **S 盒与前沿原语** | **sboxU 级 + 21+ 原语** | CCZ 不变量与 4-bit 仿射等价求解、AutoDiVer 多密钥可达性、AlphaEvolve 进化差分-线性区分器、CryptanalysisBench 5 项盲测发现基准（5/5）、积分/可分性/不可能差分/回旋镖/原像/量子资源估算 |
| **知识库与论文复现** | **534 文献 · 534/534 复现 · 595 技能** | A–K + Modern-47 + 经典/3GPP/CAESAR/NIST LWC/AO 全覆盖 + 2024–2026 前沿；**40/40 可执行方法卡**；**534/534 篇可一键运行复现论文（100% 核验）**；**595 套 `SKILL.md` 技能包**；**全论文语义知识图谱（`/graph` + `docs/paper_knowledge_graph.html`）**；**100 算法攻击轮数与出处总表（`docs/cipher_attack_rounds.md`）**；离线跨语种语义 + FTS5 RRF 混合检索 |
| **多智能体与治理** | **78 工具 · 团队队列 · 独立盲审** | 8 角色硬白名单与隔离（`standard`/`clean_room`/`zero_import`）、纪律 #1 分层路由、Web 后台串行队列（`/team`）、**两阶段 SHA-256 不可变首稿盲审（`/reviews`）**、工具枚举自纠、有界活记忆、全文文献库、异步长程计算、证据链哈希校验与 MCP Server |

---

## 🗂️ 目录结构

```text
symagent/
├─ 启动SymAgent.bat            # Windows 一键双击启动 Web 工作台
├─ configs/                     # platform.yaml / providers.yaml（求解器与 LLM 提供商配置）
├─ kb/                          # 知识库唯一事实源（ciphers / literature / standards / benchmarks / methods / skills）
├─ src/symagent/
│  ├─ ciphers/                  # 56 个参考算法实现
│  ├─ analysis/                 # 差分/线性/积分/不可能/回旋镖/CipherDAG/模型导出/进化区分器/80 篇复现套件
│  ├─ agent/                    # ReAct 循环、78 工具、枚举自纠、反空转护栏、会话管理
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
- **核心专题**：[多角色团队](docs/team.md) · [有界活记忆](docs/living-memory.md) · [全文库与蒸馏](docs/library-and-distillation.md) · [异步长程计算](docs/async-compute.md) · [CipherLab 借鉴对照](docs/cipherlab-borrowings.md) · [平台能力审计](docs/platform-gaps.md) · [知识库四子库审计](docs/teacher-kb-gaps.md)
- **科学边界**：所有缩减轮、小域与经验采样结论均显式标注 `model_boundary` / `scope_boundary`，不外推为全轮破译；负结果同样入库留痕。
