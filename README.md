# SymAgent · 智能体对称密码分析与自主研究平台

> **一句话说出你的研究目标，让 AI 自动检索知识库、自主规划多步求解方案、调用密码分析工具并输出可复核证据报告。**
> 覆盖 **350 个已核验算法（762 组官方 KAT 100% 通过）**、**1,050 篇严格去重结构化文献（1,050/1,050 篇 100% 可运行复现 + 3 级复现深度分级 Tier-1/2/3 + 全库 BibTeX 导出，含 318 篇 2024–2026 前沿文献）**、**15 份官方 NIST/IETF PDF·RFC 全文归档与 30 张页级蒸馏核准知识卡（`/library` 支持网页拖拽上传 PDF 与 DeepSeek/离线待审卡提炼）**、**245 项国际/国密标准**、**685 条攻击基准（100% 绑定论文出处、含 20+ 旗舰算法多方法年份演化谱系与交互曲线 `/attack-rounds`）**、**56/56 张可执行方法卡（100.0% 全部已实现）**、**175 个代码/求解器模板**、**1,116 套 `SKILL.md` 技能包**、**永久 17 维度深层知识库真实性与全平台图谱取证引擎（`symagent kb-audit` / `/db-audit`，17/17 零异常）**、**20 个统一 SPN / 40 个 CipherDAG 形式化求解器 + 24 密码跨架构自动化密钥恢复缝合与 ToSC 级联合 CP-SAT 寻优实验室（`/key-recovery-lab`，7 合 1 全核验）+ ZK/FHE 素域 ($\mathbb{F}_p$) 代数次数/CICO/Gröbner 实验室（`/zk-algebraic-lab`）**、**SymAgent-Eval-40 智能体 8 维消融评测基准（`/eval-bench`，Config A 25.0% → B 65.0% → C 100.0%，支持 `--live-llm` 真实 DeepSeek 消融）**、**DeepSeek V3/R1 全栈深度适配（双模型角色路由 · `hybrid-deepseek` R1 规划/V3 执行混合编排 · 统一 `chat_json()` 结构化输出 · KV 前缀缓存保活与命中率计费 · `/settings` 配置中心 · `/copilot` & `/team` SSE 实时流）**、**论文/毕设附录包一键导出（`symagent export-thesis-pack`：LaTeX `booktabs` 表格 + SVG + BibTeX + SHA-256 清单 `.zip`）与 `Dockerfile` 一键容器化部署**、**九大交互攻防与验证实验室**、**SHA-256 预计算冷启动磁盘缓存（>1,000× 提速）与 `pytest-xdist` 并行 CI**、**零孤立知识图谱（`/graph`）**、**51 个高级 Agent 引擎** 与 **45 个原生 MCP 2.4 工具**。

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
2. **🎛️ 可视化操作工作台与交互仪表盘（Web `/workbench` · `/formal-studio` · `/mode-lab` · `/fpe-lab` · `/sponge-lab` · `/telecom-kdf-lab` · `/quantum-lab` · `/masking-lab` · `/committing-lab` · `/db-audit` · `/attack-rounds` · `/compare` · `/sbox-explorer` · `/tweakey-explorer` · `/arx-explorer` · `/benchmarks-report`）**：鼠标点选运行 **350 算法 KAT 验签**、**17 维度深层知识库与全平台图谱取证审计（`/db-audit`）**、**七大实时攻防实验室（工作模式 `/mode-lab` · FPE 小域 `/fpe-lab` · 海绵与特征 p ZK `/sponge-lab` · 3GPP 通信/KDF/宽分组 `/telecom-kdf-lab` · 量子深度/Simon Q2/雪崩 `/quantum-lab` · 硬件布尔掩码 DOM/ISW 与 DFA/SIFA 故障对策 `/masking-lab` · AEAD 隐形蝾螈多密钥承诺碰撞 / IEEE 1619 XTS 篡改 / RFC 3394 Key Wrap `/committing-lab`）**、**28 预设 CLAASP `CipherDAG`** 差分/线性/雪崩分析、**4 格式形式化模型实时编译预览与一键下载（`/formal-studio`）**（`.cnf` / `.smt2` / `.lp` / `.mzn`）、**14 算法不可能差分与零相关自动证明矩阵（8 SPN CP-SAT + 6 GFN 5 符号 U-Method）**、**自动化非线性不变量与不变子空间证明器**、**滑动攻击/等价反射对称性/56×S 盒 BCD 代数次数与精确 RXDP 证明器**、**9 大可调密码 TWEAKEY CP-SAT 交互矩阵**、**ARX Lipmaa-Moriai XDP+ / Wallén LAC+ 交互计算器与 56×S 盒精确 BCT/FBCT/DLCT 矩阵**、**24×8-bit & 32×4-bit S 盒与 12 层宽轨迹 MDS 交互矩阵**、**1,050 篇论文一键复现与 BibTeX 导出（`/api/bibliography.bib`）**、**350 算法攻击轮数与横向对比器** 与 **19 大可复现科学基准可视化报告**。
3. **⌨️ 命令行工作台（Web `/console` · 任意页面 `` Ctrl+` `` · 本地终端）**：网页内嵌安全终端与本地 `symagent` CLI（含 `kb-audit`、`mode-lab`、`fpe-lab`、`sponge-lab`、`telecom-kdf-lab`、`quantum-lab`、`masking-lab`、`committing-lab`、`slide-rx`、`invariant`、`spn-hull`、`rebound`、`mitm-dag`、`empirical-verify`、`audit-sboxes-8bit`、`dag-prove`、`impossible-zc`、`wide-trail`、`tweakey`、`arx-dl`、`connectivity`、`cond-cube`、`dfa-cpa`、`quantum-eval`、`hash-collision`、`neural-dist`、`alg-ao`、`export-bibtex`、`attack-frontier` 等子命令）完全一致，随时无缝切换。

---

## 📊 平台核心能力全景

| 维度 | 当前实测规模 | 代表能力与模块 |
| --- | --- | --- |
| **参考算法动物园** | **350/350 算法 · 762/762 KAT** | 达成 **350 算法里程碑全覆盖**：**NIST SP 800-38A/B/C/D/E/F 全系列 AES-192 & 后量子 L5 AES-256 套件**（**AES-192-GCM/CBC/CTR** / **AES-256-GCM/CBC/CTR/CCM/EAX/OCB3/CMAC/XTS/SIV-512**）、**国密 SM4-KW (RFC 3394)** & SM4-EAX/SIV/OCB3/GCM/CCM/GMAC/CMAC/XTS/CBC-CTS、**AES 决赛 AEAD 补齐**（**Serpent-GCM** / **Twofish-GCM**）、**GOST R 34.13-2015 俄标全 5 模式闭环**（Kuznyechik-CMAC/CTR/CBC/**OFB/CFB** / Magma-CMAC/CTR/**CBC/OFB/CFB** / HMAC-Streebog）、**FIPS 180-4 SHA-512/256 全栈（HMAC/HKDF/PBKDF2-SHA512-256）**、**NIST SP 800-185 完整 KMACXOF128/256**、**国际 OCB3 & BLAKE2 套件**（Camellia-OCB3 / ARIA-OCB3 / HMAC·HKDF·PBKDF2-BLAKE2b/2s）、**KISA SEED 全模式（含 SEED-GCM）**、**3GPP 三代移动通信 MAC**（KASUMI-f9 / SNOW 3G 128-UIA2 / ZUC 128-EIA3）、**NIST SP 800-232 (2025) 正式版 4/4 + Ascon-Mac/Prf/PrfShort**、**SP 800-38G Rev.1 AES-FF1 vs 已废止 FF3-1**、**宽分组与历史对照**（IDEA-CBC / Blowfish-CTR / Rijndael-256 / Threefish-1024 / Twofish·Serpent-CBC/CTR / XXTEA / HalfSipHash / AES-CBC-CTS/IGE/PCBC）、**FIPS 202 全 6/6 SHA-3/SHAKE + HMAC/HKDF/PBKDF2-SHA3**、**AEGIS 三部曲（RFC 10032）**、**内存硬口令哈希（scrypt / Argon2）**及 **ZK/STARK 算术友好家族**（详见 [350 算法攻击轮数总表](docs/cipher_attack_rounds.md) 与 `/attack-rounds` · `/compare`） |
| **自动化求解与导出** | **20 SPN · 40 DAG · 14 ID/ZC · 9 TWEAKEY** | `CipherDAG` **40 预设**（20 SPN + 20 ARX/AND-RX/Sponge/GFN/Feistel）精确差分/线性与 4 格式导出（`.cnf`/`.smt2`/`.lp`/`.mzn`）；**端到端自动化密钥恢复缝合引擎（`/key-recovery-lab` · `symagent key-recovery`）**；**ZK/FHE 素域 ($\mathbb{F}_p$) 牛顿插值、Hilbert-Macaulay Gröbner F4/F5 + FreeLunch 与小域 CICO-1 求根器（`/zk-algebraic-lab` · `symagent zk-algebraic`）**；14 算法不可能差分/零相关与 9 大可调密码 TWEAKEY CP-SAT 证明器 |
| **高级分析与消融评测** | **51 引擎 · 九大实验室 · Eval-40** | Wave-1–15 全栈引擎 + **九大实时攻防实验室**（`/mode-lab` · `/fpe-lab` · `/sponge-lab` · `/telecom-kdf-lab` · `/quantum-lab` · `/masking-lab` 含真实功耗轨迹 TVLA Welch t-test & CPA 相关性峰 · `/committing-lab` · `/key-recovery-lab` · `/zk-algebraic-lab`）+ **17 维知识库深度取证（`symagent kb-audit`）** + **SymAgent-Eval-40 智能体消融评测基准（`/eval-bench`，Config A 25.0% → B 65.0% → C 100.0%，[消融报告](docs/symagent_eval_ablation.md)）** + **SHA-256 预计算冷启动磁盘缓存（>1,000× 提速）** |
| **知识库与论文复现** | **1,050 文献 · 15 PDF/30 卡 · 685 攻击** | **1,050/1,050 篇严格唯一验证文献 & 3 级深度复现分级（Tier-1/2/3）**（含 318 篇 2024–2026 前沿）；**15 份官方 NIST/IETF 全文文档与 30 张页级蒸馏核准知识卡（`/library`）**；**245 项标准**；**685 条攻击基准（含 20+ 核心算法多方法演化曲线）**；**56/56 方法卡**；**175 模板**；**1,116 套 `SKILL.md`**；**零孤立多维筛选/子图导出知识图谱（`/graph` 支持 Tier/年份/方法/算法筛选与 JSON/DOT 导出，全论文图谱 2,589 节点 / 9,286 边 / 0 孤立；全平台图谱 5,862 节点 / 14,791 边 / 0 孤立）** |
| **多智能体与 DeepSeek / MCP 2.4** | **79 Agent 工具 · DeepSeek V3/R1 深适配 · 45 MCP** | DeepSeek V3/R1 双模型路由 + `hybrid-deepseek` 混合编排 + 全模块 `chat_json()` 结构化输出、`/settings` 脱敏配置与连通性实测中心、`/usage` KV 缓存命中率/费用统计、动态工具路由（`load_tool_group`）、`/copilot` & `/team` SSE 实时流与单步重试、论文附录 `.zip` 一键导出（`export-thesis-pack`）、`Dockerfile` 与 **MCP Server 2.4（45 工具）** |

---

## 🗂️ 目录结构

```text
symagent/
├─ 启动SymAgent.bat            # Windows 一键双击启动 Web 工作台
├─ configs/                     # platform.yaml / providers.yaml（求解器与 LLM 提供商配置）
├─ kb/                          # 知识库唯一事实源（ciphers / literature / standards / benchmarks / methods / skills）
├─ src/symagent/
│  ├─ ciphers/                  # 350 个官方 KAT 核验参考算法实现（762/762 向量）
│  ├─ analysis/                 # Wave-1–15 全栈引擎（含 17 维 kb_freshness_auditor + 九大实时攻防实验室 + 40 CipherDAG）+ 1,050 篇 3 级深度复现套件
│  ├─ agent/                    # ReAct 循环、78 Agent 工具（含 51 高级引擎）、枚举自纠、反空转护栏、会话管理
│  ├─ mcp_server.py             # 原生零依赖 MCP Server 2.3（43 工具）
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
