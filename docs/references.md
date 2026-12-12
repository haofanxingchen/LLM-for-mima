# 参考文献与开源项目

## 1. 自动化密码分析工具

| 项目 | 链接 | 用途 |
| --- | --- | --- |
| CryptoSMT | <https://github.com/kste/cryptosmt> | SAT/SMT 差分/线性/原像搜索 |
| CLAASP | <https://github.com/Crypto-TII/claasp> | 从 DAG 自动生成 MILP/SAT/SMT/CP 模型 |
| YAARX | <https://github.com/vesselinv/yaarx> | ARX 模加差分分析 |
| Grain of Salt | <https://github.com/msoos/grain-of-salt> | 流密码 SAT 建模 |
| sboxU | <https://github.com/lpp-crypto/sboxU> | S 盒/向量布尔函数黑盒分析 |
| sboxanalyzer | <https://github.com/hadipourh/sboxanalyzer> | DDT/LAT/DLCT/BCT/MPT 约束生成 |
| zero | <https://github.com/hadipourh/zero> | 不可能差分/零相关/积分 + 密钥恢复 |
| mpt | <https://github.com/hadipourh/mpt> | monomial prediction 积分区分器 |
| splitandcancel | <https://github.com/hadipourh/splitandcancel> | p+q 拆分积分区分器 |
| Boomerang | <https://github.com/hadipourh/Boomerang> | 截断回旋镖 MILP + BCT |
| Autoguess | <https://github.com/hadipourh/autoguess> | 猜测基/key bridging |
| Universal Attacks | <https://github.com/hadipourh/universalattacks> | 差分-线性 + 密钥恢复 |
| Generic key recovery | <https://eprint.iacr.org/2024/288> | 差分特征到外围密钥恢复的自动拼接 |
| HashClash | <https://github.com/cr-marcstevens/hashclash> | MD5/SHA-1 碰撞与消息修改 |
| Tools-for-Cryptanalysis | <https://github.com/Deadlyelder/Tools-for-Cryptanalysis> | 工具索引 |
| PySAT | <https://github.com/pysathq/pysat> | Python SAT/MaxSAT |
| OR-Tools | <https://github.com/google/or-tools> | MILP/CP |
| MiniZinc | <https://github.com/MiniZinc/MiniZincIDE> | 约束建模 |

## 1.5 知识库 / 文献管理 / SQL 探索

| 项目 | 链接 | 用途 |
| --- | --- | --- |
| arxiv-mcp-server | <https://github.com/blazickjp/arxiv-mcp-server> | arXiv 检索、LaTeX 分节、BibTeX |
| paper-search-mcp | <https://github.com/openags/paper-search-mcp> | 多源论文搜索/下载 |
| zotero-mcp | <https://github.com/kujenga/zotero-mcp> | Zotero 库 MCP 接口 |
| ZotSeek | <https://github.com/introfini/ZotSeek> | Zotero 本地语义检索 + MCP |
| Datasette | <https://github.com/simonw/datasette> | SQLite Web UI/API、facets、CSV |
| sqlite-utils | <https://github.com/simonw/sqlite-utils> | SQLite 导入/导出/查询 CLI |
| SAND-Trail-Search | <https://github.com/sand-bar/SAND-Trail-Search> | 轨迹搜索框架 |

接入建议见 [`integrations.md`](integrations.md)。

## 2. 科研智能体 / 编码智能体

| 项目 | 链接 | 参考点 |
| --- | --- | --- |
| OpenCode | <https://github.com/sst/opencode> | 工具调用、会话、工作区 |
| OpenAI Codex CLI | <https://github.com/openai/codex> | 沙箱、审批、编码循环 |
| The AI Scientist | <https://github.com/SakanaAI/AI-Scientist> | 端到端科研流水线 |
| Agent Laboratory | <https://github.com/SamuelSchmidgall/AgentLaboratory> | 文献-实验-报告三阶段 |
| awesome-research-agents | <https://github.com/chrisliu298/awesome-research-agents> | 研究智能体索引 |

## 2.5 LLM 自动密码分析 / 自动研究

| 成果 | 链接 | 说明 |
| --- | --- | --- |
| CryptanalysisBench | <https://github.com/ethz-spylab/cryptanalysis-benchmark> | NeurIPS 2026，用安全游戏评测 LLM 智能体密码分析能力 |
| KryptoPilot | <https://arxiv.org/abs/2601.09129> | 知识增强的 LLM 密码利用智能体 |
| DKG | <https://eprint.iacr.org/2026/2838> | 双层知识图谱 + LLM 抽取 + 闭环侧信道密钥恢复 |
| MechCrypto | <https://eprint.iacr.org/2026/3050> | 任务契约 + 类型化 provenance + 独立验证门 |
| Pilot–Sailor | <https://eprint.iacr.org/2026/1687> | LLM 提命题/证明计划，proof assistant 做验证门 |
| AlphaEvolve | <https://deepmind.google/blog/alphaevolve-a-gemini-powered-coding-agent-for-designing-advanced-algorithms/> | LLM 进化式编码智能体；ePrint 2025/2161 用于 PHILOX/THREEFRY 区分器 |
| ACTS | <https://arxiv.org/abs/2609.26893> | LLM 密码识别基准 |
| The AI Scientist | <https://github.com/SakanaAI/AI-Scientist> | 端到端自动科研流水线 |
| Agent Laboratory | <https://github.com/SamuelSchmidgall/AgentLaboratory> | 三阶段科研助手 |

详细对比见 [`related-platforms.md`](related-platforms.md)。

## 3. 经典论文（按 PDF 类别）

### 1.1-A 差分分析

- Biham, Shamir. *Differential Cryptanalysis of DES-like Cryptosystems*. CRYPTO 1990.
- Biham, Biryukov, Shamir. *Miss in the Middle Attacks on IDEA and Khufu*. FSE 1999.
- Knudsen. *Truncated and Higher Order Differentials*. FSE 1994.
- Khovratovich, Nikolić. *Rotational Cryptanalysis of ARX*. FSE 2010.

### 1.1-B 线性分析

- Matsui. *Linear Cryptanalysis Method for DES Cipher*. EUROCRYPT 1993.
- Bogdanov, Rijmen. *Zero-Correlation Linear Cryptanalysis of Block Ciphers*. ePrint 2011/123.
- Nyberg. *Linear Approximation of Block Ciphers*. EUROCRYPT 1994.

### 1.1-C 差分-线性

- Langford, Hellman. *Differential-Linear Cryptanalysis*. CRYPTO 1994.
- Bar-On, Dunkelman, Keller, Weizman. *The Differential-Linear Connectivity Table (DLCT) and Its Applications*. CRYPTO 2019.

### 1.1-D 回旋镖

- Wagner. *The Boomerang Attack*. FSE 1999.
- Cid, Huang, Peyrin, Sasaki, Song. *Boomerang Connectivity Table: A New Cryptanalysis Tool*. CRYPTO 2018.
- Dunkelman, Keller, Shamir. *Related-Key Rectangle Attacks on Reduced Versions of SHACAL-1 and AES-192*. FSE 2005.

### 1.1-E 积分与可分性

- Todo. *Structural Evaluation by Generalized Integral Property*. EUROCRYPT 2015.
- Todo, Morii. *Bit-Based Division Property and Application to Simon Family*. FSE 2016.
- Hu et al. *Monomial Prediction and Its Applications to Integral Cryptanalysis*. 2020.

### 1.1-F 代数/立方/流密码

- Dinur, Shamir. *Cube Attacks on Tweakable Black Box Polynomials*. EUROCRYPT 2009.
- Courtois, Klimov, Patarin, Shamir. *Efficient Algorithms for Solving Overdefined Systems of Multivariate Polynomial Equations*. EUROCRYPT 2000.
- De Cannière, Preneel. *Trivium: A Stream Cipher Construction Inspired by Block Cipher Design Principles*. 2005.

### 1.1-G MitM/不变子空间/相关密钥

- Bogdanov, Khovratovich, Rechberger. *Biclique Cryptanalysis of the Full AES*. ASIACRYPT 2011. <https://eprint.iacr.org/2011/449>
- Biham. *New Types of Cryptanalytic Attacks Using Related Keys*. EUROCRYPT 1993.
- Biryukov, Wagner. *Slide Attacks*. FSE 1999.
- Leander et al. *A Cryptanalysis Technique to Disprove Security: Invariant Subspaces*. CRYPTO 2011.

### 1.2-H Hash 模差分碰撞

- Wang, Feng, Lai, Yu. *Collisions for Hash Functions MD4, MD5, HAVAL-128 and RIPEMD*. ePrint 2004/199. <https://eprint.iacr.org/2004/199>
- Wang, Yin, Yu. *Finding Collisions in the Full SHA-1*. CRYPTO 2005.
- Stevens, Lenstra, de Weger. *Chosen-Prefix Collisions for MD5...*. EUROCRYPT 2007.
- Stevens, Bursztein, Karpman, Albertini, Markov. *The First Collision for Full SHA-1*. CRYPTO 2017.

### 1.2-I 回弹/Super-Sbox

- Mendel, Rechberger, Schläffer, Thomsen. *The Rebound Attack: Cryptanalysis of Reduced Whirlpool and Grøstl*. FSE 2009.
- Gilbert, Peyrin. *Super-Sbox Cryptanalysis: Improved Attacks for AES-like Permutations*. FSE 2010.

### 1.2-J 原像/第二原像

- Aoki, Guo, Matusiewicz, Sasaki, Wang. *Preimages for Step-Reduced SHA-2*. ASIACRYPT 2009.
- Kelsey, Schneier. *Second Preimages on n-bit Hash Functions for Much Less than 2^n Work*. EUROCRYPT 2005.

### 1.3-K 设计理论

- Daemen, Rijmen. *The Design of Rijndael: AES — The Advanced Encryption Standard*. Springer, 2002.
- Bogdanov et al. *PRESENT: An Ultra-Lightweight Block Cipher*. CHES 2007.
- Beaulieu et al. *The SIMON and SPECK Families of Lightweight Block Ciphers*. ePrint 2013/404. <https://eprint.iacr.org/2013/404>
- Bertoni, Daemen, Peeters, Van Assche. *Keccak*. EUROCRYPT 2013.
- Beierle et al. *The SKINNY Family of Block Ciphers and Its Low-Latency Variant MANTIS*. CRYPTO 2016.
- Banik et al. *GIFT: A Small Present*. CHES 2017.
- Dobraunig, Eichlseder, Mendel, Schläffer. *Ascon v1.2*. NIST LWC, 2019.

### 模块四 自动化建模

- Mouha, Wang, Gu, Preneel. *Differential and Linear Cryptanalysis Using Mixed-Integer Linear Programming*. Inscrypt 2011.
- Sun et al. *Automatic Security Evaluation and (Related-key) Differential Characteristic Search*. ASIACRYPT 2014.
- Lipmaa, Moriai. *Efficient Algorithms for Computing Differential Properties of Addition*. FSE 2001.
- Bellini et al. *CLAASP: A Cryptographic Library for the Automated Analysis of Symmetric Primitives*. SAC 2023.

## 4. 标准文档

完整结构化清单见 `kb/standards/standards.yaml` 与 Web「标准库」。

- NIST FIPS 197: AES.
- NIST FIPS 180-4: SHA-1 / SHA-2.
- NIST FIPS 202: SHA-3 / SHAKE.
- NIST SP 800-232: Ascon 轻量级密码标准.
- NIST FIPS 46-3: DES（已撤销）.
- NIST SP 800-38A / 38D: 分组密码工作模式 / GCM.
- GB/T 32907-2016: SM4 分组密码算法.
- GB/T 32905-2016: SM3 密码杂凑算法.
- GB/T 33133-2016: ZUC 流密码算法.
- 3GPP TS 35.221: 128-EEA3 / 128-EIA3（ZUC）.
- ISO/IEC 18033-3: 分组密码（Camellia/HIGHT/SM4 等）.
- ISO/IEC 29192-2: 轻量级分组密码（PRESENT/CLEFIA 等）.
- ISO/IEC 10118-3: 专用 Hash 函数.
- ISO/IEC 29167-21/22: SIMON/SPECK 安全服务（2026）.
- RFC 1321: MD5.
- RFC 3713: Camellia.
- RFC 7539 / 8439: ChaCha20-Poly1305.
- RFC 8998: TLS 1.3 的 SM2/SM3/SM4.
- eSTREAM Portfolio: Trivium/Grain 等流密码.
- NSA SIMON/SPECK implementation guide: <https://nsacyber.github.io/simon-speck/>

## 5. 引用规范建议

- 论文中每条基准记录必须给出：作者、年份、会议/期刊、论文标题、页码/表格/DOI；
- 工具引用给出 GitHub URL + commit/版本；
- 复杂度统一写成 `2^x`，并说明是时间/数据/存储；
- 区分“区分器轮数”“密钥恢复轮数”“总轮数”。
