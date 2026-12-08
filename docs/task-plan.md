# 毕设任务分解与仓库映射

> 依据：`docs/source/智能体对称密码分析与设计领域知识库搭建的基本任务分解.pdf`
> 目标：把“资料收集”升级为“知识库 + 自动研究平台 + 可复现实验”。

## 1. 总体路线

```text
阶段 A：知识库与数据模型（已完成 MVP）
阶段 B：参考实现与测试向量（已完成 4 个算法）
阶段 C：一个端到端自动搜索闭环（PRESENT 差分，已完成）
阶段 D：扩展到 ARX / 线性 / 积分 / 回旋镖 / Hash（进行中）
阶段 E：智能体自主规划 + 基准对比 + 论文实验（待推进）
```

## 2. PDF 四大子库 → 仓库映射

| PDF 子库 | 仓库位置 | 数据库表 | 当前状态 |
| --- | --- | --- | --- |
| 子库一：文献与方法论库 | `kb/literature/index.yaml` | `papers` | 种子 30+ 条，A–K 覆盖不全，需补 PDF/DOI/笔记 |
| 子库二：算法与组件参数库 | `kb/ciphers/*.yaml`、`kb/standards/standards.yaml` | `ciphers`、`cipher_variants`、`components`、`test_vectors`、`standards` | 29 个算法档案、28 条标准/规范；AES/SM4/SPECK/PRESENT 已代码校验 |
| 子库三：最佳攻击记录基准库 | `kb/benchmarks/*.yaml` | `attacks` | AES biclique、SHA-1 SHAttered 已核验；其余多为待补录占位 |
| 子库四：自动化建模与代码模板库 | `kb/code/templates.yaml`、`src/symagent/analysis/` | `code_templates`、`experiments` | PRESENT SAT 已实现；MILP/CP/ARX/Hash 待补 |

## 3. 模块一：文献与方法论库

| 方向 | 类别 | 任务 | 优先级 | 状态 |
| --- | --- | --- | --- | --- |
| 1.1 分组/流密码分析 | A 差分及变体 | 经典/不可能/截断/高阶/旋转异或/动态差分 | P0 | 进行中 |
| 1.1 | B 线性/零相关 | 经典/多维/零相关/线性壳 | P1 | 待开始 |
| 1.1 | C 差分-线性 | DLCT、连接层、应用 | P1 | 待开始 |
| 1.1 | D 回旋镖 | 回旋镖/矩形/三明治/BCT | P1 | 待开始 |
| 1.1 | E 积分/可分性 | Square、字/比特可分性、单项式预测 | P1 | 待开始 |
| 1.1 | F 代数/立方/流密码 | XL、Cube、相关攻击、GD、TMDTO | P1 | 待开始 |
| 1.1 | G MitM/不变子空间/相关密钥 | MitM、Biclique、滑动、不变子空间 | P1 | 待开始 |
| 1.2 Hash 分析 | H 模差分碰撞 | MD/SHA/SM3、消息修改、中立比特 | P1 | 待开始 |
| 1.2 | I 回弹/Super-Sbox | Whirlpool/Grøstl/Keccak | P2 | 待开始 |
| 1.2 | J 原像/第二原像 | Splice-and-Cut、钻石/Her、代数 | P2 | 待开始 |
| 1.3 设计理论 | K 结构与组件 | 宽轨迹、广义 Feistel、ARX、Sponge、S 盒/MDS | P1 | 待开始 |

**交付标准（每篇）**：

- 标题、作者、年份、会议/期刊、DOI/URL；
- 所属方向/类别；
- 3–5 句核心贡献；
- 方法框架图或关键公式；
- 可复现的代码/数据链接；
- `status: verified` 必须经过第二人复核。

## 4. 模块二：算法与组件参数库

| 任务 | 目标 | 优先级 | 状态 |
| --- | --- | --- | --- |
| SPN 组 | AES、PRESENT、GIFT、SKINNY、CRAFT、LED、MIDORI、PRINCE、RECTANGLE | P0 | 进行中 |
| Feistel 组 | DES、SM4、SIMON、TWINE、CLEFIA、Camellia、LBlock、Piccolo、WARP | P0 | 进行中 |
| ARX 组 | SPECK、LEA、HIGHT、CHAM、TEA/XTEA、SPARX、Alzette | P0 | 进行中 |
| 流密码/Hash/AEAD | Trivium、Grain-128AEAD、ZUC、ChaCha20；MD5、SHA-1、SHA-256、SHA-3、SM3、Ascon、PHOTON、Gimli、Xoodoo | P1 | 进行中 |
| 组件表 | S 盒 + 逆 S 盒 + DDT/LAT + 差分均匀度/线性偏差/代数次数；MDS 矩阵/本原多项式；移位常数 | P0 | 进行中 |
| 测试向量 | 每个算法至少 2–3 组官方 `(key, pt) -> ct` | P1 | 进行中 |

### 标准文档库（新增）

`kb/standards/standards.yaml` 收录：FIPS 197/180-4/202/46-3、NIST SP 800-38A/38D/800-232、GB/T 32907/32905/33133、3GPP TS 35.221、ISO/IEC 18033-3/29192-2/10118-3/29167-21/22、RFC 1321/3713/7539/8439/8998、eSTREAM、SIMON/SPECK/PRESENT/GIFT/SKINNY 设计规范。字段：标准号、机构、年份、状态、算法、范围、链接、核验状态。

**字段清单（每个算法）**：

- 分组长度、密钥长度、总轮数、结构类型；
- 单轮精确表达式/流程图；
- 轮密钥加位置、轮常数、密钥编排；
- S 盒/线性层/移位常数；
- 至少 2 组测试向量；
- 参考实现路径与 `verified` 状态。

## 5. 模块三：最佳攻击记录基准库

| 任务 | 字段 | 优先级 | 状态 |
| --- | --- | --- | --- |
| 最佳区分器表 | 最高轮数、差分概率/线性相关/积分平衡比特、单/相关密钥、出处 | P0 | 已建立 117 条记录，持续补录 |
| 最佳密钥恢复表 | 算法版本、总轮数 vs 攻破轮数、方法、Time/Data/Memory（2^x）、攻击模型、出处 | P0 | 已建立主要记录 |
| Hash 攻击表 | 总步数 vs 攻破步数、碰撞/半自由/自由/原像/第二原像、方法、复杂度、出处 | P1 | 已建立代表性记录 |
| 质量复核 | 每条 `verified=true` 必须有原文页码/表格/DOI | P0 | 进行中 |

**当前覆盖**：

- 分组密码：AES、PRESENT、GIFT、SKINNY、SIMON、SPECK、SM4、DES、LEA、HIGHT、CHAM、TWINE、CLEFIA、Camellia、LBlock、Piccolo、WARP、CRAFT；
- 流密码/AEAD：Trivium、Grain-128/128AEAD、ZUC-128/256、ChaCha20、Ascon-128/128a/Hash256/Ascon-p；
- Hash：MD5、SHA-1、SHA-256、SM3、SHA3-256/512、Keccak-256；
- 攻击路径：差分、不可能差分、截断差分、线性/多重线性/线性壳、零相关、差分-线性、回旋镖、矩形、积分/可分性、立方、条件立方、中间相遇、Biclique、统计饱和、碰撞、原像、神经差分。

汇总报告：`docs/benchmark-report.md`；核验日志：`docs/verification-log.md`（均由 `scripts/build_benchmarks.py` 生成/维护）。

## 6. 模块四：自动化建模与代码模板库

| 任务 | 内容 | 优先级 | 状态 |
| --- | --- | --- | --- |
| MILP | DDT/LAT 凸包、差分/线性/不可能差分/可分性模型、Gurobi/SCIP/OR-Tools | P1 | 待开始 |
| SAT/SMT | 模加（Lipmaa-Moriai）、Wallén、旋转异或、SPN/Feistel 比特级、CryptoSMT/CryptoMiniSat | P0 | PRESENT 已实现，ARX 待开始 |
| CP | MiniZinc/Chuffed/OR-Tools、自动回旋镖/MitM/差分-线性 | P2 | 待开始 |
| 代码复现 | 每个 repo 记录 commit、依赖、运行命令、输出格式 | P1 | 进行中 |

## 7. 平台工程任务

| 任务 | 交付物 | 优先级 | 状态 |
| --- | --- | --- | --- |
| 数据模型 | `db.py` | P0 | 完成 |
| YAML 导入 | `kb.py` | P0 | 完成 |
| 算法动物园 | `ciphers/` | P0 | 完成（4 个） |
| PRESENT SAT | `analysis/present_diff.py` | P0 | 完成 |
| 实验流水线 | `research/` | P0 | 完成 |
| Web 面板 | `web/` | P1 | 完成 |
| 智能体骨架 | `agent/` | P0 | 骨架完成，需实测 |
| ARX 搜索 | `analysis/arx_*.py` | P0 | 待开始 |
| 线性/积分/回旋镖 | `analysis/*` | P1 | 待开始 |
| 密钥恢复 | `analysis/key_recovery.py` | P1 | 待开始 |
| Hash 模块 | `analysis/hash_*.py` | P2 | 待开始 |
| MCP/OpenCode | `mcp_server.py` | P2 | 已完成 stdio MCP server |
| FTS5 检索 | `db.py`/`kb.py`/`/search` | P0 | 已完成 |
| 数据校验 | `symagent validate` | P0 | 已完成 |
| ePrint 采集 | `scripts/search_eprint.py` | P1 | 已完成 |
| Datasette/Zotero/arxiv 集成 | `symagent datasette`, `docs/integrations.md` | P2 | Datasette 已完成；Zotero/arxiv 待接 |

## 8. 建议排期（可按周调整）

| 周 | 目标 |
| --- | --- |
| 1–2 | 补全 A–K 文献元数据；完善 15 个算法档案与测试向量 |
| 3–4 | ARX 模加 SAT 模型（SPECK32/64），跑通 1..8 轮差分 |
| 5–6 | PRESENT 线性/积分模型；统一结果结构与报告 |
| 7–8 | 基准库补录 + 双人复核；智能体在线实测 |
| 9–10 | 实验章：PRESENT/SPECK 结果、平台性能、失败案例 |
| 11–12 | 论文整合、图表、答辩材料 |

## 9. 里程碑

- **M1（已完成）**：知识库 + SQLite + 4 个算法 + PRESENT SAT + Web + 报告；
- **M2**：ARX 搜索 + 线性/积分至少一个 + 基准库补录；
- **M3**：智能体自主规划 + 多次实验 + 论文实验章数据；
- **M4**：论文定稿 + 可复现实验包 + 答辩演示。
