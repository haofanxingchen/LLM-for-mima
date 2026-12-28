---
name: paper-cook2024-simon-neo4j-graph
description: "Paper reproduction playbook for Jonathan Cook, Sabih ur Rehman, M. Arif Khan (2024, arxiv-2405-04735) - Cryptanalysis of the SIMON Cypher Using Neo4j"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SIMON, 1.1-A, arxiv-2405-04735]
---

# 论文复现指南：Cryptanalysis of the SIMON Cypher Using Neo4j（2024）

## 1. 论文信息与边界声明
- **论文**：Jonathan Cook, Sabih ur Rehman, M. Arif Khan, *"Cryptanalysis of the SIMON Cypher Using Neo4j"*（arXiv，2024；分类 `1.1-A`；库内 slug `arxiv-2405-04735`）。
- **原始链接**：http://arxiv.org/abs/2405.04735v2
- **研究领域与目标原语**：差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）｜关联算法：`simon`。
- **严格边界**：基于 NetworkX 有向属性图复现 4-bit SIMON-like 轮函数部分差分分布表（PDDT）最短路径搜索并核验 SIMON32/64 官方向量；非外部 Neo4j 集群部署。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）`，针对 `simon` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：The exponential growth in the number of Internet of Things (IoT) devices has seen the introduction of several Lightweight Encryption Algorithms (LEA). While LEAs are designed to enhance the integrity, privacy and security of data collected and transmitted by IoT devices, it is hazardous to assume that all LEAs are secure and exhibit similar levels of protection. To improve encryption strength, cryptanalysts and algorithm designers routinely probe LEAs using various cryptanalysis techniques to identify vulnerabilities and limitations of LEAs. Despite recent improvements in the efficiency of cryptanalysis utilising heuristic methods and a Partial Difference Distribution Table (PDDT), the process remains inefficient, with the random nature of the heuristic inhibiting reproducible results. However, the use of a PDDT presents opportunities to identify relationships between differentials utilising knowledge graphs, leading to the identification of efficient paths throughout the PDDT. This paper introduces the novel use of knowledge graphs to identify intricate relationships between differentials in the SIMON LEA, allowing for the identification of optimal paths throughout the differentials, and increasing the effectiveness of the differential security analyses of SIMON.
- **知识库审校注记**：arXiv API 自动检索草稿；需人工分类与核验。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch7.py::_repro_257_cook2024_simon_neo4j`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper arxiv-2405-04735`）。
- **实测核心指标**：
  - `pddt_graph_nodes`: `15`
  - `pddt_graph_edges`: `25`
  - `shortest_path_1_to_4`: `[1, 8, 4]`
  - `shortest_weight`: `4.0`
  - `simon32_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **单条特征 vs 差分壳聚类 & 模型隔离**：单条差分特征概率基于独立轮密钥马尔可夫假设，实际多路径汇聚（hull）或密钥相关性会改变真实概率；相关密钥/故障/神经模型结果不可与标准单密钥黑盒区分器直接横向比较。
- **SIMON / Simeck AND 门二次非线性**：轮函数 $f(x)=(x^{\lll 1}\& x^{\lll 8})\oplus x^{\lll 2}$ 具有显著的差分壳聚类与低代数次数特性，单条 trail 概率常低估真实差分壳概率数个数量级。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper arxiv-2405-04735
symagent repro-paper arxiv-2405-04735 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch7.py`、`src/symagent/analysis/paper_repro_suite.py`
