---
name: paper-saarinen2026-ngcc-ai-week1
description: "Paper reproduction playbook for Markku-Juhani O. Saarinen (2026, arxiv-2612-20473) - Chinese NGCC Algorithms: The First Week of AI Cryptanalysis"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SM4, SM3, ZUC, auto-LLM-benchmark, arxiv-2612-20473]
---

# 论文复现指南：Chinese NGCC Algorithms: The First Week of AI Cryptanalysis（2026）

## 1. 论文信息与边界声明
- **论文**：Markku-Juhani O. Saarinen, *"Chinese NGCC Algorithms: The First Week of AI Cryptanalysis"*（arXiv 2612.20473，2026；分类 `auto-LLM-benchmark`；库内 slug `arxiv-2612-20473`）。
- **原始链接**：https://arxiv.org/abs/2612.20473
- **研究领域与目标原语**：LLM 智能体与知识驱动自动化密码分析（LLM Agent / Knowledge Graph / Verifier Gate）｜关联算法：`sm4, sm3, zuc`。
- **严格边界**：核验国密核心标准算法 SM4/SM3/ZUC 测试向量基线（NGCC 商用密码参照体系）；非 119 项 NGCC 首轮候选全量分析。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `LLM 智能体与知识驱动自动化密码分析（LLM Agent / Knowledge Graph / Verifier Gate）`，针对 `sm4, sm3, zuc` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：On September 20, 2026, the Chinese Institute of Commercial Cryptography Standards published the 119 first-round candidates of its Next-generation Commercial Cryptographic Algorithms (NGCC) program: 34 signature schemes, 41 key encapsulation mechanisms, 9 key exchange protocols, and 35 hash functions. The program follows the template of the open NIST competitions for AES, SHA-3, and post-quantum cryptography. It opened just after cryptographers' ``Lee Sedol moment'' in the summer of 2026, when AI analysis overtook humans in analyzing the HAWK signature scheme. During the first 7 days of the NGCC competition, according to our harvested sources, 191 active findings were published for 89 candidates, 78 of them rated Critical: universal forgeries, signing-key recovery, trivial hash collisions, broken implicit rejection, and seeds too short for the claimed security level. Our independent evaluation effort discovered, verified, and disclosed 110 of those issues (47 Critical) using the agentic workflow described in this work; outside researchers, some AI-assisted, found the rest. Early AI-assisted findings mostly concerned implementations; by the end of the week, reproduced AI-assisted attacks also included new design-level key recovery. We describe the workflow, review loop, classification ruleset, and observed failure modes. As part of the evaluation, we also benchmarked all algorithm candidates and found that NGCC hash selection may significantly affect final public-key performance, as candidate implementations spend a large share of their cycles on ``placeholder'' hashes.
- **知识库审校注记**：arXiv 自动采集（published 2026-12-13，keyword=LLM benchmark/medium）；数值/分类待人工复核。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch13.py::_repro_490_saarinen2026_ngcc_week1`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper arxiv-2612-20473`）。
- **实测核心指标**：
  - `sm4_ok`: `True`
  - `sm3_ok`: `True`
  - `zuc_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **幻觉防护与独立验证门**：LLM 或自主智能体提出的任何密码分析声明（区分器、攻击复杂度、数学定理）必须经过确定性代码或形式化求解器的独立复核，并强制执行未见样本/负对照检验。
- **SM4 非平衡 Feistel 与线性层 L**：SM4 每次仅更新 1 个 32-bit 字且 $L(B)=B\oplus B^{\lll 2}\oplus B^{\lll 10}\oplus B^{\lll 18}\oplus B^{\lll 24}$ 单字节分支数为 5，多轮轨迹概率受密钥相关性与路径聚类影响显著。
- **SM3 双消息字 $W_j / W'_j$ 耦合**：SM3 每步同时使用 $W_j$ 与 $W'_j = W_j \oplus W_{j+4}$，修改单个消息字会同时影响相隔 4 步的两个压缩更新，多步修改需联立补偿。
- **ZUC 跨代数域运算交互**：ZUC 的 LFSR 定义在梅森素域 $\mathrm{GF}(2^{31}-1)$ 上，而 FSM 混合了模 $2^{32}$ 加法与 32-bit XOR，跨模数差分传播（模差/符号差/异或差）极易因忽略进位折返出错。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper arxiv-2612-20473
symagent repro-paper arxiv-2612-20473 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch13.py`、`src/symagent/analysis/paper_repro_suite.py`
