---
name: paper-liu2026-prsc-llm-watermark
description: "Paper reproduction playbook for Shuiyin Liu, Amin Sakzad (2026, arxiv-2611-39688) - Concrete Cryptanalysis of the Permuted Reed--Solomon Pseudorandom Code for LLM Watermarking"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SHA256, 1.1-F, arxiv-2611-39688]
---

# 论文复现指南：Concrete Cryptanalysis of the Permuted Reed--Solomon Pseudorandom Code for LLM Watermarking（2026）

## 1. 论文信息与边界声明
- **论文**：Shuiyin Liu, Amin Sakzad, *"Concrete Cryptanalysis of the Permuted Reed--Solomon Pseudorandom Code for LLM Watermarking"*（arXiv，2026；分类 `1.1-F`；库内 slug `arxiv-2611-39688`）。
- **原始链接**：http://arxiv.org/abs/2611.39688v1
- **研究领域与目标原语**：代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）｜关联算法：`sha256`。
- **严格边界**：在 F_17(n=16, k=2) 置换 Reed-Solomon 伪随机码上实证无密钥成对位置一致数区分器：合法码字一致数恒 ≤1 而随机向量频繁 ≥2。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）`，针对 `sha256` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Pseudorandom error-correcting codes (PRCs) give undetectable and robust watermarks for large language models (LLMs). To our knowledge, the permuted Reed--Solomon code (PRSC) is the most robust PRC against worst-case edits, and its security rests on an asymptotic conjecture that has not been tested at deployable sizes. We give a keyless distinguisher for PRSC that counts the symbols at which two responses agree, a count that the secret permutations leave unchanged. We derive the exact distribution of the agreement count and the resulting sample cost $T\approx 6/\sqrt{D}$, where $D$ is the information per pair of responses. The cost $T$ grows as $2^{Θ(k\log k)}$ in the message dimension $k$, which is superpolynomial in the code length $n$, so it does not contradict the conjecture, which requires $T=\mathrm{poly}(n)$. Expressed in tokens, the cost depends on the language model only through its mean bit-flip probability $\bar{p}$ and its embedded bits per token $κ$. Under an i.i.d. symbol model, we show that no dimension $k\geq 2$ is decodable within the Guruswami--Sudan radius once $\bar{p}\geq 1-1/\sqrt{2}$. With measured GPT-2 and Llama-2-7B statistics at gate $τ=0.2$, this translates to the fact that a 300-word response gives a cost between $2^{29}$ and $2^{58}$ (extra channel noise $η=0.1$ or $0.2$), and $2^{128}$ needs about 1000--1600 words for GPT-2 and 3500--4400 for Llama-2-7B. Our end-to-end experiments on both models, at code length $17$, agree with the predicted cost
- **知识库审校注记**：arXiv API 自动检索草稿；需人工分类与核验。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch9.py::_repro_351_liu2026_prsc_watermark`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.009s`（命令：`symagent repro-paper arxiv-2611-39688`）。
- **实测核心指标**：
  - `field_q`: `17`
  - `code_len_n`: `16`
  - `dim_k`: `2`
  - `max_distinct_prsc_agreements`: `1`
  - `random_pairs_with_ge2_agreements_of_200`: `51`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **超多项式退化与缩放参数边界**：立方攻击中 BLR 线性检验须配合多组独立随机密钥验真以防常量 0 退化；代数（XL/Gröbner/CICO）与快速相关攻击在缩减规模上验证原理，外推至全尺寸须计入矩阵秩与内存指数爆炸。
- **SHA-256 压缩函数与全哈希边界**：单步/缩减步消息修改或半自由起始（SFS）碰撞/原像仅针对压缩函数内部条件，不等价于带标准 IV 与 Merkle–Damgård 长度填充的完整 SHA-256 碰撞。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper arxiv-2611-39688
symagent repro-paper arxiv-2611-39688 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch9.py`、`src/symagent/analysis/paper_repro_suite.py`
