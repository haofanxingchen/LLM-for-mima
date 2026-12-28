---
name: paper-llm2026-neural-distinguishers
description: "Paper reproduction playbook for arXiv authors (2026, arxiv-2606-10692-llm-neural-distinguishers) - Do LLMs Make Neural Distinguishers Wise?"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SPECK, 4-LLM-agent, arxiv-2606-10692-llm-neural-distinguishers]
---

# 论文复现指南：Do LLMs Make Neural Distinguishers Wise?（2026）

## 1. 论文信息与边界声明
- **论文**：arXiv authors, *"Do LLMs Make Neural Distinguishers Wise?"*（arXiv 2606.10692，2026；分类 `4-LLM-agent`；库内 slug `arxiv-2606-10692-llm-neural-distinguishers`）。
- **原始链接**：https://arxiv.org/abs/2606.10692
- **研究领域与目标原语**：LLM 智能体与知识驱动自动化密码分析（LLM Agent / Knowledge Graph / Verifier Gate）｜关联算法：`speck`。
- **严格边界**：在 4 轮 SPECK32/64 上以 fresh-key 严格复核特征区分器（含 10 轮负对照）；防范未见密钥过拟合。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `LLM 智能体与知识驱动自动化密码分析（LLM Agent / Knowledge Graph / Verifier Gate）`，针对 `speck` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Neural distinguishers are a cryptanalysis method for symmetric-key cryptography that trains machine learning models on pairs of plaintexts and ciphertexts with specific differences in order to recover a secret key. To the best of our knowledge, no existing work has explored the use of large language models (LLMs) for neural distinguishers. In this paper, we propose LLM-based neural distinguishers through a prompt design and conduct extensive experiments with them on SPECK-32/64 to investigate whether LLMs can strengthen neural distinguishers. We then found three key insights. First, by comparing the results of LLM-based neural distinguishers with ResNet in the existing work, we demonstrate that LLMs provide no observable improvement in the performance of neural distinguishers. Second, we confirm that, at high rounds, the choice of differences is no longer effective for LLM-based neural distinguishers as well as ResNet. Third, we show that the performance of LLM-based neural distinguishers can be significantly improved by incorporating only the XOR operation results as a prompt design.
- **知识库审校注记**：提醒：神经区分器必须用未见密钥/样本复核；平台 distinguisher-eval 的 fresh-key 两半验证正是针对此类风险。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch13.py::_repro_478_llm_neural_distinguishers2026`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.078s`（命令：`symagent repro-paper arxiv-2606-10692-llm-neural-distinguishers`）。
- **实测核心指标**：
  - `speck32_4r_fresh_key_acc`: `0.885`
  - `speck32_10r_neg_control_z`: `-1.0`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **幻觉防护与独立验证门**：LLM 或自主智能体提出的任何密码分析声明（区分器、攻击复杂度、数学定理）必须经过确定性代码或形式化求解器的独立复核，并强制执行未见样本/负对照检验。
- **SPECK ARX 模加进位与旋转方向**：SPECK32/64 采用 `ROR(7)` / `ROL(2)` 与大端字解析，模加差分概率需用 Lipmaa–Moriai 精确公式，不可简化为纯 XOR 线性模型。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper arxiv-2606-10692-llm-neural-distinguishers
symagent repro-paper arxiv-2606-10692-llm-neural-distinguishers --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch13.py`、`src/symagent/analysis/paper_repro_suite.py`
