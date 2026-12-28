---
name: paper-maskey2025-llm-crypto-bench
description: "Paper reproduction playbook for Utsav Maskey et al. (2025, arxiv-2505-24621-llm-cryptanalysis-benchmark) - Benchmarking Large Language Models for Cryptanalysis and Mismatched-Generalization"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES, 4-LLM-benchmark, arxiv-2505-24621-llm-cryptanalysis-benchmark]
---

# 论文复现指南：Benchmarking Large Language Models for Cryptanalysis and Mismatched-Generalization（2025）

## 1. 论文信息与边界声明
- **论文**：Utsav Maskey et al., *"Benchmarking Large Language Models for Cryptanalysis and Mismatched-Generalization"*（arXiv 2505.24621，2025；分类 `4-LLM-benchmark`；库内 slug `arxiv-2505-24621-llm-cryptanalysis-benchmark`）。
- **原始链接**：https://arxiv.org/abs/2505.24621
- **研究领域与目标原语**：大模型密码分析能力评测基准（LLM Cryptanalysis Benchmark）｜关联算法：`aes`。
- **严格边界**：定量对比古典移位加密（频率峰值 ≥30）与现代 AES-128（密文字节分布平坦 ≤8）的统计可区分边界；非闭源 LLM API 评测。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `大模型密码分析能力评测基准（LLM Cryptanalysis Benchmark）`，针对 `aes` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：用多领域明文/密文对评估 LLM 的解密准确率、语义理解与失配泛化，覆盖零样本/少样本/CoT 设置。
- **知识库审校注记**：与 CryptanalysisBench 互补：更偏文本解密/侧信息，不是形式化安全游戏。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch13.py::_repro_482_maskey2025_llm_bench`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper arxiv-2505-24621-llm-cryptanalysis-benchmark`）。
- **实测核心指标**：
  - `caesar_max_byte_freq`: `52`
  - `aes_max_byte_freq`: `7`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **防记忆污染与形式化安全游戏**：评估 LLM 密码分析能力时必须隔离元数据泄露、防止训练语料记忆污染，并采用可机检的加密安全游戏（如随机新鲜密钥区分/伪造游戏）打分。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper arxiv-2505-24621-llm-cryptanalysis-benchmark
symagent repro-paper arxiv-2505-24621-llm-cryptanalysis-benchmark --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch13.py`、`src/symagent/analysis/paper_repro_suite.py`
