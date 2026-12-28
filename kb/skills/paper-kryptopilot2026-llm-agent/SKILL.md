---
name: paper-kryptopilot2026-llm-agent
description: "Paper reproduction playbook for KryptoPilot authors (2026, arxiv-2601-09129-kryptopilot) - KryptoPilot: An Open-World Knowledge-Augmented LLM Agent for Automated Cryptographic Exploitation"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES-GCM, LED, 4-LLM-agent, arxiv-2601-09129-kryptopilot]
---

# 论文复现指南：KryptoPilot: An Open-World Knowledge-Augmented LLM Agent for Automated Cryptographic Exploitation（2026）

## 1. 论文信息与边界声明
- **论文**：KryptoPilot authors, *"KryptoPilot: An Open-World Knowledge-Augmented LLM Agent for Automated Cryptographic Exploitation"*（arXiv 2601.09129，2026；分类 `4-LLM-agent`；库内 slug `arxiv-2601-09129-kryptopilot`）。
- **原始链接**：https://arxiv.org/abs/2601.09129
- **研究领域与目标原语**：LLM 智能体与知识驱动自动化密码分析（LLM Agent / Knowledge Graph / Verifier Gate）｜关联算法：`aes-gcm, led`。
- **严格边界**：复现知识增强工具链自动调用（AES-GCM 禁止攻击验真与 MDS 分支数工具核验）；非在线 LLM CTF 实盘对局。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `LLM 智能体与知识驱动自动化密码分析（LLM Agent / Knowledge Graph / Verifier Gate）`，针对 `aes-gcm, led` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：面向密码 CTF/利用的知识增强智能体，强调细粒度外部知识、持久工作区、专用 SageMath 环境和治理/成本路由；在 InterCode-CTF、NYU-CTF 与真实比赛中评估。
- **知识库审校注记**：核心启示：知识粒度比模型规模更关键；SymAgent 的方法卡/知识包是对应的结构化实现。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch13.py::_repro_477_kryptopilot2026`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.252s`（命令：`symagent repro-paper arxiv-2601-09129-kryptopilot`）。
- **实测核心指标**：
  - `aes_gcm_exploit_verified`: `True`
  - `mds_tool_verified`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **幻觉防护与独立验证门**：LLM 或自主智能体提出的任何密码分析声明（区分器、攻击复杂度、数学定理）必须经过确定性代码或形式化求解器的独立复核，并强制执行未见样本/负对照检验。
- **AEAD Nonce 唯一性与 GHASH 域序**：AES-GCM 的 GHASH 采用比特反射的 $\mathrm{GF}(2^{128})$ 乘法，单次 Nonce 重用即导致认证密钥 $H$ 被二次方程求解并实现任意伪造（Forbidden Attack）。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper arxiv-2601-09129-kryptopilot
symagent repro-paper arxiv-2601-09129-kryptopilot --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch13.py`、`src/symagent/analysis/paper_repro_suite.py`
