---
name: paper-wang2026-mechcrypto-ngcc
description: "Paper reproduction playbook for Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li, Xiao-Shan Gao (2026, eprint-2026-3050-mechcrypto) - MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES-GCM, POLY1305, PRESENT, 4-LLM-agent, eprint-2026-3050-mechcrypto]
---

# 论文复现指南：MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates（2026）

## 1. 论文信息与边界声明
- **论文**：Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li, Xiao-Shan Gao, *"MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates"*（IACR ePrint 2026/3050，2026；分类 `4-LLM-agent`；库内 slug `eprint-2026-3050-mechcrypto`）。
- **原始链接**：https://eprint.iacr.org/2026/3050
- **研究领域与目标原语**：LLM 智能体与知识驱动自动化密码分析（LLM Agent / Knowledge Graph / Verifier Gate）｜关联算法：`aes-gcm, poly1305, present`。
- **严格边界**：运行平台盲测发现套件与多门独立验证契约，对应 MechCrypto 类型化 provenance 与验证门架构；非 NGCC 119 候选全量审计。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `LLM 智能体与知识驱动自动化密码分析（LLM Agent / Knowledge Graph / Verifier Gate）`，针对 `aes-gcm, poly1305, present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：以任务契约、类型化 provenance、自适应知识包和独立验证门为核心，对 NGCC 首轮 119 个候选做 agent 辅助密码分析；报告 115 项可比结果与 23 项 Critical。
- **知识库审校注记**：与本平台 contracts/context/evidence 设计最接近；可作为论文相关工作与架构对照。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch13.py::_repro_481_mechcrypto2026`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper eprint-2026-3050-mechcrypto`）。
- **实测核心指标**：
  - `gates_passed`: `3`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **幻觉防护与独立验证门**：LLM 或自主智能体提出的任何密码分析声明（区分器、攻击复杂度、数学定理）必须经过确定性代码或形式化求解器的独立复核，并强制执行未见样本/负对照检验。
- **AEAD Nonce 唯一性与 GHASH 域序**：AES-GCM 的 GHASH 采用比特反射的 $\mathrm{GF}(2^{128})$ 乘法，单次 Nonce 重用即导致认证密钥 $H$ 被二次方程求解并实现任意伪造（Forbidden Attack）。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-3050-mechcrypto
symagent repro-paper eprint-2026-3050-mechcrypto --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch13.py`、`src/symagent/analysis/paper_repro_suite.py`
