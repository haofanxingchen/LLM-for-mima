---
name: paper-olejnik2026-ai-grinding
description: "Paper reproduction playbook for Lukasz Olejnik, Bartosz Naskrecki (2026, arxiv-2608-21986) - AI Grinding for Fun and Cryptanalysis"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES-GCM, PRESENT, auto-LLM-agent, arxiv-2608-21986]
---

# 论文复现指南：AI Grinding for Fun and Cryptanalysis（2026）

## 1. 论文信息与边界声明
- **论文**：Lukasz Olejnik, Bartosz Naskrecki, *"AI Grinding for Fun and Cryptanalysis"*（arXiv 2608.21986，2026；分类 `auto-LLM-agent`；库内 slug `arxiv-2608-21986`）。
- **原始链接**：https://arxiv.org/abs/2608.21986
- **研究领域与目标原语**：LLM 智能体与知识驱动自动化密码分析（LLM Agent / Knowledge Graph / Verifier Gate）｜关联算法：`aes-gcm, present`。
- **严格边界**：复现精确见证 + 负对照自主假设检验闭环（AES-GCM 精确伪造见证 + PRESENT 7 轮负对照验证）；非多小时外部 LLM 循环。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `LLM 智能体与知识驱动自动化密码分析（LLM Agent / Knowledge Graph / Verifier Gate）`，针对 `aes-gcm, present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：We present an autonomous cryptanalysis workflow in which agents generate, test, and refine hypotheses before human review. The autonomous stage returns reproducible candidates with exact witnesses, controls, code, and run records. A researcher then decides whether the evidence establishes a break, defect, or coverage gap. Two failure modes recur. First, a public algebraic map or input representation erases or exposes a relation that a construction must hide. Examples include multiplication by zero, boundary coefficients of a polynomial product, quotients, characters, Schur squares, and variable-length byte encodings without boundaries. Second, a simulator, error law, or parameter certification uses a distribution different from the one claimed. Several targets fail in both ways. Every result has an exact witness and a discriminating control; every stated boundary has a proof. Three further targets yielded no attack but support narrower guarantees than a generic reading suggests. Eight published constructions fail at stated parameters or claims. A Ring-LWR commitment opens to every message with probability one. One ciphertext reveals two middle-product encryption rows. A lattice e-voting protocol loses receipt-freeness. A permutation-recovery attack against updatable encryption extends by linear algebra to the old decryption key. An explicit normal basis splits a degree-63 instance into seven degree-nine instances. A signature hash outside the lattice setting maps two printable equal-length messages to the same digest. A rerandomisable scheme's accept bit is a threshold oracle on its decryption noise. Separately, a group-ring decision claim and a multivariate MinRank hardening fail at the assumption or accounting level rather than as complete construction breaks. Each failure occurs one level above its supporting assumption.
- **知识库审校注记**：arXiv 自动采集（published 2026-08-22，keyword=LLM/agent cryptanalysis/medium）；数值/分类待人工复核。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch13.py::_repro_489_olejnik2026_ai_grinding`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.174s`（命令：`symagent repro-paper arxiv-2608-21986`）。
- **实测核心指标**：
  - `exact_witness_verified`: `True`
  - `negative_control_z_abs`: `0.0`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **幻觉防护与独立验证门**：LLM 或自主智能体提出的任何密码分析声明（区分器、攻击复杂度、数学定理）必须经过确定性代码或形式化求解器的独立复核，并强制执行未见样本/负对照检验。
- **AEAD Nonce 唯一性与 GHASH 域序**：AES-GCM 的 GHASH 采用比特反射的 $\mathrm{GF}(2^{128})$ 乘法，单次 Nonce 重用即导致认证密钥 $H$ 被二次方程求解并实现任意伪造（Forbidden Attack）。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper arxiv-2608-21986
symagent repro-paper arxiv-2608-21986 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch13.py`、`src/symagent/analysis/paper_repro_suite.py`
