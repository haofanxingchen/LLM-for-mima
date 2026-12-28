---
name: paper-zhou2026-dkg-sca
description: "Paper reproduction playbook for Wenquan Zhou, An Wang, Yaoling Ding, Jiakun Li, Jingqi Zhang, Liehuang Zhu (2026, eprint-2026-2838-dkg) - DKG: A Dual-Layer Knowledge Graph and LLM Co-Driven Framework for Fully Automat..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES, SM4, 4-LLM-agent, eprint-2026-2838-dkg]
---

# 论文复现指南：DKG: A Dual-Layer Knowledge Graph and LLM Co-Driven Framework for Fully Automated Side-Channel Analysis of Cryptosystems（2026）

## 1. 论文信息与边界声明
- **论文**：Wenquan Zhou, An Wang, Yaoling Ding, Jiakun Li, Jingqi Zhang, Liehuang Zhu, *"DKG: A Dual-Layer Knowledge Graph and LLM Co-Driven Framework for Fully Automated Side-Channel Analysis of Cryptosystems"*（IACR ePrint 2026/2838，2026；分类 `4-LLM-agent`；库内 slug `eprint-2026-2838-dkg`）。
- **原始链接**：https://eprint.iacr.org/2026/2838
- **研究领域与目标原语**：LLM 智能体与知识驱动自动化密码分析（LLM Agent / Knowledge Graph / Verifier Gate）｜关联算法：`aes, sm4`。
- **严格边界**：在 128 条模拟含噪汉明重量轨迹上运行真实 AES SubBytes 相关功耗分析（CPA）100% 恢复密钥字节 0x5A 并核验 SM4；非物理芯片示波器采集。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `LLM 智能体与知识驱动自动化密码分析（LLM Agent / Knowledge Graph / Verifier Gate）`，针对 `aes, sm4` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：双层知识图谱 + LLM 三步抽取 + 闭环攻击；166 篇文档构建 1,334 实体/1,813 关系，在 AES/DES/SM4 的 8 个数据集上达到 97.5% 端到端密钥恢复。
- **知识库审校注记**：侧信道方向，但“领域知识显式组织 + 运行时检索驱动闭环”对本平台 KB/图谱设计有直接借鉴。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch13.py::_repro_480_dkg2026_kg_sca`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.019s`（命令：`symagent repro-paper eprint-2026-2838-dkg`）。
- **实测核心指标**：
  - `aes_cpa_recovered_key_byte`: `0x5a`
  - `cpa_pearson_r`: `0.9497`
  - `sm4_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **幻觉防护与独立验证门**：LLM 或自主智能体提出的任何密码分析声明（区分器、攻击复杂度、数学定理）必须经过确定性代码或形式化求解器的独立复核，并强制执行未见样本/负对照检验。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **SM4 非平衡 Feistel 与线性层 L**：SM4 每次仅更新 1 个 32-bit 字且 $L(B)=B\oplus B^{\lll 2}\oplus B^{\lll 10}\oplus B^{\lll 18}\oplus B^{\lll 24}$ 单字节分支数为 5，多轮轨迹概率受密钥相关性与路径聚类影响显著。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-2838-dkg
symagent repro-paper eprint-2026-2838-dkg --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch13.py`、`src/symagent/analysis/paper_repro_suite.py`
