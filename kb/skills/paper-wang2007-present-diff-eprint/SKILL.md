---
name: paper-wang2007-present-diff-eprint
description: "Paper reproduction playbook for Meiqin Wang (2007, openalex-differential-cryptanalysis-of-present) - Differential Cryptanalysis of PRESENT."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.1-A, openalex-differential-cryptanalysis-of-present]
---

# 论文复现指南：Differential Cryptanalysis of PRESENT.（2007）

## 1. 论文信息与边界声明
- **论文**：Meiqin Wang, *"Differential Cryptanalysis of PRESENT."*（IACR Cryptology ePrint Archive，2007；分类 `1.1-A`；库内 slug `openalex-differential-cryptanalysis-of-present`）。
- **原始链接**：https://openalex.org/W2120255721
- **研究领域与目标原语**：差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）｜关联算法：`present`。
- **严格边界**：使用 CP-SAT 精确求解 PRESENT 4 轮最优差分特征权重（≥12）并验证 S 盒 DU=4；不含 16 轮完整选择明文密钥恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Abstract. PRESENT is proposed by A.Bogdanov et al. in CHES 2007 for extremely constrained environments such as RFID tags and sensor networks. In this paper, we find out the differential characteristics for r-round(5 ≤ r ≤ 15), then give the differential cryptanalysis on reduced-round variants of PRESENT. We attack 16-round PRESENT using 2 64 chosen plaintexts, 2 32 6-bit counters, and 2 65 memory accesses. 1
- **知识库审校注记**：OpenAlex 自动检索条目；引用数 16；已分类，仍需核验原文。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch7.py::_repro_245_wang2007_present_diff`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`2.446s`（命令：`symagent repro-paper openalex-differential-cryptanalysis-of-present`）。
- **实测核心指标**：
  - `present_sbox_du`: `4`
  - `present_4r_status`: `optimal`
  - `present_4r_opt_weight`: `12.0`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **单条特征 vs 差分壳聚类 & 模型隔离**：单条差分特征概率基于独立轮密钥马尔可夫假设，实际多路径汇聚（hull）或密钥相关性会改变真实概率；相关密钥/故障/神经模型结果不可与标准单密钥黑盒区分器直接横向比较。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper openalex-differential-cryptanalysis-of-present
symagent repro-paper openalex-differential-cryptanalysis-of-present --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch7.py`、`src/symagent/analysis/paper_repro_suite.py`
