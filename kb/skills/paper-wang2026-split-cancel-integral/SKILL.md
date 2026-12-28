---
name: paper-wang2026-split-cancel-integral
description: "Paper reproduction playbook for Dachao Wang, Hosein Hadipour, Simon Gerhalter (2026, eprint-2026-1402) - On Extending Integral Distinguishers"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, GIFT, SIMON, 1.1-E, eprint-2026-1402]
---

# 论文复现指南：On Extending Integral Distinguishers（2026）

## 1. 论文信息与边界声明
- **论文**：Dachao Wang, Hosein Hadipour, Simon Gerhalter, *"On Extending Integral Distinguishers"*（ePrint 2026/1402，2026；分类 `1.1-E`；库内 slug `eprint-2026-1402`）。
- **原始链接**：https://eprint.iacr.org/2026/1402
- **研究领域与目标原语**：积分、可分性与单项式预测分析（Integral / Division Property / Zero-Sum）｜关联算法：`present, gift, simon`。
- **知识库关联攻击基准**：PRESENT-80 integral (dist 9/31r); GIFT-64 integral (dist 10/28r); GIFT-128 integral (dist 12/40r); SIMON32/64 integral (dist 15/32r)。
- **严格边界**：精确核验 PRESENT S 盒存在最小坐标代数次数 2（<3），并在 1 轮 3 活跃比特（8 明文）下实测验证对应位仍严格平衡（Split-and-Cancel +1 轮原理）。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `积分、可分性与单项式预测分析（Integral / Division Property / Zero-Sum）`，针对 `present, gift, simon` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Proposes Split-and-Cancel, combining exact expansion in a short final part with an oracle on preceding rounds to extract key-independent and weak-key integral combinations; improves deterministic integral distinguishers for SIMON, SIMECK, SPECK, PRESENT and GIFT by one round at standard block sizes.
- **知识库审校注记**：2026 年积分区分器扩展；Table 1 给出 core round、data、basis dimension（单比特输出时即平衡比特数）和弱密钥比例。
- **关键攻击指标（PRESENT-80）**：类型 `integral`，攻击/区分轮数 `9/31`，数据 $2^{63.0}$。
- **关键攻击指标（GIFT-64）**：类型 `integral`，攻击/区分轮数 `10/28`，数据 $2^{61.0}$。
- **关键攻击指标（GIFT-128）**：类型 `integral`，攻击/区分轮数 `12/40`，数据 $2^{127.0}$。
- **关键攻击指标（SIMON32/64）**：类型 `integral`，攻击/区分轮数 `15/32`，数据 $2^{31.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch9.py::_repro_325_wang2026_split_and_cancel`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper eprint-2026-1402`）。
- **实测核心指标**：
  - `present_sbox_coord_degrees`: `[2, 3, 3, 3]`
  - `deg2_coord_indices`: `[0]`
  - `extended_1r_3active_bit_balanced`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **充分条件边界与高阶可整除性**：传统可分性给出的平衡位是充分而非必要条件（未知不代表不平衡）；扩展至三子集可分性、单项式预测或 Split-and-Cancel 时，务必在多组随机密钥下实测异或和为 0 以排除位序错误。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **GIFT S 盒与密钥注入位置**：GIFT 4-bit S 盒为硬件极简牺牲了差分均匀度（精确 DU=6 而非 4）；且 GIFT-64 轮密钥仅异或至每个半字节的低 2 位，相关密钥/单密钥分析不可混用。
- **SIMON / Simeck AND 门二次非线性**：轮函数 $f(x)=(x^{\lll 1}\& x^{\lll 8})\oplus x^{\lll 2}$ 具有显著的差分壳聚类与低代数次数特性，单条 trail 概率常低估真实差分壳概率数个数量级。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-1402
symagent repro-paper eprint-2026-1402 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch9.py`、`src/symagent/analysis/paper_repro_suite.py`
