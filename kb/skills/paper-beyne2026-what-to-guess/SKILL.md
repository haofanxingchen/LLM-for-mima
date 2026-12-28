---
name: paper-beyne2026-what-to-guess
description: "Paper reproduction playbook for Tim Beyne, Gregor Leander, Patrick Neumann, Yevhen Perehuda, Michiel Verbauwhede (2026, eprint-2026-1897) - What to Guess in Key-Recovery Attacks?"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, SIMON, 1.3-K, eprint-2026-1897]
---

# 论文复现指南：What to Guess in Key-Recovery Attacks?（2026）

## 1. 论文信息与边界声明
- **论文**：Tim Beyne, Gregor Leander, Patrick Neumann, Yevhen Perehuda, Michiel Verbauwhede, *"What to Guess in Key-Recovery Attacks?"*（ASIACRYPT 2026 / ePrint 2026/1897，2026；分类 `1.3-K`；库内 slug `eprint-2026-1897`）。
- **原始链接**：https://doi.org/10.1007/978-3-032-45182-8_11
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`present, simon`。
- **知识库关联攻击基准**：PRESENT-80 integral (13/31r); SIMON32/64 integral (21/32r); SIMON32/64 zero-correlation-linear (20/32r)。
- **严格边界**：计算 PRESENT S 盒低次坐标位的精确 Fourier 支撑集，验证稀疏支撑减少密钥恢复猜测维度原理；非 13/21 轮完整密钥恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `present, simon` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Enumerates linear trails to compute the affine hull of the Fourier support of a key-recovery map, identifying the smallest key subspace that must be guessed; improves published integral, linear, differential-linear and zero-correlation attacks on PRESENT, SIMON, SKINNY and GIFT.
- **知识库审校注记**：2026 年密钥恢复最小猜测集方法；ePrint 2026/1897 全文已核对，表中含 PRESENT 13 轮 integral、SIMON 21 轮 integral 与多组 SIMON linear/ZC 改进。
- **关键攻击指标（PRESENT-80）**：类型 `integral`，攻击/区分轮数 `13/31`，时间 $2^{75.0}$，数据 $2^{63.0}$。
- **关键攻击指标（SIMON32/64）**：类型 `integral`，攻击/区分轮数 `21/32`，时间 $2^{52.75}$，数据 $2^{31.0}$。
- **关键攻击指标（SIMON32/64）**：类型 `zero-correlation-linear`，攻击/区分轮数 `20/32`，时间 $2^{51.21}$，数据 $2^{32.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_432_beyne2026_what_to_guess`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper eprint-2026-1897`）。
- **实测核心指标**：
  - `present_sbox_bit0_fourier_support_size`: `4`
  - `sparse_fourier_support_saves_key_guesses`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **SIMON / Simeck AND 门二次非线性**：轮函数 $f(x)=(x^{\lll 1}\& x^{\lll 8})\oplus x^{\lll 2}$ 具有显著的差分壳聚类与低代数次数特性，单条 trail 概率常低估真实差分壳概率数个数量级。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-1897
symagent repro-paper eprint-2026-1897 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
