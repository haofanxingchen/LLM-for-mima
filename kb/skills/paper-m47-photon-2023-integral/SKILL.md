---
name: paper-m47-photon-2023-integral
description: "Paper reproduction playbook for PHOTON / PHOTON-Beetle Cryptanalysis Literature (2022–2024) (2023, m47-photon-2023-integral) - 7- and 8-Round Structural Integral / Zero-Sum Distinguishers on PHOTON Permutation"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PHOTON, PRESENT, 2.3-integral-and-zerosum, m47-photon-2023-integral]
---

# 论文复现指南：7- and 8-Round Structural Integral / Zero-Sum Distinguishers on PHOTON Permutation（2023）

## 1. 论文信息与边界声明
- **论文**：PHOTON / PHOTON-Beetle Cryptanalysis Literature (2022–2024), *"7- and 8-Round Structural Integral / Zero-Sum Distinguishers on PHOTON Permutation"*（IACR ToSC / ePrint，2023；分类 `2.3-integral-and-zerosum`；库内 slug `m47-photon-2023-integral`）。
- **原始链接**：https://eprint.iacr.org/2022/1090
- **研究领域与目标原语**：现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）｜关联算法：`photon, present`。
- **知识库关联攻击基准**：PHOTON-256/32/32 integral (dist 8/12r)。
- **严格边界**：核验 PHOTON-128/16/16 摘要与共享 PRESENT S 盒 3 轮可分性 64/64 比特平衡性；不含 7–8 轮完整 PHOTON 置换零和构造。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）`，针对 `photon, present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Extends integral and zero-sum distinguishers on the internal PHOTON permutation up to 7–8/12 rounds while full 12-round PHOTON-Beetle remains secure.
- **关键攻击指标（PHOTON-256/32/32）**：类型 `integral`，攻击/区分轮数 `8/12`，时间 $2^{64.0}$，数据 $2^{64.0}$，内存 $2^{32.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch12.py::_repro_472_m47_photon_integral`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`1.197s`（命令：`symagent repro-paper m47-photon-2023-integral`）。
- **实测核心指标**：
  - `photon_digest_len`: `16`
  - `shared_present_sbox_3r_div_balanced`: `4`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **SOTA 轮数与攻击口径严格对齐**：区分区分器轮数（distinguisher rounds）与密钥恢复轮数（key-recovery rounds），以及单密钥（SK）、相关密钥（RK/RTK）、半自由起始（SFS）与完整哈希碰撞的不同前提。
- **PHOTON 置换与海绵模式边界**：PHOTON 内部置换采用与 PRESENT 相同的 4-bit S 盒及序列化 MDS 矩阵，置换上的 7–12 轮零和区分器不等价于完整 PHOTON-Hash/PHOTON-Beetle 的碰撞或原像破解。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-photon-2023-integral
symagent repro-paper m47-photon-2023-integral --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch12.py`、`src/symagent/analysis/paper_repro_suite.py`
