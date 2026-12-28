---
name: paper-m47-xoodyak-2022-dl-cube
description: "Paper reproduction playbook for Xoodoo/Xoodyak NIST LWC Third-Party Cryptanalysis (2021–2025) (2024, m47-xoodyak-2022-dl-cube) - Differential-Linear Key Recovery and 6-Round Conditional Cube Attacks on Xoodoo / Xoodyak"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, XOODYAK, XOODOO, 2.2-differential-linear-and-cube, m47-xoodyak-2022-dl-cube]
---

# 论文复现指南：Differential-Linear Key Recovery and 6-Round Conditional Cube Attacks on Xoodoo / Xoodyak（2024）

## 1. 论文信息与边界声明
- **论文**：Xoodoo/Xoodyak NIST LWC Third-Party Cryptanalysis (2021–2025), *"Differential-Linear Key Recovery and 6-Round Conditional Cube Attacks on Xoodoo / Xoodyak"*（IACR ToSC / ePrint 2021–2024，2024；分类 `2.2-differential-linear-and-cube`；库内 slug `m47-xoodyak-2022-dl-cube`）。
- **原始链接**：https://eprint.iacr.org/2021/1222
- **研究领域与目标原语**：现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）｜关联算法：`xoodyak, xoodoo`。
- **知识库关联攻击基准**：Xoodyak-AEAD conditional-cube (6/12r)。
- **严格边界**：核验 Xoodyak Cyclist 模式与 Xoodoo 3-bit χ 层精确 DLCT 极值（4）；不含 6 轮条件立方密钥恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）`，针对 `xoodyak, xoodoo` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Documents 6/12-round conditional cube key recovery on Xoodyak AEAD (T=2^43.8) and 4–5-round differential-linear distinguishers on Xoodoo.
- **关键攻击指标（Xoodyak-AEAD）**：类型 `conditional-cube`，攻击/区分轮数 `6/12`，时间 $2^{43.8}$，数据 $2^{43.8}$，内存 $2^{32.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch12.py::_repro_466_m47_xoodyak_dl_cube`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper m47-xoodyak-2022-dl-cube`）。
- **实测核心指标**：
  - `xoodyak_cyclist_ok`: `True`
  - `xoodoo_chi3_max_dlct`: `4`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **SOTA 轮数与攻击口径严格对齐**：区分区分器轮数（distinguisher rounds）与密钥恢复轮数（key-recovery rounds），以及单密钥（SK）、相关密钥（RK/RTK）、半自由起始（SFS）与完整哈希碰撞的不同前提。
- **Xoodyak Cyclist 模式状态域分离**：Xoodyak 在哈希与 AEAD 模式下通过域分离字节区分 Absorb/Squeeze 阶段，验证向量时须严格核对阶段填充字节。
- **Xoodoo / Xoodyak 3-bit χ 层对称性**：Xoodoo 的 3-bit χ 层正逆向代数次数均为 2（不同于 Keccak 的 2/3 非对称），复现零和或条件立方攻击时须区分置换区分器与带密钥 AEAD 恢复。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-xoodyak-2022-dl-cube
symagent repro-paper m47-xoodyak-2022-dl-cube --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch12.py`、`src/symagent/analysis/paper_repro_suite.py`
