---
name: paper-m47-deoxys384-2023-rectangle
description: "Paper reproduction playbook for Hosein Hadipour, Ling Song, Xiaoyang Dong, et al. (2023, m47-deoxys384-2023-rectangle) - Related-Tweakey Rectangle Attacks on 13- and 14-Round Deoxys-BC-384"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, DEOXYS-BC, AES, 2.1-rectangle-attack, m47-deoxys384-2023-rectangle]
---

# 论文复现指南：Related-Tweakey Rectangle Attacks on 13- and 14-Round Deoxys-BC-384（2023）

## 1. 论文信息与边界声明
- **论文**：Hosein Hadipour, Ling Song, Xiaoyang Dong, et al., *"Related-Tweakey Rectangle Attacks on 13- and 14-Round Deoxys-BC-384"*（IACR ToSC / EUROCRYPT 2022–2024，2023；分类 `2.1-rectangle-attack`；库内 slug `m47-deoxys384-2023-rectangle`）。
- **原始链接**：https://eprint.iacr.org/2022/1320
- **研究领域与目标原语**：现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）｜关联算法：`deoxys-bc, aes`。
- **知识库关联攻击基准**：Deoxys-BC-384 rectangle (14/16r)。
- **严格边界**：验证 Deoxys-BC 活跃 S 盒分析与底层 AES S 盒精确 BCT 均匀度（BU=6）；不含 13/14 轮相关 Tweakey 完整矩形恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）`，针对 `deoxys-bc, aes` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Extends related-tweakey rectangle key recovery on Deoxys-BC-384 to 13–14 out of 16 rounds using refined BCT/boomerang key-recovery frameworks.
- **关键攻击指标（Deoxys-BC-384）**：类型 `rectangle`，攻击/区分轮数 `14/16`，时间 $2^{249.6}$，数据 $2^{125.0}$，内存 $2^{126.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch12.py::_repro_462_m47_deoxys384_rectangle`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`2.865s`（命令：`symagent repro-paper m47-deoxys384-2023-rectangle`）。
- **实测核心指标**：
  - `deoxys_active_ok`: `True`
  - `aes_sbox_bu`: `6`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **SOTA 轮数与攻击口径严格对齐**：区分区分器轮数（distinguisher rounds）与密钥恢复轮数（key-recovery rounds），以及单密钥（SK）、相关密钥（RK/RTK）、半自由起始（SFS）与完整哈希碰撞的不同前提。
- **Deoxys-BC 线性 Tweakey 抵消规律**：Deoxys-BC-256/384 基于 AES 轮函数与线性 Tweakey 调度，相关 Tweakey 矩形攻击允许在多轮精确抵消活跃字节，与单密钥宽轨迹界完全不同。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-deoxys384-2023-rectangle
symagent repro-paper m47-deoxys384-2023-rectangle --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch12.py`、`src/symagent/analysis/paper_repro_suite.py`
