---
name: paper-amin2023-lille-stream
description: "Paper reproduction playbook for Vahid Amin-Ghafari, Mohammad Ali Orumiehchiha, Saeed Rostami (2023, eprint-2023-111) - An Attack on the LILLE Stream Cipher"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.1-F, eprint-2023-111]
---

# 论文复现指南：An Attack on the LILLE Stream Cipher（2023）

## 1. 论文信息与边界声明
- **论文**：Vahid Amin-Ghafari, Mohammad Ali Orumiehchiha, Saeed Rostami, *"An Attack on the LILLE Stream Cipher"*（ePrint 2023/111，2023；分类 `1.1-F`；库内 slug `eprint-2023-111`）。
- **原始链接**：https://eprint.iacr.org/2023/111
- **研究领域与目标原语**：代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）｜关联算法：`present`。
- **严格边界**：在 8-bit 缩放双密钥 Even–Mansour 小状态流密码原型上实测生日碰撞步长（≤32）；非完整 LILLE-40 2^50.7 区分攻击。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：A few small-state stream ciphers (SSCs) were proposed for constrained environments. All of the SSCs before the LILLE stream cipher suffered from distinguishing attacks and fast correlation attacks. The designers of LILLE claimed that it is based on the well-studied two-key Even-Mansour scheme and so is resistant to various types of attacks. This paper proposes a distinguishing attack on LILLE, the first attack since 2018. The data and time complexities to attack LILLE-40 are 2^(50.7) and 2^(41.2), respectively. We verified practically our attack on a halved version of LILLE-40. A countermeasure is suggested to strengthen LILLE against the proposed attack. We hope our attack opens the door to more cryptanalyses of LILLE.
- **知识库审校注记**：ePrint 搜索自动采集（2023-01-29，keyword=stream+stream-specific attack/high）；轮数/复杂度等数值待按原文人工核验。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch9.py::_repro_332_lille2023_em_stream`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper eprint-2023-111`）。
- **实测核心指标**：
  - `scaled_state_bits`: `8`
  - `truncated_out_bits`: `6`
  - `first_collision_step`: `4`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **超多项式退化与缩放参数边界**：立方攻击中 BLR 线性检验须配合多组独立随机密钥验真以防常量 0 退化；代数（XL/Gröbner/CICO）与快速相关攻击在缩减规模上验证原理，外推至全尺寸须计入矩阵秩与内存指数爆炸。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2023-111
symagent repro-paper eprint-2023-111 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch9.py`、`src/symagent/analysis/paper_repro_suite.py`
