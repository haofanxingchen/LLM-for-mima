---
name: paper-zhang2026-division-upper-bounds
description: "Paper reproduction playbook for Yu Zhang, Wenling Wu, Yafei Zheng, Lei Zhang, Yongxia Mao (2026, doi-10-1007-s10623-025-01750-5) - Research on constructing integral distinguishers for block ciphers via the division pr..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, GIFT, SKINNY, AES, 1.1-E, doi-10-1007-s10623-025-01750-5]
---

# 论文复现指南：Research on constructing integral distinguishers for block ciphers via the division property（2026）

## 1. 论文信息与边界声明
- **论文**：Yu Zhang, Wenling Wu, Yafei Zheng, Lei Zhang, Yongxia Mao, *"Research on constructing integral distinguishers for block ciphers via the division property"*（Designs, Codes and Cryptography 94 (2026)，2026；分类 `1.1-E`；库内 slug `doi-10-1007-s10623-025-01750-5`）。
- **原始链接**：https://doi.org/10.1007/s10623-025-01750-5
- **研究领域与目标原语**：积分、可分性与单项式预测分析（Integral / Division Property / Zero-Sum）｜关联算法：`present, gift, skinny, aes`。
- **严格边界**：跨 PRESENT/GIFT/SKINNY/AES 核验 S 盒精确代数次数并与 3 轮 PRESENT 可分性平衡集对照；不含全轮动态约束 MILP 不存在性证明。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `积分、可分性与单项式预测分析（Integral / Division Property / Zero-Sum）`，针对 `present, gift, skinny, aes` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Proposes a general framework for upper-bounding integral distinguishers via the division property, with dynamic constraints for 16/32/64-dimensional linear layers and two-stage propagation; proves absence of division-property integral distinguishers for 5-round ARIA, 14-round SM4, 10/13-round uBlock, 5-round AES, 13-round Ascon, 11-round GIFT-64, 13-round SKINNY-64, 10-round PRESENT and 14-round CRAFT.
- **知识库审校注记**：DCC 2026；与 KB 中 SM4/PRESENT/GIFT/SKINNY/Ascon/CRAFT 的积分轮数边界直接相关。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch9.py::_repro_324_zhang2026_div_bounds`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`1.228s`（命令：`symagent repro-paper doi-10-1007-s10623-025-01750-5`）。
- **实测核心指标**：
  - `sbox_degrees`: `{"present": 3, "gift": 3, "skinny": 3, "aes": 7}`
  - `present_3r_div_sampled_balanced`: `4`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **充分条件边界与高阶可整除性**：传统可分性给出的平衡位是充分而非必要条件（未知不代表不平衡）；扩展至三子集可分性、单项式预测或 Split-and-Cancel 时，务必在多组随机密钥下实测异或和为 0 以排除位序错误。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **GIFT S 盒与密钥注入位置**：GIFT 4-bit S 盒为硬件极简牺牲了差分均匀度（精确 DU=6 而非 4）；且 GIFT-64 轮密钥仅异或至每个半字节的低 2 位，相关密钥/单密钥分析不可混用。
- **SKINNY Tweakey 线性编排与稀疏扩散**：SKINNY MixColumns 分支数仅为 2（显著低于 MDS），Tweakey 按单元置换与 LFSR 线性更新；单密钥（SK）与相关 Tweakey（RTK）轮数口径必须严格隔离。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper doi-10-1007-s10623-025-01750-5
symagent repro-paper doi-10-1007-s10623-025-01750-5 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch9.py`、`src/symagent/analysis/paper_repro_suite.py`
