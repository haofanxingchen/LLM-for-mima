---
name: paper-boura2024-symmetric-vol2
description: "Paper reproduction playbook for Christina Boura (Editor), María Naya-Plasencia (Editor) (2024, boura2024symmetric-cryptography-2) - Symmetric Cryptography, Volume 2: Cryptanalysis and Future Directions"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.3-K, boura2024symmetric-cryptography-2]
---

# 论文复现指南：Symmetric Cryptography, Volume 2: Cryptanalysis and Future Directions（2024）

## 1. 论文信息与边界声明
- **论文**：Christina Boura (Editor), María Naya-Plasencia (Editor), *"Symmetric Cryptography, Volume 2: Cryptanalysis and Future Directions"*（Wiley-ISTE，2024；分类 `1.3-K`；库内 slug `boura2024symmetric-cryptography-2`）。
- **原始链接**：https://www.wiley.com/en-us/9781789451474
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`present`。
- **严格边界**：在 PRESENT 4-bit S 盒上联合核验 DDT、LAT、BCT、DLCT 四大密码分析核心连通表指标；属分析教材总览。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：两卷本对称密码教材的第二卷：覆盖差分、线性、不可能差分、零相关、积分、回旋镖、MitM、代数等分析技术，以及后量子安全等未来方向；可作为方法卡的总览教材。
- **知识库审校注记**：ISBN 978-1-789-45147-4；2024 年 1 月 Wiley-ISTE。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_426_boura2024_vol2_cryptanalysis`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper boura2024symmetric-cryptography-2`）。
- **实测核心指标**：
  - `present_du`: `4`
  - `present_nl`: `4.0`
  - `present_bu`: `16`
  - `present_dlct`: `8`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper boura2024symmetric-cryptography-2
symagent repro-paper boura2024symmetric-cryptography-2 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
