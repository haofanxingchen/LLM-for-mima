---
name: paper-crowley2021-hctr2
description: "Paper reproduction playbook for Paul Crowley, Nathan Huckleberry, Eric Biggers (2021, eprint-2021-1441-hctr2) - Length-preserving encryption with HCTR2"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES, AES-GCM-SIV, 1.3-K, eprint-2021-1441-hctr2]
---

# 论文复现指南：Length-preserving encryption with HCTR2（2021）

## 1. 论文信息与边界声明
- **论文**：Paul Crowley, Nathan Huckleberry, Eric Biggers, *"Length-preserving encryption with HCTR2"*（ePrint 2021/1441，2021；分类 `1.3-K`；库内 slug `eprint-2021-1441-hctr2`）。
- **原始链接**：https://eprint.iacr.org/2021/1441
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`aes, aes-gcm-siv`。
- **严格边界**：验证 POLYVAL/SIV 组件并在 HCTR2 宽分组原型上实测尾部单比特翻转对首块全 128-bit 雪崩扩散；非完整 RFC/Linux 内核实现。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `aes, aes-gcm-siv` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：提出宽分组保长加密模式 HCTR2，结合 AES-XCTR 与 POLYVAL 泛哈希构造强伪随机置换（SPRP）， 已进入 Linux 内核与 Android 文件级加密标准栈。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_416_crowley2021_hctr2`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper eprint-2021-1441-hctr2`）。
- **实测核心指标**：
  - `polyval_siv_ok`: `True`
  - `tail_1bit_to_head_avalanche_hw`: `61`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **AES-GCM-SIV 抗误用边界与 POLYVAL**：GCM-SIV 通过 POLYVAL + 合成 IV 在 Nonce 重复时仅泄露相同明文相等性，不泄露密钥或破坏伪造安全性，但仍不替代唯一 Nonce 下的最佳隐私性。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2021-1441-hctr2
symagent repro-paper eprint-2021-1441-hctr2 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
