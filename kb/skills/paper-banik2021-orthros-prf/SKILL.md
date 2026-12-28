---
name: paper-banik2021-orthros-prf
description: "Paper reproduction playbook for Subhadeep Banik, Takanori Isobe, Fukang Liu, Kazuhiko Minematsu, Kosei Sakamoto (2021, tosc2021-orthros) - Orthros: A Low-Latency PRF"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.3-K, tosc2021-orthros]
---

# 论文复现指南：Orthros: A Low-Latency PRF（2021）

## 1. 论文信息与边界声明
- **论文**：Subhadeep Banik, Takanori Isobe, Fukang Liu, Kazuhiko Minematsu, Kosei Sakamoto, *"Orthros: A Low-Latency PRF"*（IACR ToSC 2021(1), pp. 37–77，2021；分类 `1.3-K`；库内 slug `tosc2021-orthros`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2021.i1.37-77
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`present`。
- **严格边界**：以两路 6 轮 PRESENT 构造 Orthros 类双分支置换异或（SoP）PRF 原型，验证输出分布均匀与单比特雪崩扩散。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：提出通过双分支置换异或（EDM/SoP）实现的超低延迟伪随机函数 Orthros，展示从可逆置换迈向不可逆 PRF 对降低物理延迟与抵抗逆向攻击的潜力。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_417_banik2021_orthros`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.01s`（命令：`symagent repro-paper tosc2021-orthros`）。
- **实测核心指标**：
  - `sop_distinct_64`: `True`
  - `sop_1bit_avalanche_hw_64b`: `34`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper tosc2021-orthros
symagent repro-paper tosc2021-orthros --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
