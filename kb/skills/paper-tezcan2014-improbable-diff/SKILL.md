---
name: paper-tezcan2014-improbable-diff
description: "Paper reproduction playbook for Cihangir Tezcan (2014, tezcan2014thesis) - Improbable Differential Cryptanalysis"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.1-A, tezcan2014thesis]
---

# 论文复现指南：Improbable Differential Cryptanalysis（2014）

## 1. 论文信息与边界声明
- **论文**：Cihangir Tezcan, *"Improbable Differential Cryptanalysis"*（PhD thesis, Middle East Technical University，2014；分类 `1.1-A`；库内 slug `tezcan2014thesis`）。
- **原始链接**：http://cihangir.forgottenlance.com/papers/phd_thesis_cihangir_tezcan.pdf
- **研究领域与目标原语**：差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）｜关联算法：`present`。
- **知识库关联攻击基准**：PRESENT-80 impossible-differential (8/31r); PRESENT-80 improbable-differential (13/31r)。
- **严格边界**：在 PRESENT 上形式化验证 4 轮不可能差分与 S 盒零概率 DDT 对计数（>120，构成低概率/不可能差分基础）；非 13 轮完整密钥恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **知识库审校注记**：已核验元数据与技术摘要（PhD thesis, Middle East Technical University, 2014），并在平台完成可运行复现。
- **关键攻击指标（PRESENT-80）**：类型 `impossible-differential`，攻击/区分轮数 `8/31`，详见原文复杂度表。
- **关键攻击指标（PRESENT-80）**：类型 `improbable-differential`，攻击/区分轮数 `13/31`，时间 $2^{62.62}$，数据 $2^{63.86}$，内存 $2^{24.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch7.py::_repro_250_tezcan2014_improbable`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.53s`（命令：`symagent repro-paper tezcan2014thesis`）。
- **实测核心指标**：
  - `present_4r_impossible`: `True`
  - `present_sbox_zero_ddt_pairs`: `129`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **单条特征 vs 差分壳聚类 & 模型隔离**：单条差分特征概率基于独立轮密钥马尔可夫假设，实际多路径汇聚（hull）或密钥相关性会改变真实概率；相关密钥/故障/神经模型结果不可与标准单密钥黑盒区分器直接横向比较。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper tezcan2014thesis
symagent repro-paper tezcan2014thesis --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch7.py`、`src/symagent/analysis/paper_repro_suite.py`
