---
name: paper-crowley2018-adiantum
description: "Paper reproduction playbook for Paul Crowley, Eric Biggers (2018, eprint-2018-720-adiantum) - Adiantum: length-preserving encryption for entry-level processors"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, XCHACHA20, AES, 1.3-K, eprint-2018-720-adiantum]
---

# 论文复现指南：Adiantum: length-preserving encryption for entry-level processors（2018）

## 1. 论文信息与边界声明
- **论文**：Paul Crowley, Eric Biggers, *"Adiantum: length-preserving encryption for entry-level processors"*（IACR ToSC 2018(4) / ePrint 2018/720，2018；分类 `1.3-K`；库内 slug `eprint-2018-720-adiantum`）。
- **原始链接**：https://eprint.iacr.org/2018/720
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`xchacha20, aes`。
- **严格边界**：核验 XChaCha20 组件并构建 HbSH 宽分组保长可逆原型验证往返一致性；非完整 Android Adiantum/NH 汇编实现。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `xchacha20, aes` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：提出面向无硬件 AES 加速低端移动设备的宽分组保长可调磁盘加密模式 Adiantum（基于 XChaCha12、 NH 与 Poly1305），部署于 Android 存储加密，弥补传统 XTS 模式在窄分组扩散上的不足。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_412_crowley2018_adiantum`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper eprint-2018-720-adiantum`）。
- **实测核心指标**：
  - `xchacha20_ok`: `True`
  - `hbsh_length_preserving_rt_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2018-720-adiantum
symagent repro-paper eprint-2018-720-adiantum --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
