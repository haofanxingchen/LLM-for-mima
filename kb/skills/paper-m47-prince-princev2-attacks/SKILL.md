---
name: paper-m47-prince-princev2-attacks
description: "Paper reproduction playbook for Anne Canteaut et al., Doröz Bozdemir et al. (SAC 2020 / ToSC 2021–2023) (2023, m47-prince-princev2-2020-2023) - 10/11-Round Single-Key Attacks on PRINCE and 8-Round Division-Property In..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRINCE, 2.1-differential-and-integral, m47-prince-princev2-2020-2023]
---

# 论文复现指南：10/11-Round Single-Key Attacks on PRINCE and 8-Round Division-Property Integral Attack on PRINCEv2（2023）

## 1. 论文信息与边界声明
- **论文**：Anne Canteaut et al., Doröz Bozdemir et al. (SAC 2020 / ToSC 2021–2023), *"10/11-Round Single-Key Attacks on PRINCE and 8-Round Division-Property Integral Attack on PRINCEv2"*（SAC 2020 / IACR ToSC，2023；分类 `2.1-differential-and-integral`；库内 slug `m47-prince-princev2-2020-2023`）。
- **原始链接**：https://eprint.iacr.org/2020/1269
- **研究领域与目标原语**：现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）｜关联算法：`prince`。
- **知识库关联攻击基准**：PRINCE multiple-differential (10/12r)。
- **严格边界**：核验 PRINCE 官方向量、M 层分支数（4）与 S 盒代数次数（3）；非 10/11 轮单密钥及 PRINCEv2 8 轮积分恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）`，针对 `prince` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Documents 10–11/12-round single-key attacks on PRINCE (multiple-differential/MitM) and 8/12-round division-property integral KR on PRINCEv2.
- **关键攻击指标（PRINCE）**：类型 `multiple-differential`，攻击/区分轮数 `10/12`，时间 $2^{60.0}$，数据 $2^{57.9}$，内存 $2^{61.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch12.py::_repro_449_m47_prince_princev2`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.055s`（命令：`symagent repro-paper m47-prince-princev2-2020-2023`）。
- **实测核心指标**：
  - `prince_kat_ok`: `True`
  - `prince_m_branch_number`: `4`
  - `prince_sbox_deg`: `3`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **SOTA 轮数与攻击口径严格对齐**：区分区分器轮数（distinguisher rounds）与密钥恢复轮数（key-recovery rounds），以及单密钥（SK）、相关密钥（RK/RTK）、半自由起始（SFS）与完整哈希碰撞的不同前提。
- **PRINCE / PRINCEv2 反射中心与 α-反射特性**：PRINCE 采用 FX 反射结构（中间层 $M'$ 对合），PRINCEv2 取消了白化密钥并改动轮常量以缓解反射/双团攻击，两代变体不可混为一谈。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-prince-princev2-2020-2023
symagent repro-paper m47-prince-princev2-2020-2023 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch12.py`、`src/symagent/analysis/paper_repro_suite.py`
