---
name: paper-zhang2022-rectangle-modelset-div
description: "Paper reproduction playbook for Liu Zhang, Huawei Liu, Zilong Wang (2022, eprint-2022-720) - A Model Set Method to Search Integral Distinguishers Based on Division Property for Block Ciphers"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, RECTANGLE, 1.1-E, eprint-2022-720]
---

# 论文复现指南：A Model Set Method to Search Integral Distinguishers Based on Division Property for Block Ciphers（2022）

## 1. 论文信息与边界声明
- **论文**：Liu Zhang, Huawei Liu, Zilong Wang, *"A Model Set Method to Search Integral Distinguishers Based on Division Property for Block Ciphers"*（ePrint 2022/720，2022；分类 `1.1-E`；库内 slug `eprint-2022-720`）。
- **原始链接**：https://eprint.iacr.org/2022/720
- **研究领域与目标原语**：积分、可分性与单项式预测分析（Integral / Division Property / Zero-Sum）｜关联算法：`rectangle`。
- **知识库关联攻击基准**：RECTANGLE-80 integral (dist 10/25r)。
- **严格边界**：核验 RECTANGLE-80 双向加解密一致性、4-bit S 盒代数次数（3）与完整单项式可分性转移集合；非 10 轮完整积分搜索。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `积分、可分性与单项式预测分析（Integral / Division Property / Zero-Sum）`，针对 `rectangle` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Automatic division-property based integral distinguisher search; finds a 10-round RECTANGLE integral distinguisher with 9 balanced bits.
- **知识库审校注记**：老师任务分解补充；元数据按 DOI/ePrint 页面核对。
- **关键攻击指标（RECTANGLE-80）**：类型 `integral`，攻击/区分轮数 `10/25`，详见原文复杂度表。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch9.py::_repro_319_zhang2022_rectangle_div`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.004s`（命令：`symagent repro-paper eprint-2022-720`）。
- **实测核心指标**：
  - `rectangle80_roundtrip_ok`: `True`
  - `rectangle_sbox_deg`: `3`
  - `division_monomial_transitions`: `84`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **充分条件边界与高阶可整除性**：传统可分性给出的平衡位是充分而非必要条件（未知不代表不平衡）；扩展至三子集可分性、单项式预测或 Split-and-Cancel 时，务必在多组随机密钥下实测异或和为 0 以排除位序错误。
- **RECTANGLE 位片排列与行移位**：RECTANGLE 按 4×16 位矩阵组织状态，行移位量分别为 `(0, 1, 12, 13)`，可分性建模时比特下标易在行优先/列优先间错位。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2022-720
symagent repro-paper eprint-2022-720 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch9.py`、`src/symagent/analysis/paper_repro_suite.py`
