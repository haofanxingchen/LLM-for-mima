---
name: paper-fse2003-serpent-dl
description: "Paper reproduction playbook for Eli Biham, Orr Dunkelman, Nathan Keller (2002, fse2003-biham-dunkelman-keller-serpent-dl) - Enhancing Differential-Linear Cryptanalysis"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SERPENT, 1.1-C, fse2003-biham-dunkelman-keller-serpent-dl]
---

# 论文复现指南：Enhancing Differential-Linear Cryptanalysis（2002）

## 1. 论文信息与边界声明
- **论文**：Eli Biham, Orr Dunkelman, Nathan Keller, *"Enhancing Differential-Linear Cryptanalysis"*（ASIACRYPT 2002 (LNCS 2501)，2002，库内 slug `fse2003-biham-dunkelman-keller-serpent-dl`，链接 `https://doi.org/10.1007/3-540-36178-2_16`）。
- **分类与目标原语**：`1.1-C`｜涉及原语：`serpent`。
- **严格边界**：核验 Serpent-128 双向加解密一致性与全轮雪崩权重；非 11 轮完整差分-线性密钥恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：将经典差分-线性攻击扩展至概率低于 1 的差分特征并应用于 AES 亚军 Serpent，首次推进至 9–11 轮 Serpent 密钥恢复攻击，确立现代概率型差分-线性密码分析框架。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper fse2003-biham-dunkelman-keller-serpent-dl`，实测耗时 `0.005s`）：
  - `serpent_roundtrip_ok`: `True`
  - `serpent_full_avalanche_hw`: `72`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper fse2003-biham-dunkelman-keller-serpent-dl
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
