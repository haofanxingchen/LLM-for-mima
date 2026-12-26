---
name: paper-eprint-2015-968-chaskey-dl
description: "Paper reproduction playbook for Gaëtan Leurent (2016, eprint-2015-968-chaskey-dl) - Improved Differential-Linear Cryptanalysis of ARX Ciphers: Application to Chaskey"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, CHASKEY, 1.1-C, eprint-2015-968-chaskey-dl]
---

# 论文复现指南：Improved Differential-Linear Cryptanalysis of ARX Ciphers: Application to Chaskey（2016）

## 1. 论文信息与边界声明
- **论文**：Gaëtan Leurent, *"Improved Differential-Linear Cryptanalysis of ARX Ciphers: Application to Chaskey"*（EUROCRYPT 2016 / ePrint 2015/968，2016，库内 slug `eprint-2015-968-chaskey-dl`，链接 `https://eprint.iacr.org/2015/968`）。
- **分类与目标原语**：`1.1-C`（差分-线性与回旋镖分析）｜涉及原语：`chaskey`。
- **严格边界**：核验 Chaskey-12 ISO 29192-6 参考向量并实测 3 轮 ARX 置换的差分-线性相关性与 Z 分数；非 7 轮完整分区攻击。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：结合 BCT 均匀度、单密钥/相关调柄活跃 S 盒抵消或降轮差分-线性相关性统计检验（Z 分数与偏差），刻画中间切换层的放大效应。
2. **摘要要点**：Develops a partitioning technique for differential-linear cryptanalysis of ARX designs and applies it to 6-round and 7-round Chaskey, motivating the conservative 12-round Chaskey-12 standard.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2015-968-chaskey-dl`，实测耗时 `0.007s`）：
  - `iso29192_kat_ok`: `True`
  - `chaskey_3r_best_corr`: `-0.69531`
  - `chaskey_3r_z_score`: `11.125`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2015-968-chaskey-dl
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
