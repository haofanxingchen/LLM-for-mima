---
name: paper-eprint-2021-820-chaskey-serpent-dl
description: "Paper reproduction playbook for Marek Broll, Federico Canale, Nicolas David, Antonio Flórez-Gutiérrez, Gregor Leander, María Naya-Plasencia, Yosuke Todo (2021, eprint-2021-820-chaskey-serpent-dl) - Further Improving Differential-Linear Attacks: Applications to Chaskey and Serpent"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, CHASKEY, SERPENT, 1.1-C, eprint-2021-820-chaskey-serpent-dl]
---

# 论文复现指南：Further Improving Differential-Linear Attacks: Applications to Chaskey and Serpent（2021）

## 1. 论文信息与边界声明
- **论文**：Marek Broll, Federico Canale, Nicolas David, Antonio Flórez-Gutiérrez, Gregor Leander, María Naya-Plasencia, Yosuke Todo, *"Further Improving Differential-Linear Attacks: Applications to Chaskey and Serpent"*（CRYPTO 2021 / ePrint 2021/820，2021，库内 slug `eprint-2021-820-chaskey-serpent-dl`，链接 `https://eprint.iacr.org/2021/820`）。
- **分类与目标原语**：`1.1-C`（差分-线性与回旋镖分析）｜涉及原语：`chaskey`, `serpent`。
- **严格边界**：联合实测 2 轮 Chaskey 差分-线性强偏差与 Serpent 8 套 S 盒的密码学指标审计；非 7.5 轮完整恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：结合 BCT 均匀度、单密钥/相关调柄活跃 S 盒抵消或降轮差分-线性相关性统计检验（Z 分数与偏差），刻画中间切换层的放大效应。
2. **摘要要点**：Combines differential-linear partitioning with log-likelihood ratio statistics and refined linear approximation trees to mount a 7.5-round attack on Chaskey and improved attacks on Serpent.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2021-820-chaskey-serpent-dl`，实测耗时 `0.019s`）：
  - `chaskey_2r_best_corr`: `1.0`
  - `chaskey_2r_z_score`: `16.0`
  - `serpent_sbox_audit_ok`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2021-820-chaskey-serpent-dl
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
