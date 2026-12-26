---
name: paper-tosc2017-speck-rx
description: "Paper reproduction playbook for Yunwen Liu, Glenn De Witte, Adrián Ranea, Tomer Ashur (2017, doi-10-46586-tosc-v2017-i3-24-36) - Rotational-XOR Cryptanalysis of Reduced-round SPECK"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SPECK, 1.1-A, doi-10-46586-tosc-v2017-i3-24-36]
---

# 论文复现指南：Rotational-XOR Cryptanalysis of Reduced-round SPECK（2017）

## 1. 论文信息与边界声明
- **论文**：Yunwen Liu, Glenn De Witte, Adrián Ranea, Tomer Ashur, *"Rotational-XOR Cryptanalysis of Reduced-round SPECK"*（DOI 10.46586/tosc.v2017.i3.24-36，2017，库内 slug `doi-10-46586-tosc-v2017-i3-24-36`，链接 `https://doi.org/10.46586/tosc.v2017.i3.24-36`）。
- **分类与目标原语**：`1.1-A`（差分分析与相关密钥差分）｜涉及原语：`speck`。
- **严格边界**：核验 SPECK32/64 官方向量与 16-bit 模加 MSB 差分抵消精确概率 1.0；非 15 轮完整旋转-XOR 密钥恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：精确建模非线性层差分均匀度（DU）、模加/AND-RX 转移概率或最小活跃 S 盒下界，并在降轮或组件级实测验证差分传播规律。
2. **摘要要点**：In this paper we formulate a SAT/SMT model for Rotational-XOR (RX) cryptanalysis in ARX primitives for the first time. The model is successfully applied to the block cipher family Speck, and distinguishers covering more rounds than previously are found, as well as RX-characteristics requiring less data to detect. In particular, we present distinguishers for 10, 11 and 12 rounds for Speck32/64 which have better probabilities than the previously known 9-round differential characteristic, for a certain weak key class. For versions of Speck48, we present several distinguishers, among which the longest one covering 15 rounds, while the previously best differential characteristic only covered 11.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper doi-10-46586-tosc-v2017-i3-24-36`，实测耗时 `0.0s`）：
  - `speck32_kat_ok`: `True`
  - `msb_add_prob`: `1.0`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper doi-10-46586-tosc-v2017-i3-24-36
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
