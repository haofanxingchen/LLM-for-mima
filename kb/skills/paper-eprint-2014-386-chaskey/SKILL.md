---
name: paper-eprint-2014-386-chaskey
description: "Paper reproduction playbook for Nicky Mouha, Bart Mennink, Anthony Van Herrewege, Dai Watanabe, Bart Preneel, Ingrid Verbauwhede (2014, eprint-2014-386-chaskey) - Chaskey: An Efficient MAC Algorithm for 32-bit Microcontrollers"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, CHASKEY, 1.2-G, eprint-2014-386-chaskey]
---

# 论文复现指南：Chaskey: An Efficient MAC Algorithm for 32-bit Microcontrollers（2014）

## 1. 论文信息与边界声明
- **论文**：Nicky Mouha, Bart Mennink, Anthony Van Herrewege, Dai Watanabe, Bart Preneel, Ingrid Verbauwhede, *"Chaskey: An Efficient MAC Algorithm for 32-bit Microcontrollers"*（SAC 2014 / ePrint 2014/386，2014，库内 slug `eprint-2014-386-chaskey`，链接 `https://eprint.iacr.org/2014/386`）。
- **分类与目标原语**：`1.2-G`｜涉及原语：`chaskey`。
- **严格边界**：核验 Chaskey-12 参考向量并实测 3 轮 ARX 置换差分-线性相关性；非 8/12 轮完整攻击。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：Introduces Chaskey, a permutation-based ARX MAC optimized for 32-bit microcontrollers using a 128-bit Even-Mansour permutation without key schedule overhead, later standardized in ISO/IEC 29192-6 (Chaskey-12).

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2014-386-chaskey`，实测耗时 `0.004s`）：
  - `iso29192_kat_ok`: `True`
  - `chaskey_3r_corr`: `-0.64062`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2014-386-chaskey
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
