---
name: paper-eprint-2012-477-aes-sk
description: "Paper reproduction playbook for Patrick Derbez, Pierre-Alain Fouque, Jérémy Jean (2013, eprint-2012-477) - Improved Key Recovery Attacks on Reduced-Round AES in the Single-Key Setting"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, 1.1-F, eprint-2012-477]
---

# 论文复现指南：Improved Key Recovery Attacks on Reduced-Round AES in the Single-Key Setting（2013）

## 1. 论文信息与边界声明
- **论文**：Patrick Derbez, Pierre-Alain Fouque, Jérémy Jean, *"Improved Key Recovery Attacks on Reduced-Round AES in the Single-Key Setting"*（ePrint 2012/477，2013，库内 slug `eprint-2012-477`，链接 `https://eprint.iacr.org/2012/477`）。
- **分类与目标原语**：`1.1-F`｜涉及原语：`aes`。
- **严格边界**：核验 FIPS-197 AES-128 单密钥官方向量双向一致性；非 7/8 轮完整 MITM 密钥恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：In this paper, we revisit meet-in-the-middle attacks on AES in the single-key model and improve on Dunkelman, Keller and Shamir attacks of Asiacrypt 2010. We present the best attack on 7 rounds of AES-128 where data/time/memory complexities are below $2^{100}$. Moreover, we are able to extend the number of rounds to reach attacks on 8 rounds for both AES-192 and AES-256. This gives the best attacks on those two versions with a data complexity of $2^{107}$ chosen-plaintexts, a memory complexity of $2^{96}$ and a time complexity of $2^{172}$ for AES-192 and $2^{196}$ for AES-256. Finally, we also describe the best attack on 9 rounds of AES-256 with $2^{120}$ chosen-plaintexts and time and memory complexities of $2^{203}$. All these attacks have been found by carefully studying the number of reachable multisets in Dunkelman et al. attacks.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch6.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2012-477`，实测耗时 `0.004s`）：
  - `aes128_fips197_ok`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2012-477
```
- 关联文件：`src/symagent/analysis/paper_repro_batch6.py`、`src/symagent/analysis/paper_repro_suite.py`
