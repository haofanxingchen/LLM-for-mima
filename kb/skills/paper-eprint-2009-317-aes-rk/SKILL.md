---
name: paper-eprint-2009-317-aes-rk
description: "Paper reproduction playbook for Alex Biryukov, Dmitry Khovratovich (2009, eprint-2009-317) - Related-Key Cryptanalysis of the Full AES-192 and AES-256"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, 1.1-A, eprint-2009-317]
---

# 论文复现指南：Related-Key Cryptanalysis of the Full AES-192 and AES-256（2009）

## 1. 论文信息与边界声明
- **论文**：Alex Biryukov, Dmitry Khovratovich, *"Related-Key Cryptanalysis of the Full AES-192 and AES-256"*（ePrint 2009/317，2009，库内 slug `eprint-2009-317`，链接 `https://eprint.iacr.org/2009/317`）。
- **分类与目标原语**：`1.1-A`（差分分析与相关密钥差分）｜涉及原语：`aes`。
- **严格边界**：核验 FIPS-197 AES-128/256 官方向量并量化 AES-256 相对 AES-128 的慢速密钥扩展比例（60/44 字）；非完整 14 轮相关密钥攻击。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：精确建模非线性层差分均匀度（DU）、模加/AND-RX 转移概率或最小活跃 S 盒下界，并在降轮或组件级实测验证差分传播规律。
2. **摘要要点**：In this paper we present two related-key attacks on the full AES. For AES-256 we show the first key recovery attack that works for all the keys and has $2^{99.5}$ time and data complexity, while the recent attack by Biryukov-Khovratovich-Nikolic works for a weak key class and has much higher complexity. The second attack is the first cryptanalysis of the full AES-192. Both our attacks are boomerang attacks, which are based on the recent idea of finding local collisions in block ciphers and enhanced with the boomerang switching techniques to gain free rounds in the middle.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2009-317`，实测耗时 `0.004s`）：
  - `aes128_fips197_ok`: `True`
  - `aes256_fips197_ok`: `True`
  - `aes256_subkey_ratio_to_aes128`: `1.364`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2009-317
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
