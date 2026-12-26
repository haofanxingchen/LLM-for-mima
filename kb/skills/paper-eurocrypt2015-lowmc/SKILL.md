---
name: paper-eurocrypt2015-lowmc
description: "Paper reproduction playbook for Martin R. Albrecht, Christian Rechberger, Thomas Schneider, Tyge Tiessen, Michael Zohner (2015, eurocrypt2015-albrecht-lowmc) - Ciphers for MPC and FHE"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, LOWMC, 1.3-H, eurocrypt2015-albrecht-lowmc]
---

# 论文复现指南：Ciphers for MPC and FHE（2015）

## 1. 论文信息与边界声明
- **论文**：Martin R. Albrecht, Christian Rechberger, Thomas Schneider, Tyge Tiessen, Michael Zohner, *"Ciphers for MPC and FHE"*（EUROCRYPT 2015 (LNCS 9056)，2015，库内 slug `eurocrypt2015-albrecht-lowmc`，链接 `https://doi.org/10.1007/978-3-662-46800-5_17`）。
- **分类与目标原语**：`1.3-H`｜涉及原语：`lowmc`。
- **严格边界**：核验 LowMC-128 3-bit APN S 盒与 2 轮高阶立方零和性质；非完整 20 轮代数攻击。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：提出面向安全多方计算（MPC）与全同态加密（FHE）的低乘法深度分组密码族 LowMC：每轮仅施加部分 3-bit 二次 S 盒与满秩 GF(2) 稠密线性层，开创 FHE/MPC 友好对称密码与后量子签名 Picnic 方向。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eurocrypt2015-albrecht-lowmc`，实测耗时 `0.205s`）：
  - `lowmc_2r_cube_verified`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eurocrypt2015-albrecht-lowmc
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
