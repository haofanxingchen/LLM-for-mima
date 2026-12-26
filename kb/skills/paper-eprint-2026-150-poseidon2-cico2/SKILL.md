---
name: paper-eprint-2026-150-poseidon2-cico2
description: "Paper reproduction playbook for Antoine Bak, Augustin Bariant, Aurélien Boeuf, Pierre Briaud, Morten Øygarden, Atharva Phanse (2026, eprint-2026-150-poseidon2-cico2-bounties) - Claiming Poseidon and Poseidon2 CICO-2 Bounties via Resultant and Gröbner Basis Attacks"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, POSEIDON2, 1.1-H, eprint-2026-150-poseidon2-cico2-bounties]
---

# 论文复现指南：Claiming Poseidon and Poseidon2 CICO-2 Bounties via Resultant and Gröbner Basis Attacks（2026）

## 1. 论文信息与边界声明
- **论文**：Antoine Bak, Augustin Bariant, Aurélien Boeuf, Pierre Briaud, Morten Øygarden, Atharva Phanse, *"Claiming Poseidon and Poseidon2 CICO-2 Bounties via Resultant and Gröbner Basis Attacks"*（ePrint 2026/150，2026，库内 slug `eprint-2026-150-poseidon2-cico2-bounties`，链接 `https://eprint.iacr.org/2026/150`）。
- **分类与目标原语**：`1.1-H`（代数、故障注入与白盒分析）｜涉及原语：`poseidon2`。
- **严格边界**：在缩减轮数 Poseidon2（R_F=2, R_P=1）上执行真实 CICO 代数分析；非完整轮数赏金实例求解。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：验证有限域代数次数增长、MixColumns 故障列空间收缩（DFA）、无效故障统计偏差（SIFA）或仿射编码不变量。
2. **摘要要点**：针对缩减规模 Poseidon 与 Poseidon2 悬赏实例（CICO-2）结合轮跳过、结式与专用 Gröbner 基技术给出实际求解， 为以太坊等零知识证明生态评估 Poseidon2 实际安全边际提供重要实验依据。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2026-150-poseidon2-cico2-bounties`，实测耗时 `0.002s`）：
  - `poseidon2_cico_verified`: `True`
  - `sbox_degree`: `7`
  - `details`: `{"cipher": "poseidon2", "method": "ao-cico-interpolation", "status": "optimal", "goldilocks_matrices_invertible": true, "goldilocks_round...`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2026-150-poseidon2-cico2-bounties
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
