---
name: paper-eprint-2017-670-grover-simon
description: "Paper reproduction playbook for Gregor Leander, Alexander May (2017, eprint-2017-670-grover-meets-simon) - Grover Meets Simon – Quantumly Attacking the FX-construction"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, PRESENT, 1.1-K, eprint-2017-670-grover-meets-simon]
---

# 论文复现指南：Grover Meets Simon – Quantumly Attacking the FX-construction（2017）

## 1. 论文信息与边界声明
- **论文**：Gregor Leander, Alexander May, *"Grover Meets Simon – Quantumly Attacking the FX-construction"*（ASIACRYPT 2017 / ePrint 2017/670，2017，库内 slug `eprint-2017-670-grover-meets-simon`，链接 `https://eprint.iacr.org/2017/670`）。
- **分类与目标原语**：`1.1-K`（量子密码分析（Grover / Simon））｜涉及原语：`present`。
- **严格边界**：在 6-bit 缩放 FX 构造上精确复现 Grover-meets-Simon 外层密钥搜索与内层 XOR 周期恢复（100% 恢复 k0, k1）；非 128-bit 真实量子硬件。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：通过精确 T 门资源估算或小规模缩放构造上的精确 Walsh–Hadamard 周期恢复，复现量子攻击核心机制并严格区分经典仿真与真实量子硬件边界。
2. **摘要要点**：提出 Grover-meets-Simon 混合量子攻击，将 Simon 周期检测嵌入 Grover 外部搜索预言机， 显著削弱 FX 密钥白化构造（如 DESX、PRINCE 类结构）的量子安全边界。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2017-670-grover-meets-simon`，实测耗时 `0.0s`）：
  - `true_k0_k1`: `[2, 45]`
  - `recovered_k0_k1`: `[2, 45]`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2017-670-grover-meets-simon
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
