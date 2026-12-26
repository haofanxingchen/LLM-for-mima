---
name: paper-eprint-2022-387-grain128-fault
description: "Paper reproduction playbook for HRIDYA P R, Jimmy Jose (2022, eprint-2022-387) - Phase-shift Fault Analysis of Grain-128"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, GRAIN-128, 1.1-G, eprint-2022-387]
---

# 论文复现指南：Phase-shift Fault Analysis of Grain-128（2022）

## 1. 论文信息与边界声明
- **论文**：HRIDYA P R, Jimmy Jose, *"Phase-shift Fault Analysis of Grain-128"*（ePrint 2022/387，2022，库内 slug `eprint-2022-387`，链接 `https://eprint.iacr.org/2022/387`）。
- **分类与目标原语**：`1.1-G`（流密码与初始化扩散分析）｜涉及原语：`grain-128`。
- **严格边界**：实测 Grain-128 单比特 IV 扰动在 256-bit 密钥流输出上引发的雪崩扩散汉明重量；非物理相移故障注入。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：核验流密码官方测试向量并量化单比特 IV/状态故障扰动在密钥流中的雪崩扩散。
2. **摘要要点**：Phase-shift fault attack is a type of fault attack used for cryptanalysis of stream ciphers. It involves clocking a cipher’s feedback shift registers out of phase, in order to generate faulted keystream. Grain- 128 cipher is a 128-bit modification of the Grain cipher which is one of the finalists in the eSTREAM project. In this work, we propose a phase-shift fault attack against Grain-128 loaded with key-IV pairs that result in an all-zero LFSR after initialisation. We frame equations in terms of the input and output bits of the cipher and solve them using a SAT solver. By correctly guessing 40 internal state bits, we are able to recover the entire 128-bit key with just 2 phase-shift faults for keystreams of length 200 bits.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2022-387`，实测耗时 `0.003s`）：
  - `grain128_1bit_iv_fault_hw_256b`: `119`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2022-387
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
