---
name: paper-eprint-2014-722-siphash-diff
description: "Paper reproduction playbook for Christoph Dobraunig, Florian Mendel, Martin Schläffer (2014, eprint-2014-722-siphash-diff) - Differential Cryptanalysis of SipHash"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SIPHASH, 1.1-A, eprint-2014-722-siphash-diff]
---

# 论文复现指南：Differential Cryptanalysis of SipHash（2014）

## 1. 论文信息与边界声明
- **论文**：Christoph Dobraunig, Florian Mendel, Martin Schläffer, *"Differential Cryptanalysis of SipHash"*（SAC 2014 / ePrint 2014/722，2014，库内 slug `eprint-2014-722-siphash-diff`，链接 `https://eprint.iacr.org/2014/722`）。
- **分类与目标原语**：`1.1-A`｜涉及原语：`siphash`。
- **严格边界**：对比 SipHash 1 轮与 2 轮 SipRound ARX 差分扩散行为；非完整 SipHash-2-4 密钥恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：首次针对 SipHash 的 ARX 轮函数提出自动化差分特征搜索与循环 S 函数建模，给出缩减轮终结阶段区分器与 SipHash-2-4 内部碰撞路径，为 SipHash 安全边际建立首个第三方差分基准。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2014-722-siphash-diff`，实测耗时 `0.001s`）：
  - `siphash_1r_verified`: `True`
  - `siphash_2r_verified`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2014-722-siphash-diff
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
