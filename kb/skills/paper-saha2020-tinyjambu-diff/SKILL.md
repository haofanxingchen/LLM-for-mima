---
name: paper-saha2020-tinyjambu-diff
description: "Paper reproduction playbook for Dhiman Saha, Yu Sasaki, Danping Shi, Ferdinand Sibleyras, Siwei Sun, Ying Xin (2020, saha2020tinyjambu-diff) - Differential and Forgery Cryptanalysis of TinyJAMBU"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, TINYJAMBU, 1.1-A, saha2020tinyjambu-diff]
---

# 论文复现指南：Differential and Forgery Cryptanalysis of TinyJAMBU（2020）

## 1. 论文信息与边界声明
- **论文**：Dhiman Saha, Yu Sasaki, Danping Shi, Ferdinand Sibleyras, Siwei Sun, Ying Xin, *"Differential and Forgery Cryptanalysis of TinyJAMBU"*（IACR ToSC 2020(3) / ePrint 2020/1156，2020，库内 slug `saha2020tinyjambu-diff`，链接 `https://eprint.iacr.org/2020/1156`）。
- **分类与目标原语**：`1.1-A`｜涉及原语：`tinyjambu`。
- **严格边界**：对比 TinyJAMBU 128 步与 512 步 NLFSR 差分雪崩增长，验证 v2 提升步数对差分伪造的防护；非完整 1024 步伪造。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：Analyzes differential trails and forgery resistance of the NIST LWC finalist TinyJAMBU, motivating the v2 increase from P_384 to P_640.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper saha2020tinyjambu-diff`，实测耗时 `0.004s`）：
  - `steps128_mean_hw`: `9.75`
  - `steps512_mean_hw`: `63.969`
  - `diffusion_increases_p128_to_p512`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper saha2020tinyjambu-diff
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
