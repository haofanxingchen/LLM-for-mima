---
name: paper-joc2023-rotational-dl
description: "Paper reproduction playbook for Yunwen Liu, Zhongfeng Niu, Siwei Sun, Chao Li, Lei Hu (2023, doi-10-1007-s00145-022-09440-4) - Rotational Differential-Linear Cryptanalysis Revisited"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, CHASKEY, 1.1-C, doi-10-1007-s00145-022-09440-4]
---

# 论文复现指南：Rotational Differential-Linear Cryptanalysis Revisited（2023）

## 1. 论文信息与边界声明
- **论文**：Yunwen Liu, Zhongfeng Niu, Siwei Sun, Chao Li, Lei Hu, *"Rotational Differential-Linear Cryptanalysis Revisited"*（Journal of Cryptology 2023 / DOI 10.1007/s00145-022-09440-4，2023，库内 slug `doi-10-1007-s00145-022-09440-4`，链接 `https://doi.org/10.1007/s00145-022-09440-4`）。
- **分类与目标原语**：`1.1-C`｜涉及原语：`chaskey`。
- **严格边界**：在 2 轮 Chaskey ARX 置换上实测强差分-线性相关性；非完整轮旋转差分-线性密钥恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：We extend the differential-linear framework by replacing the differential part with rotational-XOR differentials, derive a closed formula for the bias of rotational differential-linear distinguishers, and apply the technique to FRIET, Xoodoo, Alzette and SipHash. For Alzette we find a 4-round differential-linear distinguisher with correlation 2^-0.27.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch6.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper doi-10-1007-s00145-022-09440-4`，实测耗时 `0.003s`）：
  - `chaskey_2r_dl_corr`: `1.0`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper doi-10-1007-s00145-022-09440-4
```
- 关联文件：`src/symagent/analysis/paper_repro_batch6.py`、`src/symagent/analysis/paper_repro_suite.py`
