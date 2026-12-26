---
name: paper-eprint-2025-437-chacha-pnb
description: "Paper reproduction playbook for Antonio Flórez-Gutiérrez, Yosuke Todo (2025, eprint-2025-437) - Improved Cryptanalysis of ChaCha: Beating PNBs with Bit Puncturing"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, CHACHA20, 1.1-C, eprint-2025-437]
---

# 论文复现指南：Improved Cryptanalysis of ChaCha: Beating PNBs with Bit Puncturing（2025）

## 1. 论文信息与边界声明
- **论文**：Antonio Flórez-Gutiérrez, Yosuke Todo, *"Improved Cryptanalysis of ChaCha: Beating PNBs with Bit Puncturing"*（ePrint 2025/437，2025，库内 slug `eprint-2025-437`，链接 `https://eprint.iacr.org/2025/437`）。
- **分类与目标原语**：`1.1-C`（差分-线性与回旋镖分析）｜涉及原语：`chacha20`。
- **严格边界**：在 2 轮 ChaCha 上实测单比特 Nonce 差分诱导的强差分-线性相关性（corr > 0.3）；非 7 轮完整 PNB 密钥恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：结合 BCT 均匀度、单密钥/相关调柄活跃 S 盒抵消或降轮差分-线性相关性统计检验（Z 分数与偏差），刻画中间切换层的放大效应。
2. **摘要要点**：ChaCha is a widely deployed stream cipher and one of the most important symmetric primitives. Due to this practical importance, many cryptanalysis have been proposed. Until now, Probabilistic Neutral Bits (PNBs) have been the most successful. Given differential-linear distinguishers, PNBs are the technique for key recovery relying on an experimental backward correlation obtained through blackbox analysis. A careful theoretical analysis exploiting the round function design may find a better attack and improve our understanding, but the complicated nature of the ARX structure makes such analysis difficult. % We propose a theoretical methodology inspired by bit puncturing, which was recently proposed at Eurocrypt 2024. Our method has a theoretical foundation and is thus fundamentally different from PNBs, to which it is the first effective alternative. As a result, we significantly improved the attack complexity for 6, 7, and 7.5-round ChaCha. The 7-round attack is about $2^{40}$ times faster than the previous best. Furthermore, we propose the first 7.5-round attack with a non-negligible advantage over an exhaustive search.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2025-437`，实测耗时 `0.008s`）：
  - `chacha_2r_dl_corr`: `0.8906`
  - `samples`: `256`
  - `strong_bias_detected`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2025-437
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
