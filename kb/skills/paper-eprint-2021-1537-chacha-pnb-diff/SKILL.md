---
name: paper-eprint-2021-1537-chacha-pnb-diff
description: "Paper reproduction playbook for Shotaro Miyashita, Ryoma Ito, Atsuko Miyaji (2021, eprint-2021-1537) - PNB-focused Differential Cryptanalysis of ChaCha Stream Cipher"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, CHACHA20, 1.1-C, eprint-2021-1537]
---

# 论文复现指南：PNB-focused Differential Cryptanalysis of ChaCha Stream Cipher（2021）

## 1. 论文信息与边界声明
- **论文**：Shotaro Miyashita, Ryoma Ito, Atsuko Miyaji, *"PNB-focused Differential Cryptanalysis of ChaCha Stream Cipher"*（ePrint 2021/1537，2021，库内 slug `eprint-2021-1537`，链接 `https://eprint.iacr.org/2021/1537`）。
- **分类与目标原语**：`1.1-C`（差分-线性与回旋镖分析）｜涉及原语：`chacha20`。
- **严格边界**：在 2 轮 ChaCha 上量化不同密钥比特（k[0] LSB vs k[7] MSB）的 PNB 灵敏度差异；非完整 7 轮密钥恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：结合 BCT 均匀度、单密钥/相关调柄活跃 S 盒抵消或降轮差分-线性相关性统计检验（Z 分数与偏差），刻画中间切换层的放大效应。
2. **摘要要点**：This study focuses on differential cryptanalysis of the ChaCha stream cipher. In the conventional approach, an adversary first searches for an input/output differential pair with the highest differential bias and then analyzes the probabilistic neutral bits (PNB) based on the obtained input/output differential pair. However, although the time and data complexities for the attack can be estimated by the differential bias and PNB obtained by this approach, the combination of the differential bias and PNB is not always optimal. In addition, the existing studies have not performed a comprehensive analysis of the PNB; thus, they have not provided an upper bound on the number of rounds required for a differential attack that uses a single-bit truncated differential to be successful. To address these limitations, we propose a PNB-focused differential attack on reduced-round ChaCha by first comprehensively analyzing the PNB for all possible single-bit truncated output differences and then searching for the input/output differential pair with the highest differential bias based on the obtained PNB. The best existing attack on ChaCha, proposed by Beierle et al. at CRYPTO 2020, works on up to 7 rounds, whereas the most extended attack we observed works on up to 7.25 rounds using the proposed PNB-focused approach. The time complexity, data complexity, and success probability of the proposed attack are \(2^{255.62}\), \(2^{48.36}\), and 0.5, respectively. Although the proposed attack is less efficient than a brute force attack, it is the first dedicated attack on the target and provides both a baseline and useful components (i.e., differential bias and PNB) for improved attacks.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2021-1537`，实测耗时 `0.006s`）：
  - `chacha_2r_k0_bit0_mean_hw`: `231.01`
  - `chacha_2r_k7_bit31_mean_hw`: `147.33`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2021-1537
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
