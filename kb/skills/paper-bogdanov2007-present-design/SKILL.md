---
name: paper-bogdanov2007-present-design
description: "Paper reproduction playbook for Andrey Bogdanov, Lars R. Knudsen, Gregor Leander, Christof Paar, Axel Poschmann, Matthew J. B. Robshaw, Yannick Seurin, C. Vikkelsoe (2007, bogdanov2007present) - PRESENT: An Ultra-Lightweight Block Cipher."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, PRESENT, lightweight, SPN, design, CHES-2007, bogdanov2007present]
---

- **严格边界**：核验 PRESENT-80 官方测试向量与 4-bit S 盒精确指标（DU=4、NL=4、deg=3）。

# 论文复现指南：PRESENT 超轻量级分组密码设计（CHES 2007）

## 1. 论文信息与边界声明
- **论文**：Andrey Bogdanov, Lars R. Knudsen, Gregor Leander, Christof Paar, Axel Poschmann, Matthew J. B. Robshaw, Yannick Seurin, C. Vikkelsoe, *"PRESENT: An Ultra-Lightweight Block Cipher"*（CHES 2007，2007，库内 slug `bogdanov2007present`，链接 `https://doi.org/10.1007/978-3-540-74735-2_31`）。
- **复现边界**：PRESENT-80 official KAT + S-box nonlinearity (4) + 4-round optimal differential (2^-12)。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. PRESENT 是里程碑式硬件导向 SPN 密码：64-bit 分组、80/128-bit 密钥、31 轮，仅由 16 个并行 4-bit S 盒与纯布线零门电路开销的比特置换 pLayer 构成。
2. S 盒特意满足差分均匀度 4、非线性度 4 且无单比特到单比特高概率固定差分，确保 5 轮至少 10 个活跃 S 盒。

## 3. 平台复现思路与实测结果
- **复现思路**：核验 PRESENT-80 官方全零 KAT（密文 `5579c1387b228445`）、S 盒非线性度（`4`）以及 4 轮精确最优差分特征（`2^-12.0`）。
- **实测验证结果**（`symagent repro-paper bogdanov2007present`）：
  - `kat_ok`: `True`
  - `sbox_nonlinearity`: `4`
  - `diff_4r_prob_log2`: `-12.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- PRESENT-80 密钥编排与轮数边界（31 完整轮 + 第 32 轮白化密钥）在 KAT 验证时不可漏掉末轮 AddRoundKey。
- 虽然单条差分概率很低，但 PRESENT 存在显著的 linear hull / differential clustering 效应。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bogdanov2007present
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/ciphers/present.py`、`src/symagent/analysis/present_cpsat.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch11.py::_repro_404_bogdanov2007_present`｜命令：`symagent repro-paper bogdanov2007present`
- **严格边界**：核验 PRESENT-80 官方测试向量与 4-bit S 盒精确指标（DU=4、NL=4、deg=3）。
- **实测耗时**：`0.002s`
- **实测指标**：
  - `present80_kat_ok`: `True`
  - `present_sbox_du`: `4`
  - `present_sbox_nl`: `4.0`
  - `present_sbox_deg`: `3`
  - `verified`: `True`
