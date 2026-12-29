---
name: paper-twine2024-gfn-impossible
description: "Paper reproduction playbook for Jiali Shi, Guoqiang Liu, Chao Li (2024, doi-10-23919-cje-2022-00-132) - Constructing the Impossible Differential of Type-II GFN with Boolean Function and Its Application to WARP."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, TWINE, GFN, Feistel, differential, linear, doi-10-23919-cje-2022-00-132]
---

- **严格边界**：核验 WARP Type-II GFN 双向加解密、S 盒 DU=4 与 5 轮半字节确定零差分传播衰减模型；不含 21 轮完整不可能差分及 32 轮密钥恢复。

# 论文复现指南：Type-II 广义 Feistel（TWINE）差分与线性分析（2024）

## 1. 论文信息与边界声明
- **论文**：Jiali Shi, Guoqiang Liu, Chao Li, *"Constructing the Impossible Differential of Type-II GFN with Boolean Function and Its Application to WARP"*（Chinese Journal of Electronics，2024，库内 slug `doi-10-23919-cje-2022-00-132`，链接 `https://doi.org/10.23919/cje.2022.00.132`）。
- **复现边界**：2-round TWINE nibble GFN differential & linear trail independent verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. TWINE 是 64-bit 分组、36 轮的 16 分支 Type-II 广义 Feistel 密码，每轮 8 个并行 4-bit S 盒与精心设计的半字节置换确保快速全扩散。
2. 系统化的差分与线性特征搜索为构造 TWINE 不可能差分与密钥恢复提供核心路径。

## 3. 平台复现思路与实测结果
- **复现思路**：在 2 轮 TWINE 上同步运行 `twine_trail.search(2)` 与 `twine_trail.search_linear(2)`，分别完成差分与线性特征的独立 DDT/LAT 与置换复核。
- **实测验证结果**（`symagent repro-paper doi-10-23919-cje-2022-00-132`）：
  - `twine_2r_diff_log2`: `-2.0`
  - `twine_2r_linear_corr_log2`: `-1.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- Type-II GFN 每轮半数分支直接透传，半字节置换表必须与 TWINE-80/128 规范逐项核对。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper doi-10-23919-cje-2022-00-132
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/twine_trail.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch7.py::_repro_261_shi2024_warp_gfn_id`｜命令：`symagent repro-paper doi-10-23919-cje-2022-00-132`
- **严格边界**：核验 WARP Type-II GFN 双向加解密、S 盒 DU=4 与 5 轮半字节确定零差分传播衰减模型；不含 21 轮完整不可能差分及 32 轮密钥恢复。
- **实测耗时**：`0.002s`
- **实测指标**：
  - `warp_roundtrip_ok`: `True`
  - `warp_sbox_du`: `4`
  - `gfn_5r_zero_nibble_decay`: `[31, 30, 29, 27, 24]`
  - `verified`: `True`
