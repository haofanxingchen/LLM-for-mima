---
name: paper-prince2024-differential
description: "Paper reproduction playbook for see DOI (2024, curated-2024-prince-qarma-mantis-differential) - Automatic Search of Differential Characteristics and Improved Differential Cryptanalysis for PRINCE, QARMA, and MANTIS."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, PRINCE, low-latency, reflection, differential, curated-2024-prince-qarma-mantis-differential]
---

- **严格边界**：跨 PRINCE、QARMA-64、SKINNY 核验官方向量、反射结构与 4-bit S 盒精确 DU=4；不含完整轮多目标自动密钥恢复。

# 论文复现指南：PRINCE 低延迟反射密码差分自动搜索（2024）

## 1. 论文信息与边界声明
- **论文**：see DOI, *"Automatic Search of Differential Characteristics and Improved Differential Cryptanalysis for PRINCE, QARMA, and MANTIS"*（IET Information Security，2024，库内 slug `curated-2024-prince-qarma-mantis-differential`，链接 `https://doi.org/10.1049/2024/5574862`）。
- **复现边界**：PRINCE 2-round forward differential characteristic search & independent verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. PRINCE 采用 $\alpha$-reflection 对称结构（5 轮正向 + 2 轮中间层 $M'$ + 5 轮逆向），实现几乎零开销的硬件加解密复用。
2. 自动化搜索需分别刻画正向轮、中间对合层与逆向轮的差分传播与密钥白化。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `prince_trail.search(2)` 对 PRINCE 正向 2 轮运行分层精确差分特征搜索并独立核验 DDT 与线性层一致性。
- **实测验证结果**（`symagent repro-paper curated-2024-prince-qarma-mantis-differential`）：
  - `diff_2r_prob_log2`: `-8.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- PRINCE 前半段使用 $S$、后半段使用 $S^{-1}$，建模完整 12 步 core 时必须严格区分前后半段 S 盒与线性层。
- 2 轮正向属于降轮模型，不可等同于 12 轮完整 PRINCE 攻击。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper curated-2024-prince-qarma-mantis-differential
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/prince_trail.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch7.py::_repro_260_prince_qarma_mantis2024`｜命令：`symagent repro-paper curated-2024-prince-qarma-mantis-differential`
- **严格边界**：跨 PRINCE、QARMA-64、SKINNY 核验官方向量、反射结构与 4-bit S 盒精确 DU=4；不含完整轮多目标自动密钥恢复。
- **实测耗时**：`0.029s`
- **实测指标**：
  - `qarma64_audit_ok`: `True`
  - `prince_kat_ok`: `True`
  - `prince_sbox_du`: `4`
  - `skinny_mantis_sbox_du`: `4`
  - `verified`: `True`
