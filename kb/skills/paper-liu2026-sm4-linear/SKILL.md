---
name: paper-liu2026-sm4-linear
description: "Paper reproduction playbook for Jinpeng Liu, Ling Sun (2026, liu2026sm4linear) - On Optimal Long-Round Linear Approximations and Improved Multiple Linear Attacks on SM4."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SM4, block-cipher, linear, LAT, GB-T-32907, liu2026sm4linear]
---

- **严格边界**：核验 SM4 官方测试向量与 8-bit S 盒精确非线性度 NL=112、DU=4；不含 21–25 轮完整多重线性密钥恢复。

# 论文复现指南：SM4 长轮最优线性逼近与多维线性分析（2026）

## 1. 论文信息与边界声明
- **论文**：Jinpeng Liu, Ling Sun, *"On Optimal Long-Round Linear Approximations and Improved Multiple Linear Attacks on SM4"*（Inscrypt 2026，2026，库内 slug `liu2026sm4linear`，链接 `https://doi.org/10.1007/978-981-92-7675-2_7`）。
- **复现边界**：4-round SM4 8-bit LAT linear trail verification + GB/T 32907 official KAT。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 面向中国商用分组密码标准 SM4（32 轮非平衡 Feistel），系统搜索长轮最优线性特征并结合多维线性逼近将攻击推进至 25/32 轮。
2. SM4 单轮 $F$ 函数由 4 个 8-bit S 盒与线性变换 $L(B) = B \oplus (B\lll 2) \oplus (B\lll 10) \oplus (B\lll 18) \oplus (B\lll 24)$ 构成。

## 3. 平台复现思路与实测结果
- **复现思路**：运行 `sm4_linear.sm4_search(rounds=4)` 验证 4 轮 SM4 8-bit LAT 线性特征并独立复核，同时核验 GB/T 32907 官方测试向量（密文 `681edf34d206965e86b3e94f536e4246`）。
- **实测验证结果**（`symagent repro-paper liu2026sm4linear`）：
  - `sm4_4r_corr_log2`: `-10.415037`
  - `gbt32907_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- SM4 轮函数是 4 分支广义 Feistel，连续 4 轮才完整更新全部 128-bit 状态。
- 4 轮最优线性特征属于降轮验证，不可与文献 25/32 轮多维线性密钥恢复混淆。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper liu2026sm4linear
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/sm4_linear.py`、`src/symagent/ciphers/sm4.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch8.py::_repro_293_liu2026_sm4_linear`｜命令：`symagent repro-paper liu2026sm4linear`
- **严格边界**：核验 SM4 官方测试向量与 8-bit S 盒精确非线性度 NL=112、DU=4；不含 21–25 轮完整多重线性密钥恢复。
- **实测耗时**：`0.057s`
- **实测指标**：
  - `sm4_kat_ok`: `True`
  - `sm4_sbox_nl`: `112`
  - `sm4_sbox_du`: `4`
  - `verified`: `True`
