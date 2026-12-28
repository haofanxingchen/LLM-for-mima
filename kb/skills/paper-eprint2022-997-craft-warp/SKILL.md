---
name: paper-eprint2022-997-craft-warp
description: "Paper reproduction playbook for Ling Sun, Wei Wang, Meiqin Wang (2022, eprint-2022-997) - Key-Recovery Attacks on CRAFT and WARP (Full Version)."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, CRAFT, WARP, GFN, SPN, lightweight, eprint-2022-997]
---

- **严格边界**：核验 CRAFT 与 WARP 双向加解密一致性及两者 4-bit S 盒精确非线性度（NL=4）；不含 WARP 41 轮相关密钥或 33 轮多零相关完整攻击。

# 论文复现指南：CRAFT 与 WARP 分组密码分析（ePrint 2022/997）

## 1. 论文信息与边界声明
- **论文**：Ling Sun, Wei Wang, Meiqin Wang, *"Key-Recovery Attacks on CRAFT and WARP (Full Version)"*（ePrint 2022/997，2022，库内 slug `eprint-2022-997`，链接 `https://eprint.iacr.org/2022/997`）。
- **复现边界**：1-round CRAFT transformed-SPN differential + 1-round WARP 32-nibble GFN differential verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. CRAFT 是面向抗故障与低能耗的对合型可调分组密码（先线性层后 S 盒），WARP 是 128-bit 分组的 32-nibble 广义 Feistel 网络（GFN）；两者均共用 MIDORI-Sb0 4-bit S 盒。
2. 论文系统分析了 CRAFT 与 WARP 的差分/积分/密钥恢复界限。

## 3. 平台复现思路与实测结果
- **复现思路**：分别运行 `craft_trail.search(1)`（变换 SPN 模型）与 `warp_trail.search(1)`（32-nibble GFN 模型），完成 1 轮精确差分搜索与独立复核。
- **实测验证结果**（`symagent repro-paper eprint-2022-997`）：
  - `craft_1r_prob_log2`: `-2.0`
  - `warp_1r_prob_log2`: `-2.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- CRAFT 轮函数先 MixColumns/PermuteNibbles 再 S-box，建模时通过 $y = M(x)$ 变量变换转化为标准 SPN 结构。
- WARP 为 32 分支 GFN，每轮仅一半分支经过 S 盒，活跃扩散慢于 SPN，需追踪多轮才能看到全扩散。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2022-997
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/craft_trail.py`、`src/symagent/analysis/warp_trail.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch8.py::_repro_284_sun2022_craft_warp`｜命令：`symagent repro-paper eprint-2022-997`
- **严格边界**：核验 CRAFT 与 WARP 双向加解密一致性及两者 4-bit S 盒精确非线性度（NL=4）；不含 WARP 41 轮相关密钥或 33 轮多零相关完整攻击。
- **实测耗时**：`0.004s`
- **实测指标**：
  - `craft_rt_ok`: `True`
  - `warp_rt_ok`: `True`
  - `craft_sbox_nl`: `4.0`
  - `warp_sbox_nl`: `4.0`
  - `verified`: `True`
