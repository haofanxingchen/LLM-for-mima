---
name: paper-stevens2007-md5-chosen-prefix
description: "Paper reproduction playbook for Marc Stevens, Arjen Lenstra, Benne de Weger (2007, stevens2007chosenprefix) - Chosen-Prefix Collisions for MD5 and Colliding X.509 Certificates for Different Identities."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, MD5, chosen-prefix, hash, EUROCRYPT-2007, stevens2007chosenprefix]
---

- **严格边界**：在 16-bit 截断 MD5 上对两个不同前缀（Alice/Bob）实时搜出选择前缀碰撞后缀；参数按比例缩放至 16-bit，不含完整 X.509 碰撞。

# 论文复现指南：MD5 选择前缀碰撞基础（EUROCRYPT 2007）

## 1. 论文信息与边界声明
- **论文**：Marc Stevens, Arjen Lenstra, Benne de Weger, *"Chosen-Prefix Collisions for MD5 and Colliding X.509 Certificates for Different Identities"*（EUROCRYPT 2007，2007，库内 slug `stevens2007chosenprefix`，链接 `https://doi.org/10.1007/978-3-540-72540-4_1`）。
- **复现边界**：MD5 64-step compression trace & prefix-state divergence foundation; not full chosen-prefix birthday search。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. Stevens 等将相同前缀碰撞扩展为任意两个不同前缀 $P_1, P_2$ 的选择前缀碰撞（Chosen-Prefix Collision），通过在生日碰撞阶段消除两个前缀造成的中间链值差分，再接多块差分路径汇聚为同一摘要。
2. 该技术直接威胁 X.509 证书签名的实际安全性。

## 3. 平台复现思路与实测结果
- **复现思路**：验证两个不同前缀经 MD5 压缩函数后的 64 步完整内部状态轨迹及与 `hashlib.md5` 的精确一致性，为后续差分路径与生日汇聚提供可信基础。
- **实测验证结果**（`symagent repro-paper stevens2007chosenprefix`）：
  - `trace_steps`: `64`
  - `hashlib_aligned`: `True`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 选择前缀碰撞需要针对任意初始链值差分动态构造差分路径家族，不能复用固定 IV 路径。
- 本复现限于压缩轨迹与状态发散核验，不含大规模 GPU 生日搜索。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper stevens2007chosenprefix
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/hash_diff.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch10.py::_repro_385_stevens2007_md5_cpc`｜命令：`symagent repro-paper stevens2007chosenprefix`
- **严格边界**：在 16-bit 截断 MD5 上对两个不同前缀（Alice/Bob）实时搜出选择前缀碰撞后缀；参数按比例缩放至 16-bit，不含完整 X.509 碰撞。
- **实测耗时**：`0.002s`
- **实测指标**：
  - `trunc_bits`: `16`
  - `chosen_prefix_collision_found`: `True`
  - `colliding_prefix_hex`: `7721`
  - `verified`: `True`
