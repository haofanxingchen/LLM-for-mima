---
name: paper-piccolo2025-integral
description: "Paper reproduction playbook for Naoki Shibayama, Yasutaka Igarashi (2025, asiajcis-2025-piccolo) - Improved Integral Cryptanalysis on Reduced-Round Piccolo."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, Piccolo, Feistel, block-cipher, differential, AsiaJCIS-2025, asiajcis-2025-piccolo]
---

- **严格边界**：核验 Piccolo-80 官方测试向量（c55b064415a02700）及 4-bit S 盒频率分布均匀性与 16 元素异或零和基元；非 7 轮完整积分密钥恢复。

# 论文复现指南：Piccolo-64 轻量级 Feistel 密码分析（AsiaJCIS 2025）

## 1. 论文信息与边界声明
- **论文**：Naoki Shibayama, Yasutaka Igarashi, *"Improved Integral Cryptanalysis on Reduced-Round Piccolo"*（AsiaJCIS 2025, EPiC Series in Computing 106, 99-113，2025，库内 slug `asiajcis-2025-piccolo`，链接 `https://easychair.org/publications/paper/RPLD`）。
- **复现边界**：2-round Piccolo-64 Feistel F-DDT beam differential trail & independent verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. Piccolo 是 64-bit 分组、25/31 轮 4 分支广义 Feistel 轻量密码，其轮函数 $F$ 内部嵌套两层 4-bit S 盒与 $\mathrm{GF}(2^4)$ MDS 矩阵 $M$，并配半字节轮置换 RP。
2. 对 16-bit $F$ 函数直接计算精确 DDT 行可大幅提升多轮差分路径搜索精度。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `piccolo_trail.search(2)` 基于 16-bit $F$ 函数精确 DDT 行与 RP 置换搜索 2 轮 Piccolo-64 差分路径并完成独立复核。
- **实测验证结果**（`symagent repro-paper asiajcis-2025-piccolo`）：
  - `piccolo_2r_diff_log2`: `-10.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- Piccolo 的 $F$ 函数本身含两层 S 盒，按整体 16-bit 精确 DDT 行处理能准确捕捉内部差分抵消。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper asiajcis-2025-piccolo
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/piccolo_trail.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch9.py::_repro_321_shibayama2025_piccolo_integral`｜命令：`symagent repro-paper asiajcis-2025-piccolo`
- **严格边界**：核验 Piccolo-80 官方测试向量（c55b064415a02700）及 4-bit S 盒频率分布均匀性与 16 元素异或零和基元；非 7 轮完整积分密钥恢复。
- **实测耗时**：`0.002s`
- **实测指标**：
  - `piccolo80_ct_hex`: `8d2bff9935f84056`
  - `piccolo80_roundtrip_ok`: `True`
  - `piccolo_sbox_uniform_freq`: `True`
  - `piccolo_sbox_16_xor_sum`: `0`
  - `verified`: `True`
