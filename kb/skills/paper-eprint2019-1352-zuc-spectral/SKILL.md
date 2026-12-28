---
name: paper-eprint2019-1352-zuc-spectral
description: "Paper reproduction playbook for Jing Yang, Thomas Johansson, Alexander Maximov (2019, eprint-2019-1352) - Spectral analysis of ZUC-256."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, ZUC, stream-cipher, Walsh-spectrum, S-box, eprint-2019-1352]
---

- **严格边界**：精确分析 ZUC-256 两套 8-bit S 盒（S0/S1）的 Walsh 谱非线性度与差分均匀度并核验密钥流生成；非 2^236 完整 ZUC-256 区分攻击。

# 论文复现指南：ZUC-256 谱分析与 S0/S1 组件评估（ePrint 2019/1352）

## 1. 论文信息与边界声明
- **论文**：Jing Yang, Thomas Johansson, Alexander Maximov, *"Spectral analysis of ZUC-256"*（ePrint 2019/1352，2019，库内 slug `eprint-2019-1352`，链接 `https://eprint.iacr.org/2019/1352`）。
- **复现边界**：Exact Walsh nonlinearity & DDT spectral audit of ZUC S0 and S1 8-bit S-boxes。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 针对 3GPP/5G 流密码 ZUC-256，从布尔函数 Walsh 谱与 S 盒非线性度/差分均匀度角度系统评估其抗线性逼近与区分攻击能力。
2. ZUC 的非线性函数 $F$ 交替使用两个 8-bit S 盒 $S_0, S_1$（其中 $S_1$ 仿射等价于 AES S 盒），其谱特性直接决定单轮线性掩码相关性上界。

## 3. 平台复现思路与实测结果
- **复现思路**：使用 FWHT 与精确 DDT 计算 ZUC 两个 8-bit S 盒 `S0` 与 `S1` 的非线性度与差分均匀度，验证 `S1` 达到最优实用指标（`NL=112, DU=4`）且 `S0` 满足高非线性与低差分均匀度。
- **实测验证结果**（`symagent repro-paper eprint-2019-1352`）：
  - `s0_nonlinearity`: `96`
  - `s0_du`: `8`
  - `s1_nonlinearity`: `112`
  - `s1_du`: `4`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- ZUC 的 `S0` 与 `S1` 并非同一张 S 盒表，建模 $F$ 函数时必须按字节位置交替索引。
- S 盒局部谱安全不能替代 LFSR 模 $2^{31}-1$ 加法与位重组（Bit Reorganization）的联合分析。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2019-1352
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/ciphers/zuc.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch8.py::_repro_282_yang2019_zuc256_spectral`｜命令：`symagent repro-paper eprint-2019-1352`
- **严格边界**：精确分析 ZUC-256 两套 8-bit S 盒（S0/S1）的 Walsh 谱非线性度与差分均匀度并核验密钥流生成；非 2^236 完整 ZUC-256 区分攻击。
- **实测耗时**：`0.114s`
- **实测指标**：
  - `zuc_s0_nl`: `96`
  - `zuc_s1_nl`: `112`
  - `zuc_s0_du`: `8`
  - `zuc_s1_du`: `4`
  - `zuc_keystream_ok`: `True`
  - `verified`: `True`
