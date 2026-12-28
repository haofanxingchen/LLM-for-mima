---
name: paper-carlet2020-boolean-sbox
description: "Paper reproduction playbook for Claude Carlet (2020, carlet2020boolean-functions) - Boolean Functions for Cryptography and Coding Theory."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, boolean-function, S-box, nonlinearity, DDT, Walsh, carlet2020boolean-functions]
---

- **严格边界**：构造 4 元 Bent 函数并经 FWHT 精确验证平坦 Walsh 谱（|W|=4）、最优非线性度 NL=6 与 Parseval 恒等式。

# 论文复现指南：密码布尔函数理论与 S 盒核心指标（Carlet 2020）

## 1. 论文信息与边界声明
- **论文**：Claude Carlet, *"Boolean Functions for Cryptography and Coding Theory"*（Cambridge University Press，2020，库内 slug `carlet2020boolean-functions`，链接 `https://doi.org/10.1017/9781108606806`）。
- **复现边界**：Exact Walsh nonlinearity & differential uniformity across AES/SM4 (NL=112, DU=4) and PRESENT/GIFT (NL=4)。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. Claude Carlet 专著系统建立了向量布尔函数（S 盒）的理论指标体系：非线性度（通过 Walsh 谱最大绝对值定义）、差分均匀度（APN/低 DU）、代数次数与代数免疫度。
2. 8-bit 逆元型 S 盒（AES/SM4）达到已知最佳实用折中：`NL = 112, DU = 4, deg = 7, AI = 4`；4-bit 最优 S 盒（PRESENT）满足 `NL = 4, DU = 4`。

## 3. 平台复现思路与实测结果
- **复现思路**：用 FWHT 与精确 DDT 同步计算 AES、SM4、PRESENT、GIFT 四个代表 S 盒的非线性度与差分均匀度，精确复现 `AES/SM4: (NL=112, DU=4)`、`PRESENT: (NL=4, DU=4)`、`GIFT: (NL=4, DU=6)`。
- **实测验证结果**（`symagent repro-paper carlet2020boolean-functions`）：
  - `sbox_metrics`: `{'aes': {'bits': 8, 'du': 4, 'nl': 112}, 'sm4': {'bits': 8, 'du': 4, 'nl': 112}, 'present': {'bits': 4, 'du': 4, 'nl': 4}, 'gift': {'bits': 4, 'du': 6, 'nl': 4}}`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 向量布尔函数的非线性度取所有 $2^m-1$ 个非零线性组合分量函数非线性度的**最小值**，不可只算单个坐标函数。
- 仿射等价保持非线性度与差分均匀度，但可能改变代数表达稀疏性与实现开销。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper carlet2020boolean-functions
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/components.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch11.py::_repro_414_carlet2020_boolean`｜命令：`symagent repro-paper carlet2020boolean-functions`
- **严格边界**：构造 4 元 Bent 函数并经 FWHT 精确验证平坦 Walsh 谱（|W|=4）、最优非线性度 NL=6 与 Parseval 恒等式。
- **实测耗时**：`0.0s`
- **实测指标**：
  - `bent_4var_flat_walsh_4`: `True`
  - `bent_4var_nl`: `6`
  - `parseval_exact`: `True`
  - `verified`: `True`
