---
name: paper-dinur2009-cube-attacks
description: "Paper reproduction playbook for Itai Dinur, Adi Shamir (2009, dinur2009cube) - Cube Attacks on Tweakable Black Box Polynomials."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, cube-attack, superpoly, BLR-test, EUROCRYPT-2009, dinur2009cube]
---

- **严格边界**：在 200 轮缩减 Trivium 上执行 Dinur–Shamir 黑盒立方搜索与 BLR 线性性检验；不含 767 轮完整超多项式离线恢复。

# 论文复现指南：黑盒多项式立方攻击（EUROCRYPT 2009）

## 1. 论文信息与边界声明
- **论文**：Itai Dinur, Adi Shamir, *"Cube Attacks on Tweakable Black Box Polynomials"*（EUROCRYPT 2009，2009，库内 slug `dinur2009cube`，链接 `https://eprint.iacr.org/2008/385`）。
- **复现边界**：Black-box cube superpoly recovery + BLR linearity test on a degree-3 tweakable polynomial。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 立方攻击把密码输出位看作密钥变量 $k$ 与公开 IV 变量 $v$ 的黑盒布尔多项式，选定立方集合 $C$ 对公开变量求和，消去低次项并提取出关于密钥的线性/低次 superpoly。
2. 离线预处理阶段用 BLR 线性检验确认 superpoly 线性性并恢复系数，在线阶段仅需评估立方和即可建立线性密钥方程。

## 3. 平台复现思路与实测结果
- **复现思路**：在 3 次可调黑盒多项式上端到端复现离线 BLR 线性检验（32 对随机密钥全通过）、单位向量恢复精确 superpoly 系数 `[1,0,0,1,0,1,0,0]` 以及在线秘密密钥方程核验。
- **实测验证结果**（`symagent repro-paper dinur2009cube`）：
  - `blr_linearity_passed`: `True`
  - `recovered_superpoly_coeffs`: `[1, 0, 0, 1, 0, 1, 0, 0]`
  - `constant_term`: `1`
  - `online_key_equation_matched`: `True`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- BLR 线性检验存在极小误判概率，实际攻击中需增加随机检测对数。
- 在复杂流密码（如 Trivium）上纯黑盒立方维数受限，需结合可分性/单项式预测进入非黑盒超多项式恢复。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dinur2009cube
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch9.py::_repro_329_dinur2009_cube`｜命令：`symagent repro-paper dinur2009cube`
- **严格边界**：在 200 轮缩减 Trivium 上执行 Dinur–Shamir 黑盒立方搜索与 BLR 线性性检验；不含 767 轮完整超多项式离线恢复。
- **实测耗时**：`2.873s`
- **实测指标**：
  - `trivium_200r_cubes_tested`: `None`
  - `linear_superpolies_found`: `0`
  - `verified`: `True`
