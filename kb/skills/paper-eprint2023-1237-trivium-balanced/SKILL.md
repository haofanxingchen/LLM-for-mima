---
name: paper-eprint2023-1237-trivium-balanced
description: "Paper reproduction playbook for Hao Lei, Jiahui He, Kai Hu, Meiqin Wang (2023, eprint-2023-1237) - More Balanced Polynomials: Cube Attacks on 810- and 825-Round Trivium with Practical Complexities."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, Trivium, stream-cipher, cube-attack, BLR-test, eprint-2023-1237]
---

# 论文复现指南：平衡超多项式与 Trivium 立方 BLR 线性检验（ePrint 2023/1237）

## 1. 论文信息与边界声明
- **论文**：Hao Lei, Jiahui He, Kai Hu, Meiqin Wang, *"More Balanced Polynomials: Cube Attacks on 810- and 825-Round Trivium with Practical Complexities"*（ePrint 2023/1237，2023，库内 slug `eprint-2023-1237`，链接 `https://eprint.iacr.org/2023/1237`）。
- **复现边界**：Reduced-clock Trivium (256/1152 clocks) 4-dim IV cube BLR linearity check across 16 random key pairs。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 在 810 与 825 轮 Trivium 立方攻击中，强调筛选平衡且低次的超多项式以同时压低在线数据复杂度与密钥求解复杂度。
2. 对任意候选立方，BLR 线性检验 $p(k_1) \oplus p(k_2) \oplus p(0) = p(k_1 \oplus k_2)$ 是判定超多项式是否为密钥仿射函数的标准工具。

## 3. 平台复现思路与实测结果
- **复现思路**：在 256 拍降拍 Trivium 上对 4 维 IV 立方执行 16 对随机密钥的 BLR 线性检验，验证 **16/16 对精确满足仿射线性恒等式**。
- **实测验证结果**（`symagent paper-repro --paper eprint-2023-1237`）：
  - `init_clocks`: `256`
  - `blr_linear_pairs`: `16/16`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- BLR 检验全通过包含“恒为 0 的平凡情形”与“非平凡线性超多项式”，做密钥恢复时还需检查至少存在一个单位向量使系数非零。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2023-1237
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`
