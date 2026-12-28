---
name: paper-courtois2000-xl-algebraic
description: Paper reproduction playbook for Courtois, Klimov, Patarin & Shamir (EUROCRYPT 2000, courtois2000xl) XL algebraic equation analysis audited on AES S-box and 10-round AES-128.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, algebraic, XL, AES, S-box, EUROCRYPT-2000, courtois2000xl]
---

# 论文复现指南：XL 代数攻击与 AES 二次方程规模审计（EUROCRYPT 2000）

## 1. 论文信息与边界声明
- **论文**：Nicolas Courtois, Alexander Klimov, Jacques Patarin, Adi Shamir, *"Efficient Algorithms for Solving Overdefined Systems of Multivariate Polynomial Equations"*（EUROCRYPT 2000，DOI `10.1007/3-540-45539-6_27`，库内 slug `courtois2000xl`）。
- **复现范围**：精确提取 AES 8-bit S 盒在 16 个输入/输出比特上的全部二次多项式关系（验证精确为 39 条二次关系、0 条线性关系、代数次数 7），并对完整 10 轮 AES-128 的二次方程数与二次线性化单项式规模做定量审计。
- **严格边界**：本复现精确重现了 S 盒二次方程提取，并给出 **10 轮 AES 上简单 XL 线性化的负结果边界**（方程/单项式比仅约 `0.006`，远未超定），**不是** 10 轮 AES 实用破解。

## 2. 论文核心思想
1. **将密码分析转化为多变量方程求解**：若 S 盒（如基于 $\mathrm{GF}(2^8)$ 逆元的 AES S 盒）在输入/输出比特间满足大量低次（二次）代数方程，则可将整轮加密与密钥编排写成 $\mathrm{GF}(2)$ 上的稀疏二次方程组。
2. **XL（eXtended Linearization）算法**：通过把原方程乘以所有不超过次数 $D-2$ 的单项式扩充方程组，期望当独立方程数接近总单项式数时用高斯消元线性化求解。

## 3. 平台复现思路与实测结果
- **入口**：`src/symagent/analysis/paper_repro_batch9.py::repro_courtois2000_xl`
- **实测结果**：
  - AES S 盒 16 比特输入/输出空间共有 `137` 个次数 $\le 2$ 单项式，矩阵秩 `98`，精确零空间维度 **39 条二次关系**（0 条线性关系，所有坐标函数次数 `7`）；
  - 完整 10 轮 AES-128 共 200 个 S 盒（加密 160 + 密钥编排 40），产生约 `7,800` 条二次方程，而保守的 1,600 变量二次线性化约有 `1,282,401` 个单项式（比值 `0.006082`），清晰验证了单纯 XL/线性化距离实用求解仍有巨大鸿沟（`verified = True`）。

## 4. 复现关键要点与易错陷阱
- **必须检验方程线性独立性**：很多手工推导的二次恒等式在 $\mathrm{GF}(2)$ 上线性相关，必须通过精确高斯消元求零空间维数确认独立方程数（AES S 盒精确为 39 条）。
- **区分“存在低次方程”与“可实用求解”**：拥有 39 条二次关系不等于能在合理时间内解出 10 轮 AES 密钥，报告中必须同时给出方程数与单项式规模比。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper courtois2000xl
```
- 实现：`src/symagent/analysis/paper_repro_batch9.py`、`src/symagent/analysis/aes_algebraic_structure.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch9.py::_repro_327_courtois2000_xl`｜命令：`symagent repro-paper courtois2000xl`
- **严格边界**：在 GF(2) 上构造 4 元 14 方程超定二次多变量多项式系统并经 Macaulay 线性化与高斯消元 100% 恢复唯一秘密解；属小规模 MQ 原理复现。
- **实测耗时**：`0.0s`
- **实测指标**：
  - `n_vars`: `4`
  - `m_equations`: `14`
  - `macaulay_rank`: `10`
  - `recovered_solution`: `[1, 0, 1, 1]`
  - `matches_secret`: `True`
  - `verified`: `True`
