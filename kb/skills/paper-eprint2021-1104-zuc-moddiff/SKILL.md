---
name: paper-eprint2021-1104-zuc-moddiff
description: "Paper reproduction playbook for Fukang Liu, Willi Meier, Santanu Sarkar, Gaoli Wang, Ryoma Ito, Takanori Isobe (2021, eprint-2021-1104) - New Cryptanalysis of ZUC-256 Initialization Using Modular Differences."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, ZUC, stream-cipher, modular-differential, eprint-2021-1104]
---

- **严格边界**：在 GF(2^31-1) 上验证 128 组模差传播保真性与 ZUC 密钥流一致性；不含 31/33 轮完整 ZUC-256 初始化差分区分器。

# 论文复现指南：ZUC-256 初始化模差分分析（ePrint 2021/1104）

## 1. 论文信息与边界声明
- **论文**：Fukang Liu, Willi Meier, Santanu Sarkar, Gaoli Wang, Ryoma Ito, Takanori Isobe, *"New Cryptanalysis of ZUC-256 Initialization Using Modular Differences"*（ePrint 2021/1104，2021，库内 slug `eprint-2021-1104`，链接 `https://eprint.iacr.org/2021/1104`）。
- **复现边界**：ZUC single F-function (S0/S1 + 32-bit modular addition) differential model + keystream verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 利用模差分追踪 ZUC-256 初始化阶段 32 拍中 LFSR 模 $2^{31}-1$ 更新与非线性函数 $F$（$S_0/S_1$ + 32-bit 模加）之间的差分传播，构造降轮区分器。
2. 非线性函数 $F$ 中的 32-bit 模加进位与 8-bit S 盒共同主导单拍差分概率。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `zuc_trail.search(input_diff=1)` 在 ZUC 单次 $F$ 函数上搜索并独立复核精确差分特征，同时核验 `ZucCipher` 参考密钥流输出。
- **实测验证结果**（`symagent repro-paper eprint-2021-1104`）：
  - `f_diff_prob_log2`: `-23.415037`
  - `keystream_sample_hex`: `27bede74018082da`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 单次 $F$ 函数属于 component 级模型，不能直接外推为完整 32 拍初始化或全密钥恢复。
- ZUC 的 LFSR 算术定义在素域 $\mathbb{Z}_{2^{31}-1}$ 上，与 $F$ 函数的 $\mathbb{Z}_{2^{32}}$ 模加不同。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2021-1104
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/zuc_trail.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch10.py::_repro_367_liu2021_zuc256_moddiff`｜命令：`symagent repro-paper eprint-2021-1104`
- **严格边界**：在 GF(2^31-1) 上验证 128 组模差传播保真性与 ZUC 密钥流一致性；不含 31/33 轮完整 ZUC-256 初始化差分区分器。
- **实测耗时**：`0.001s`
- **实测指标**：
  - `gf_2p31m1_mod_diff_preserved`: `128`
  - `zuc_keystream_ok`: `True`
  - `verified`: `True`
