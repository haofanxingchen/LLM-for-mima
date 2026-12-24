---
name: paper-eprint2023-1659-aes6-fft
description: "Paper reproduction playbook for Orr Dunkelman, Shibam Ghosh, Nathan Keller, Gaëtan Leurent, Avichai Marmor, Victor Mollimard (2023, eprint-2023-1659) - Partial Sums Meet FFT: Improved Attack on 6-Round AES."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, integral, partial-sums, FFT, EUROCRYPT-2024, eprint-2023-1659]
---

# 论文复现指南：部分和与 FFT 加速 6 轮 AES 积分攻击（EUROCRYPT 2024）

## 1. 论文信息与边界声明
- **论文**：Orr Dunkelman, Shibam Ghosh, Nathan Keller, Gaëtan Leurent, Avichai Marmor, Victor Mollimard, *"Partial Sums Meet FFT: Improved Attack on 6-Round AES"*（ePrint 2023/1659 (EUROCRYPT 2024)，2023，库内 slug `eprint-2023-1659`，链接 `https://eprint.iacr.org/2023/1659`）。
- **复现边界**：4-round AES-128 Square end-to-end key recovery baseline + 6-round partial-sums/FFT literature cost boundary。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 将快速傅里叶变换（FFT / FWHT）与经典部分和（Partial Sums）技术结合，把 6 轮 AES-128 积分密钥恢复的时间复杂度显著压低至 $2^{46.4}$ 加法（数据 $2^{33}$ 选择明文）。
2. 其底层原理与 4 轮 Square 逐字节平衡过滤一脉相承，通过外围轮逐字节合并中间求和变量避免一次性穷举全部外围子密钥。

## 3. 平台复现思路与实测结果
- **复现思路**：端到端运行 4 轮 AES-128 Square 密钥恢复（`aes_integral.square_attack(rounds=4, sets=3)`，主密钥精确匹配并重加密复核），并校验平台 6 轮 partial-sums/FFT 文献成本边界。
- **实测验证结果**（`symagent paper-repro --paper eprint-2023-1659`）：
  - `aes_4r_key_recovered`: `True`
  - `aes_6r_plan_rounds`: `6`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 4 轮 Square 是纯 Python 秒级可跑通的基线；6 轮需要 $2^{33}$ 选择明文与多步部分和表，报告必须严格区分“4 轮实跑”与“6 轮文献边界”。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2023-1659
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/aes_integral.py`
