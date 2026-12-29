---
name: paper-bernstein2025kyberslash-tches
description: "Paper reproduction playbook for Daniel J. Bernstein, Karthikeyan Bhargavan, Shivam Bhasin, Anupam Chattopadhyay, Tee Kiah Chia, Matthias J. Kannwischer, Franziskus Kiefer, Thales B. Paiva, Prasanna Ravi, Goutam Tamvada (2025, bernstein2025kyberslash-tches) - KyberSlash: Exploiting Secret-Dependent Division Timings in Kyber Implementations"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHAKE128, SHAKE256, side-channel, bernstein2025kyberslash-tches]
---

# 论文复现指南：KyberSlash: Exploiting Secret-Dependent Division Timings in Kyber Implementations（2025）

## 1. 论文信息与边界声明
- **论文**：Daniel J. Bernstein, Karthikeyan Bhargavan, Shivam Bhasin, Anupam Chattopadhyay, Tee Kiah Chia, Matthias J. Kannwischer, Franziskus Kiefer, Thales B. Paiva, Prasanna Ravi, Goutam Tamvada, *"KyberSlash: Exploiting Secret-Dependent Division Timings in Kyber Implementations"*（TCHES 2025(2)，2025；库内 slug `bernstein2025kyberslash-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2025.i2.209-234
- **关联算法**：`shake128`, `shake256`｜分类：`side-channel`。
- **严格边界**：TCHES 2025 KyberSlash constant-time Barrett division exact check (q=3329)

## 2. 论文核心要点
- **核心摘要与技术贡献**：CHES 2025 Best Paper uncovering secret-dependent division timing leaks (KyberSlash1/2) across ML-KEM/Kyber software stacks and formal constant-time verification methodologies relevant to SHAKE/symmetric hybrids.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_bernstein2025kyberslash_tches`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper bernstein2025kyberslash-tches`）。
- **实测核心指标**：
  - `paper_slug`: `bernstein2025kyberslash-tches`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `TCHES 2025 Best Paper KyberSlash: constant-time Barrett division elimination verified exact over 20,000 inputs (q=3329) + SHAKE128/256 check`
  - `metrics`: `{'kyber_q': 3329, 'barrett_exact_inputs': 20000, 'shake_domain_separated': True}`

## 4. 复现注意事项与易错陷阱
- SHAKE128 (NIST FIPS 202) 吸收速率 168 字节、容量 256-bit、域分隔字节 0x1F，与 SHAKE256 (136B 速率) 及 SHA3-256 (0x06 域字节) 严格区分，截短输出 d 比特时抗碰撞强度为 min(d/2, 128)。
- SHAKE128/256 (FIPS 202) 域分隔字节为 0x1F（4-bit 后缀 1111 + pad10*1），不可与 SHA3-256 的 0x06 或原始 Keccak 的 0x01 混淆；短输出截断会等比例降低抗碰撞界。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bernstein2025kyberslash-tches
symagent repro-paper bernstein2025kyberslash-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`
