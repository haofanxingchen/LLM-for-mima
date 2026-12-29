---
name: paper-wu2022code-mask-tches
description: "Paper reproduction playbook for Qianmei Wu, Wei Cheng, Sylvain Guilley, Fan Zhang, Wei Fu (2022, wu2022code-mask-tches) - On Efficient and Secure Code-based Masking: A Pragmatic Evaluation"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, SM4, SM4-KW, side-channel-masking, wu2022code-mask-tches]
---

# 论文复现指南：On Efficient and Secure Code-based Masking: A Pragmatic Evaluation（2022）

## 1. 论文信息与边界声明
- **论文**：Qianmei Wu, Wei Cheng, Sylvain Guilley, Fan Zhang, Wei Fu, *"On Efficient and Secure Code-based Masking: A Pragmatic Evaluation"*（IACR TCHES 2022(3)，2022；库内 slug `wu2022code-mask-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2022.i3.192-222
- **关联算法**：`aes`, `sm4`, `sm4-kw`｜分类：`side-channel-masking`。
- **严格边界**：在 GF(2^8) 上穷举 256 组掩码验证 [2,1,2] 内积编码掩码 s = x0 ^ alpha*x1 严格精确重构。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Evaluates linear code-based and inner-product masking schemes in software and hardware, quantifying dual-distance security order improvements over classical Boolean masking.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_wu2022code_mask`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper wu2022code-mask-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `inner_product_masking_gf256_exact`: `True`

## 4. 复现注意事项与易错陷阱
- RFC 3394 / SP 800-38F SM4-128-KW 使用 64-bit AIV=0xA6×8，仅接受 8 字节倍数密钥数据（>=16B），且单次随机篡改绕过概率为 2^-64。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper wu2022code-mask-tches
symagent repro-paper wu2022code-mask-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`
