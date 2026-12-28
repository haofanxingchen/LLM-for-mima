---
name: paper-boesgaard2003rabbit
description: "Paper reproduction playbook for Martin Boesgaard, Mette Vesterager, Thomas Pedersen, Jesper Christiansen, Ove Scavenius (2003, boesgaard2003rabbit) - Rabbit: A New High-Performance Stream Cipher (RFC 4503)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, RABBIT, stream-cipher-estream, boesgaard2003rabbit]
---

# 论文复现指南：Rabbit: A New High-Performance Stream Cipher (RFC 4503)（2003）

## 1. 论文信息与边界声明
- **论文**：Martin Boesgaard, Mette Vesterager, Thomas Pedersen, Jesper Christiansen, Ove Scavenius, *"Rabbit: A New High-Performance Stream Cipher (RFC 4503)"*（FSE 2003 (LNCS 2887, pp. 307-329) / IETF RFC 4503 / eSTREAM Winner，2003；库内 slug `boesgaard2003rabbit`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc4503
- **关联算法**：`rabbit`｜分类：`stream-cipher/estream`。
- **严格边界**：Rabbit exact verification against IETF RFC 4503 Appendix A.1 (no IV) & Appendix A.2 (zero IV) official test vectors.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the eSTREAM Software Final Portfolio winner Rabbit (standardized in RFC 4503 and ISO/IEC 18033-4), using a 513-bit coupled chaotic counter system and 32x32->64 squaring fold g-function.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch16.py::repro_boesgaard2003rabbit`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper boesgaard2003rabbit`）。
- **实测核心指标**：
  - `rfc4503_a1_no_iv_match`: `True`
  - `rfc4503_a2_zero_iv_match`: `True`
  - `keystream_2048bit_hamming_weight`: `1020`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Rabbit (RFC 4503) 的 8 路耦合非线性计数器系统带进位位 phi，且初始化须迭代 4 轮后重混计数器再进入密钥流输出；IV 安装采用 64 位分段交叉叠加。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper boesgaard2003rabbit
symagent repro-paper boesgaard2003rabbit --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch16.py`、`src/symagent/analysis/paper_repro_suite.py`
