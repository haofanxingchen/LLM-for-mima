---
name: paper-dworkin2012sp800-38f
description: "Paper reproduction playbook for Morris Dworkin (2012, dworkin2012sp800-38f) - NIST SP 800-38F: Recommendation for Block Cipher Modes of Operation: Methods for Key Wrapping"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-KWP, AES-KW, 1.3-K, dworkin2012sp800-38f]
---

# 论文复现指南：NIST SP 800-38F: Recommendation for Block Cipher Modes of Operation: Methods for Key Wrapping（2012）

## 1. 论文信息与边界声明
- **论文**：Morris Dworkin, *"NIST SP 800-38F: Recommendation for Block Cipher Modes of Operation: Methods for Key Wrapping"*（NIST Special Publication 800-38F，2012；库内 slug `dworkin2012sp800-38f`）。
- **原始链接**：https://doi.org/10.6028/NIST.SP.800-38F
- **关联算法**：`aes-kwp`, `aes-kw`｜分类：`1.3-K`。
- **严格边界**：Verifies AES-KWP AIV integrity check rejection across 7 arbitrary plaintext byte lengths (1..32B).

## 2. 论文核心要点
- **核心摘要与技术贡献**：Standardizes deterministic authenticated key wrapping modes KW, KWP, and TDKW with 64-bit integrity check values.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_dworkin2012sp800_38f`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper dworkin2012sp800-38f`）。
- **实测核心指标**：
  - `lengths_tested`: `7`
  - `all_tamper_rejected`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- AES-KWP (RFC 5649 / SP 800-38F) 对单 8B 块 (n=1) 与多块 (n>=2) 分支处理不同：n=1 仅执行单次 AES_K(AIV||P||0*)，n>=2 执行 6n 步封装循环，且解包须恒定时间校验 AIV 前缀、MLI 范围与零填充。
- AES-KW (RFC 3394) 默认 64 位完整性初值 A=0xA6A6A6A6A6A6A6A6 并执行 6n 次 AES 分组迭代；解包验证必须恒定时间比对 A，否则易受填充/解包预言机侧信道攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dworkin2012sp800-38f
symagent repro-paper dworkin2012sp800-38f --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`
