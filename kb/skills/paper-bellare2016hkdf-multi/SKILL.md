---
name: paper-bellare2016hkdf-multi
description: "Paper reproduction playbook for Mihir Bellare, Björn Tackmann (2016, bellare2016hkdf-multi) - Multi-Instance and Multi-User Security Analysis of Extract-then-Expand HKDF-SHA-512"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HKDF-SHA512, HKDF-SHA256, 1.2-B, bellare2016hkdf-multi]
---

# 论文复现指南：Multi-Instance and Multi-User Security Analysis of Extract-then-Expand HKDF-SHA-512（2016）

## 1. 论文信息与边界声明
- **论文**：Mihir Bellare, Björn Tackmann, *"Multi-Instance and Multi-User Security Analysis of Extract-then-Expand HKDF-SHA-512"*（IACR ePrint 2016/564，2016；库内 slug `bellare2016hkdf-multi`）。
- **原始链接**：https://eprint.iacr.org/2016/564
- **关联算法**：`hkdf-sha512`, `hkdf-sha256`｜分类：`1.2-B`。
- **严格边界**：Verifies HKDF-SHA-512 Extract salt domain separation and Expand info context binding.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_bellare2016hkdf_multi`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper bellare2016hkdf-multi`）。
- **实测核心指标**：
  - `paper_slug`: `bellare2016hkdf-multi`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `HKDF-SHA-512 salt extraction & info domain separation verified`
  - `metrics`: `{'prk_bits': 512, 'okm_bits': 512}`

## 4. 复现注意事项与易错陷阱
- HKDF-SHA-512 (RFC 5869 / RFC 9180 HPKE) 空盐值须补零至 64 字节（HashLen），Expand 阶段 info 标签应绑定协议上下文与密钥用途以防跨协议密钥混用。
- HKDF (RFC 5869) 严格分为 Extract(salt, IKM)->PRK 与 Expand(PRK, info, L)->OKM 两阶段；信息标签 info 必须绑定协议上下文防止跨协议密钥复用，且单次输出上限 255*HashLen。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bellare2016hkdf-multi
symagent repro-paper bellare2016hkdf-multi --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`
