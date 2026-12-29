---
name: paper-bellare2005cbcmac-tight-crypto
description: "Paper reproduction playbook for Mihir Bellare, Krzysztof Pietrzak, Phillip Rogaway (2005, bellare2005cbcmac-tight-crypto) - Improved Security Analyses for CBC MACs (Tight Bounds for ECBC-MAC and Length-Extension Immunity)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-CBC-MAC, CMAC-TDES, mode-attack, bellare2005cbcmac-tight-crypto]
---

# 论文复现指南：Improved Security Analyses for CBC MACs (Tight Bounds for ECBC-MAC and Length-Extension Immunity)（2005）

## 1. 论文信息与边界声明
- **论文**：Mihir Bellare, Krzysztof Pietrzak, Phillip Rogaway, *"Improved Security Analyses for CBC MACs (Tight Bounds for ECBC-MAC and Length-Extension Immunity)"*（CRYPTO 2005 (LNCS 3621)，2005；库内 slug `bellare2005cbcmac-tight-crypto`）。
- **原始链接**：https://doi.org/10.1007/11535218_32
- **关联算法**：`aes-cbc-mac`, `cmac-tdes`｜分类：`mode-attack`。
- **严格边界**：Live 2-query raw CBC-MAC splice forgery vs ECBC-MAC

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_bellare2005cbcmac_tight_crypto`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper bellare2005cbcmac-tight-crypto`）。
- **实测核心指标**：
  - `paper_slug`: `bellare2005cbcmac-tight-crypto`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Live 2-query raw CBC-MAC splice forgery verified alongside ECBC-MAC immunity`
  - `metrics`: `{'raw_forged': True, 'ecbc_immune': True}`

## 4. 复现注意事项与易错陷阱
- 原始单密钥 CBC-MAC 仅对定长消息安全，变长消息存在 2 次查询拼接伪造 T(M1||(M2^T(M1)))=T(M2)；变长消息必须使用双密钥末步加密 ECBC-MAC (ISO 9797-1 Alg. 2) 或单密钥 CMAC。
- TDEA-CMAC / 3DES-CMAC (SP 800-38B §D.2) 分组宽仅 64-bit，GF(2^64) 子密钥倍乘常量为 0x1B（非 128-bit 的 0x87），且在 2^32 分组处面临生日碰撞伪造界。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bellare2005cbcmac-tight-crypto
symagent repro-paper bellare2005cbcmac-tight-crypto --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
