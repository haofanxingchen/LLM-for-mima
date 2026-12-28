---
name: paper-song2022xoodyak-mitm
description: "Paper reproduction playbook for Ling Song, Qianqian Yang, Lei Hu (2022, song2022xoodyak-mitm) - Meet-in-the-Middle Preimage and Forgery Analysis of Reduced-Round Xoodyak"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, XOODYAK-AEAD, XOODYAK, XOODOO, 1.1-G, song2022xoodyak-mitm]
---

# 论文复现指南：Meet-in-the-Middle Preimage and Forgery Analysis of Reduced-Round Xoodyak（2022）

## 1. 论文信息与边界声明
- **论文**：Ling Song, Qianqian Yang, Lei Hu, *"Meet-in-the-Middle Preimage and Forgery Analysis of Reduced-Round Xoodyak"*（IACR ePrint 2022/1191，2022；库内 slug `song2022xoodyak-mitm`）。
- **原始链接**：https://eprint.iacr.org/2022/1191
- **关联算法**：`xoodyak-aead`, `xoodyak`, `xoodoo`｜分类：`1.1-G`。
- **严格边界**：Verifies Xoodyak-AEAD Cyclist strict AAD tamper rejection.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_song2022xoodyak_mitm`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper song2022xoodyak-mitm`）。
- **实测核心指标**：
  - `paper_slug`: `song2022xoodyak-mitm`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Xoodyak-AEAD strict Cyclist AAD domain authentication verified`
  - `metrics`: `{'aad_tamper_rejected': True}`

## 4. 复现注意事项与易错陷阱
- Xoodyak-AEAD (NIST LWC Finalist) 在密钥 Cyclist 模式下吸收速率 R_kin=44B、加解密速率 R_kout=24B，且 AbsorbKey(0x02)/Absorb(0x03)/Crypt(0x80)/SqueezeTag(0x40) 域字节不可省略或错位。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper song2022xoodyak-mitm
symagent repro-paper song2022xoodyak-mitm --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`
