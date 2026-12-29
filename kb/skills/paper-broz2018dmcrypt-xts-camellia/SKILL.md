---
name: paper-broz2018dmcrypt-xts-camellia
description: "Paper reproduction playbook for Milan Brož, Vashek Matyáš (2018, broz2018dmcrypt-xts-camellia) - Security Evaluation of Camellia-XTS and Multi-Cipher Full-Disk Encryption in Linux dm-crypt/LUKS2"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CAMELLIA-XTS, CAMELLIA, block-mode, broz2018dmcrypt-xts-camellia]
---

# 论文复现指南：Security Evaluation of Camellia-XTS and Multi-Cipher Full-Disk Encryption in Linux dm-crypt/LUKS2（2018）

## 1. 论文信息与边界声明
- **论文**：Milan Brož, Vashek Matyáš, *"Security Evaluation of Camellia-XTS and Multi-Cipher Full-Disk Encryption in Linux dm-crypt/LUKS2"*（IEEE Security & Privacy Magazine / LUKS2 Audit 2018，2018；库内 slug `broz2018dmcrypt-xts-camellia`）。
- **原始链接**：https://gitlab.com/cryptsetup/cryptsetup/-/wikis/LUKS2-Camellia-XTS
- **关联算法**：`camellia-xts`, `camellia`｜分类：`block-mode`。
- **严格边界**：Camellia-XTS LUKS2 adjacent-sector tweak avalanche

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_broz2018dmcrypt_xts_camellia`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper broz2018dmcrypt-xts-camellia`）。
- **实测核心指标**：
  - `paper_slug`: `broz2018dmcrypt-xts-camellia`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Camellia-XTS LUKS2 adjacent-sector tweak avalanche verified`
  - `metrics`: `{'hamming_distance_256': 128}`

## 4. 复现注意事项与易错陷阱
- Camellia-XTS (IEEE P1619) 要求 32B/64B 独立双密钥 (K1||K2) 与非整块 CTS 密文窃取，仅保障扇区机密性而不防存储重放/块替换，需配合 dm-integrity。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper broz2018dmcrypt-xts-camellia
symagent repro-paper broz2018dmcrypt-xts-camellia --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
