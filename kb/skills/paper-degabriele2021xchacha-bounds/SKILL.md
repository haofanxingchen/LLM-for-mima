---
name: paper-degabriele2021xchacha-bounds
description: "Paper reproduction playbook for Jean Paul Degabriele, Jérôme Govinden, Felix Günther, Kenneth G. Paterson (2021, degabriele2021xchacha-bounds) - The Security of ChaCha20-Poly1305 and XChaCha20-Poly1305 in the Multi-User Setting"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, XCHACHA20-POLY1305, CHACHA20-POLY1305, aead-provable, degabriele2021xchacha-bounds]
---

# 论文复现指南：The Security of ChaCha20-Poly1305 and XChaCha20-Poly1305 in the Multi-User Setting（2021）

## 1. 论文信息与边界声明
- **论文**：Jean Paul Degabriele, Jérôme Govinden, Felix Günther, Kenneth G. Paterson, *"The Security of ChaCha20-Poly1305 and XChaCha20-Poly1305 in the Multi-User Setting"*（CRYPTO 2021 (LNCS 12826)，2021；库内 slug `degabriele2021xchacha-bounds`）。
- **原始链接**：https://doi.org/10.1007/978-3-030-84259-8_22
- **关联算法**：`xchacha20-poly1305`, `chacha20-poly1305`｜分类：`aead-provable`。
- **严格边界**：192-bit nonce domain separation and tag tamper rejection.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_degabriele2021xchacha_bounds`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper degabriele2021xchacha-bounds`）。
- **实测核心指标**：
  - `paper_slug`: `degabriele2021xchacha-bounds`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `XChaCha20-Poly1305 192-bit nonce domain separation & tamper rejection verified`
  - `metrics`: `{'tamper_rejected': True}`

## 4. 复现注意事项与易错陷阱
- XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha) 先以无前馈 20 轮 HChaCha20 派生子密钥，再以 0x00000000‖N[16:24] 驱动 RFC 8439 ChaCha20-Poly1305（counter=0 生成 Poly1305 OTK，counter=1 起加密）。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper degabriele2021xchacha-bounds
symagent repro-paper degabriele2021xchacha-bounds --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`
