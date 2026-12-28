---
name: paper-arciszewski2020xchacha-aead
description: "Paper reproduction playbook for Scott Arciszewski (2020, arciszewski2020xchacha-aead) - XChaCha20-Poly1305: 192-Bit Extended-Nonce Authenticated Encryption"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, XCHACHA20-POLY1305, XCHACHA20, CHACHA20-POLY1305, aead-extended-nonce, arciszewski2020xchacha-aead]
---

# 论文复现指南：XChaCha20-Poly1305: 192-Bit Extended-Nonce Authenticated Encryption（2020）

## 1. 论文信息与边界声明
- **论文**：Scott Arciszewski, *"XChaCha20-Poly1305: 192-Bit Extended-Nonce Authenticated Encryption"*（IETF CFRG draft-irtf-cfrg-xchacha-03，2020；库内 slug `arciszewski2020xchacha-aead`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03
- **关联算法**：`xchacha20-poly1305`, `xchacha20`, `chacha20-poly1305`｜分类：`aead-extended-nonce`。
- **严格边界**：Exact draft-irtf-cfrg-xchacha Appendix A.3.1 verification.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_arciszewski2020xchacha_aead`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper arciszewski2020xchacha-aead`）。
- **实测核心指标**：
  - `paper_slug`: `arciszewski2020xchacha-aead`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `IETF draft-irtf-cfrg-xchacha Appendix A.3.1 AEAD tag verified bit-exact`
  - `metrics`: `{'tag': 'c0875924c1c7987947deafd8780acf49'}`

## 4. 复现注意事项与易错陷阱
- XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha) 先以无前馈 20 轮 HChaCha20 派生子密钥，再以 0x00000000‖N[16:24] 驱动 RFC 8439 ChaCha20-Poly1305（counter=0 生成 Poly1305 OTK，counter=1 起加密）。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper arciszewski2020xchacha-aead
symagent repro-paper arciszewski2020xchacha-aead --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`
