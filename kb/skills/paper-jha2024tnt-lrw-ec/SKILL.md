---
name: paper-jha2024tnt-lrw-ec
description: "Paper reproduction playbook for Ashwin Jha, Mustafa Khairallah, Mridul Nandi, Abishanka Saha (2024, jha2024tnt-lrw-ec) - Tight Security of TNT and Beyond: Attacks, Proofs and Possibilities for the Cascaded LRW Paradigm"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-192-CBC, AES-256-XTS, DEOXYS-BC, tweakable-modes, jha2024tnt-lrw-ec]
---

# 论文复现指南：Tight Security of TNT and Beyond: Attacks, Proofs and Possibilities for the Cascaded LRW Paradigm（2024）

## 1. 论文信息与边界声明
- **论文**：Ashwin Jha, Mustafa Khairallah, Mridul Nandi, Abishanka Saha, *"Tight Security of TNT and Beyond: Attacks, Proofs and Possibilities for the Cascaded LRW Paradigm"*（EUROCRYPT 2024，2024；库内 slug `jha2024tnt-lrw-ec`）。
- **原始链接**：https://doi.org/10.1007/978-3-031-58716-0_9
- **关联算法**：`aes-192-cbc`, `aes-256-xts`, `deoxys-bc`｜分类：`tweakable-modes`。
- **严格边界**：核验 NIST SP 800-38A §F.2.3 AES-192-CBC 官方向量与 3 级联 TNT 可调分组密码严格可逆性。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Establishes tight beyond-birthday security bounds and matching distinguishing attacks for the Tweak-aNd-Tweak (TNT) and cascaded LRW tweakable block cipher constructions.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_jha2024tnt_lrw`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper jha2024tnt-lrw-ec`）。
- **实测核心指标**：
  - `verified`: `True`
  - `aes192_cbc_f23_exact`: `True`
  - `tnt3_roundtrip_exact`: `True`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38A §F.2.3 AES-192-CBC 须配随机 IV 与 Encrypt-then-MAC，否则仍可在 ~2^11 次 CCA 查询内遭 Vaudenay 填充预言机解密。
- IEEE P1619 / SP 800-38E XTS-AES-256 仅提供扇区机密性而无认证标签，同扇区历史快照块剪贴可静默篡改明文，高威胁存储须采用认证盘模式。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper jha2024tnt-lrw-ec
symagent repro-paper jha2024tnt-lrw-ec --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`
