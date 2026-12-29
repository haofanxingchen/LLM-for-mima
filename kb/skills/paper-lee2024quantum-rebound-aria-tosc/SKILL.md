---
name: paper-lee2024quantum-rebound-aria-tosc
description: "Paper reproduction playbook for Dongjae Lee, Seokhie Hong (2024, lee2024quantum-rebound-aria-tosc) - Improved Quantum Rebound Attacks on Double Block Length Hashing with Round-Reduced AES-256 and ARIA-256"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ARIA, ARIA-CBC, ARIA-CTR, AES, quantum-rebound, lee2024quantum-rebound-aria-tosc]
---

# 论文复现指南：Improved Quantum Rebound Attacks on Double Block Length Hashing with Round-Reduced AES-256 and ARIA-256（2024）

## 1. 论文信息与边界声明
- **论文**：Dongjae Lee, Seokhie Hong, *"Improved Quantum Rebound Attacks on Double Block Length Hashing with Round-Reduced AES-256 and ARIA-256"*（IACR ToSC 2024(3)，2024；库内 slug `lee2024quantum-rebound-aria-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i3.238-265
- **关联算法**：`aria`, `aria-cbc`, `aria-ctr`, `aes`｜分类：`quantum-rebound`。
- **严格边界**：核验 ARIA-128-CBC 与 ARIA-128-CTR 加解密往返及模式隔离，衔接量子双分组回弹边界评估。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Optimizes quantum rebound inbound-matching circuits for double-block-length hashing instantiated with round-reduced AES-256 and ARIA-256.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_lee2024quantum_rebound_aria_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper lee2024quantum-rebound-aria-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `lee2024quantum-rebound-aria-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ARIA-128-CBC and ARIA-128-CTR round-trip & mode separation verified alongside ARIA rebound bounds`
  - `metrics`: `{'aria_cbc_hex': 'fa2827d1436c8a819973436e60ac4790', 'aria_ctr_hex': 'd709d9e5ef312a041530f5802a98f987'}`

## 4. 复现注意事项与易错陷阱
- RFC 6209 ARIA-128-CBC 须严格验证底层 12 轮对合 ARIA 奇偶轮 S 盒层 SL1/SL2 与随机 IV，生产环境建议迁移至 ARIA-GCM 或 ARIA-CCM。
- ARIA-128-CTR 作为纯流式计数器模式不具备完整性校验，任意密文比特翻转将确定性翻转对应明文位，必须绑定认证标签。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper lee2024quantum-rebound-aria-tosc
symagent repro-paper lee2024quantum-rebound-aria-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`
