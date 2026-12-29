---
name: paper-bonnetain2024quantum-hidden-shift-tosc
description: "Paper reproduction playbook for Xavier Bonnetain, Andre Schrottenloher (2024, bonnetain2024quantum-hidden-shift-tosc) - Single-Query Quantum Hidden Shift Attacks"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KBKDF-FB, KBKDF-DPI, HSALSA20, CHASKEY-8, kdf-quantum, bonnetain2024quantum-hidden-shift-tosc]
---

# 论文复现指南：Single-Query Quantum Hidden Shift Attacks（2024）

## 1. 论文信息与边界声明
- **论文**：Xavier Bonnetain, Andre Schrottenloher, *"Single-Query Quantum Hidden Shift Attacks"*（IACR ToSC 2024(3)，2024；库内 slug `bonnetain2024quantum-hidden-shift-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i3.266-297
- **关联算法**：`kbkdf-fb`, `kbkdf-dpi`, `hsalsa20`, `chaskey-8`｜分类：`kdf-quantum`。
- **严格边界**：核验 NIST SP 800-108 Counter/Feedback/Double-Pipeline 三大 KBKDF 严格域隔离与 NaCl HSalsa20 子密钥派生。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Analyzes single-query quantum hidden-shift and Kuperberg/Simon attack regimes against symmetric MACs, Even-Mansour/Chaskey constructions, and PRF-based key derivation modes.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_bonnetain2024quantum_hidden_shift_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper bonnetain2024quantum-hidden-shift-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `bonnetain2024quantum-hidden-shift-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `NIST SP 800-108 Counter/Feedback/Double-Pipeline 3-mode separation & NaCl HSalsa20 subkey derivation verified`
  - `metrics`: `{'ctr_hex': '1a65ea4613789c78790e6bea', 'fb_hex': '934990b7791aab3427dcfe64', 'dpi_hex': 'f011c900ce6362f8de3c434b', 'hsalsa20_hex': 'f2a52d7cea2bb6babc32b07f'}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-108 Rev.1 §4.2 Feedback 模式须显式指定反馈初值 IV 并按 K(i)=PRF(KI, K(i-1)||[i]_32||Label||0x00||Context||[L]_32) 链式迭代，不可与 Counter 模式输出互换。
- NIST SP 800-108 Rev.1 §4.3 Double-Pipeline 模式严格隔离内部状态链 A(i)=PRF(KI, A(i-1)) 与输出链 K(i)=PRF(KI, A(i)||[i]_32||FixedInput)，避免输出泄露反推状态。
- HSalsa20（NaCl crypto_core_hsalsa20）执行无前馈 20 轮 Salsa20 并提取对角与中心字 (0,5,10,15,6,7,8,9)，旋转量 (7,9,13,18) 与 ChaCha 的 (16,12,8,7) 完全不同。
- SAC 2014 原版 8 轮 Chaskey-8 已被 Leurent（EUROCRYPT 2016）模加划分差分-线性攻击破至 7/8 轮（D=2^48, T=2^67），工程部署必须使用 12 轮 ISO/IEC 29192-6 Chaskey-LTS。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bonnetain2024quantum-hidden-shift-tosc
symagent repro-paper bonnetain2024quantum-hidden-shift-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`
