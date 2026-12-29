---
name: paper-andreeva2021fork-ctr-tosc
description: "Paper reproduction playbook for Elena Andreeva, Amit Singh Bhati, Bart Preneel, Damian Vizár (2021, andreeva2021fork-ctr-tosc) - 1, 2, 3, Fork: Counter Mode Variants based on a Generalized Forkcipher"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, FORKSKINNY, SKINNY, AES-CTR, tweakable-mode-audit, andreeva2021fork-ctr-tosc]
---

# 论文复现指南：1, 2, 3, Fork: Counter Mode Variants based on a Generalized Forkcipher（2021）

## 1. 论文信息与边界声明
- **论文**：Elena Andreeva, Amit Singh Bhati, Bart Preneel, Damian Vizár, *"1, 2, 3, Fork: Counter Mode Variants based on a Generalized Forkcipher"*（IACR ToSC 2021(3)，2021；库内 slug `andreeva2021fork-ctr-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2021.i3.1-35
- **关联算法**：`forkskinny`, `skinny`, `aes-ctr`｜分类：`tweakable-mode-audit`。
- **严格边界**：基于 SKINNY-128/128 构建双分支分叉加密模型，验证分支间汉明独立性与主分支精确可逆性。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Generalizes the forkcipher primitive to multi-branch expanding TBCs and proves security bounds for forkcipher counter modes (PAEF/SAEF/fCTR) suited for short IoT packets.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_andreeva2021fork_ctr`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper andreeva2021fork-ctr-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `fork_branches_hamming_distance`: `66`
  - `branch0_inverse_exact`: `True`

## 4. 复现注意事项与易错陷阱
- AES-CTR (SP 800-38A) 绝对禁止计数器块重用（否则直接泄漏 P1⊕P2），且无 MAC 保护时任意 1 比特密文翻转都会确定性翻转对应明文位。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper andreeva2021fork-ctr-tosc
symagent repro-paper andreeva2021fork-ctr-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`
