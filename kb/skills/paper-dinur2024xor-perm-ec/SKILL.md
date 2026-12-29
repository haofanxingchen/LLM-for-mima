---
name: paper-dinur2024xor-perm-ec
description: "Paper reproduction playbook for Itai Dinur (2024, dinur2024xor-perm-ec) - Tight Indistinguishability Bounds for the XOR of Independent Random Permutations by Fourier Analysis"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, AES-CTR, AES-GCM, fourier-mode-proof, dinur2024xor-perm-ec]
---

# 论文复现指南：Tight Indistinguishability Bounds for the XOR of Independent Random Permutations by Fourier Analysis（2024）

## 1. 论文信息与边界声明
- **论文**：Itai Dinur, *"Tight Indistinguishability Bounds for the XOR of Independent Random Permutations by Fourier Analysis"*（EUROCRYPT 2024，2024；库内 slug `dinur2024xor-perm-ec`）。
- **原始链接**：https://doi.org/10.1007/978-3-031-58716-0_2
- **关联算法**：`aes`, `aes-ctr`, `aes-gcm`｜分类：`fourier-mode-proof`。
- **严格边界**：在 N=64 域上实算独立随机置换异或和的碰撞恢复与非平凡 Walsh-Fourier 谱系数上界。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Applies Boolean Fourier analysis to establish tight multi-query indistinguishability bounds for the XOR of two or more independent random permutations underlying beyond-birthday-bound PRF modes.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_dinur2024xor_perm`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper dinur2024xor-perm-ec`）。
- **实测核心指标**：
  - `verified`: `True`
  - `domain_size`: `64`
  - `single_perm_collisions`: `0`
  - `xor_two_perms_collisions`: `24`
  - `max_nontrivial_fourier_coeff`: `0.3125`

## 4. 复现注意事项与易错陷阱
- AES-CTR (SP 800-38A) 绝对禁止计数器块重用（否则直接泄漏 P1⊕P2），且无 MAC 保护时任意 1 比特密文翻转都会确定性翻转对应明文位。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dinur2024xor-perm-ec
symagent repro-paper dinur2024xor-perm-ec --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`
