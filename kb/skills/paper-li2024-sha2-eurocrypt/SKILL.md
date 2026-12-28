---
name: paper-li2024-sha2-eurocrypt
description: "Paper reproduction playbook for Yingxin Li, Fukang Liu, Gaoli Wang (2024, li2024sha2-eurocrypt) - New Records in Collision Attacks on SHA-2"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA256, SHA512, 2.3-hash, li2024sha2-eurocrypt]
---

# 论文复现指南：New Records in Collision Attacks on SHA-2（2024）

## 1. 论文信息与边界声明
- **论文**：Yingxin Li, Fukang Liu, Gaoli Wang, *"New Records in Collision Attacks on SHA-2"*（EUROCRYPT 2024 (LNCS 14651, pp. 308-337)，2024；库内 slug `li2024sha2-eurocrypt`）。
- **原始链接**：https://eprint.iacr.org/2024/349
- **关联算法**：`sha256`, `sha512`｜分类：`2.3/hash`。
- **严格边界**：严格边界：验证 SHA-256 与 SHA-512 参考实现与 hashlib 严格对齐及第 0 步精确消息修改，不含 39 步 SHA-256 SFS 或 28/31 步 SHA-512 完整 SAT 碰撞求解。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Uses SAT/SMT-guided sparse signed differential characteristic search to achieve the first practical 39-step semi-free-start collision on SHA-256, practical 28-step collision on SHA-512, and theoretical 31-step collision on SHA-512 (time 2^115.6).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_519_li2024_sha2_eurocrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper li2024sha2-eurocrypt`）。
- **实测核心指标**：
  - `sha256_aligned`: `True`
  - `sha512_aligned`: `True`
  - `sha256_step0_mod_ok`: `True`
  - `sha512_step0_mod_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- SHA-256 的 39 步 EUROCRYPT 2024 碰撞为半自由起始（SFS）碰撞，标准固定 IV 碰撞前沿仍为 31/64 步，须严格区分 SFS 与标准 IV 模型。
- SHA-512 的 28 步实用碰撞与 31 步理论碰撞（EUROCRYPT 2024）均针对降轮压缩函数，完整 80 步 SHA-512 仍保持充足安全余量。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper li2024sha2-eurocrypt
symagent repro-paper li2024sha2-eurocrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
