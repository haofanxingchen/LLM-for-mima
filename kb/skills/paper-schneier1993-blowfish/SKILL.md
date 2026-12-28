---
name: paper-schneier1993-blowfish
description: "Paper reproduction playbook for Bruce Schneier (1993, schneier1993blowfish) - Description of a New Variable-Length Key, 64-Bit Block Cipher (Blowfish)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, BLOWFISH, 1.3-design, schneier1993blowfish]
---

# 论文复现指南：Description of a New Variable-Length Key, 64-Bit Block Cipher (Blowfish)（1993）

## 1. 论文信息与边界声明
- **论文**：Bruce Schneier, *"Description of a New Variable-Length Key, 64-Bit Block Cipher (Blowfish)"*（FSE 1993 (LNCS 809, pp. 191-204)，1993；库内 slug `schneier1993blowfish`）。
- **原始链接**：https://doi.org/10.1007/3-540-58108-1_24
- **关联算法**：`blowfish`｜分类：`1.3/design`。
- **严格边界**：严格边界：验证 Blowfish 16 轮 Feistel 与 Schneier 官方双 KAT 测试向量。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Specifies Blowfish, a 16-round 64-bit Feistel cipher with 32-to-448-bit variable key length and pi-initialized key-dependent P-array and four 8-to-32-bit S-boxes.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_503_schneier1993_blowfish`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.013s`（命令：`symagent repro-paper schneier1993blowfish`）。
- **实测核心指标**：
  - `blowfish_kat1_ok`: `True`
  - `blowfish_kat2_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Blowfish P 数组与 4 张 S 盒须按 pi 十六进制小数初值迭代加密 521 次生成；Sweet32（2^32 块）针对的是 64 位分组在 CBC 模式下的生日碰撞，而非单块原语密钥恢复。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper schneier1993blowfish
symagent repro-paper schneier1993blowfish --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
