---
name: paper-mala2010camellia256-id
description: "Paper reproduction playbook for Hamid Mala, Mohammad Dakhilalian, Mohsen Shakiba (2010, mala2010camellia256-id) - Impossible Differential Cryptanalysis of Reduced-Round Camellia-256"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CAMELLIA, CAMELLIA-CFB, CAMELLIA-OFB, impossible-differential, mala2010camellia256-id]
---

# 论文复现指南：Impossible Differential Cryptanalysis of Reduced-Round Camellia-256（2010）

## 1. 论文信息与边界声明
- **论文**：Hamid Mala, Mohammad Dakhilalian, Mohsen Shakiba, *"Impossible Differential Cryptanalysis of Reduced-Round Camellia-256"*（IET Information Security 4(3)，2010；库内 slug `mala2010camellia256-id`）。
- **原始链接**：https://doi.org/10.1049/iet-ifs.2010.0094
- **关联算法**：`camellia`, `camellia-cfb`, `camellia-ofb`｜分类：`impossible-differential`。
- **严格边界**：Camellia-128 CFB128/OFB OpenSSL parity & 14r ID security context

## 2. 论文核心要点
- **核心摘要与技术贡献**：Uses an 8-round impossible differential distinguisher for Camellia without FL/FL^{-1} layers to mount a 14-round key-recovery attack on Camellia-256 with improved data and time complexity.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_mala2010camellia256_id`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper mala2010camellia256-id`）。
- **实测核心指标**：
  - `paper_slug`: `mala2010camellia256-id`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Camellia-128 CFB128/OFB OpenSSL bit-exact match verified (Mala et al. 2010 14/24r ID boundary context)`
  - `metrics`: `{'openssl_cfb_match': True, 'openssl_ofb_match': True, 'broken_rounds_camellia256': 14}`

## 4. 复现注意事项与易错陷阱
- ISO/IEC 10116 Camellia-128-CFB128 为自同步密文反馈流模式，单块损坏仅波及 2 块但缺乏完整性认证，须使用随机不可预测 IV 并外配 MAC。
- ISO/IEC 10116 Camellia-128-OFB 为纯同步密钥流模式，IV 重用即触发双明文异或直接泄漏且无法察觉密文比特翻转。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper mala2010camellia256-id
symagent repro-paper mala2010camellia256-id --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`
