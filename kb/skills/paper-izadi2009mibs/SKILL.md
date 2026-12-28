---
name: paper-izadi2009mibs
description: "Paper reproduction playbook for Maryam Izadi, Babak Sadeghiyan, Seyed Saeed Sadeghian, Hossein Arabnezhad Khanooki (2009, izadi2009mibs) - MIBS: A New Lightweight Block Cipher for RFID and Sensor Networks"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, MIBS, 1.1-K, izadi2009mibs]
---

# 论文复现指南：MIBS: A New Lightweight Block Cipher for RFID and Sensor Networks（2009）

## 1. 论文信息与边界声明
- **论文**：Maryam Izadi, Babak Sadeghiyan, Seyed Saeed Sadeghian, Hossein Arabnezhad Khanooki, *"MIBS: A New Lightweight Block Cipher for RFID and Sensor Networks"*（CANS 2009 / LNCS 5888，2009；库内 slug `izadi2009mibs`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-10433-6_22
- **关联算法**：`mibs`｜分类：`1.1-K`。
- **严格边界**：Verifies MIBS-64/80 32-round encryption/decryption and proves its 4-bit S-box satisfies exact 4-bit optimality (DU=4, NL=4).

## 2. 论文核心要点
- **核心摘要与技术贡献**：Designs MIBS-64/64 and MIBS-64/80, a 32-round balanced Feistel lightweight cipher with an optimal 4-bit S-box and branch-number-4 8-nibble mixing layer.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_izadi2009mibs`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper izadi2009mibs`）。
- **实测核心指标**：
  - `sbox_du`: `4`
  - `sbox_nl`: `4.0`
  - `sbox_optimal_4bit`: `True`
  - `roundtrip_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- MIBS-64/80 (CANS 2009) 虽采用最优 4-bit S 盒与 8 半字节 BN=4 混合层，但 64-bit 分组受生日界限制且单密钥线性分析可达 18/32 轮，复现须严格区分 80-bit（右旋 19 位）与 64-bit（右旋 15 位）密钥调度。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper izadi2009mibs
symagent repro-paper izadi2009mibs --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`
