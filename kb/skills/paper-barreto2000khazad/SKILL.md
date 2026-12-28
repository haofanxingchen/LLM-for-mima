---
name: paper-barreto2000khazad
description: "Paper reproduction playbook for Paulo S. L. M. Barreto, Vincent Rijmen (2000, barreto2000khazad) - The Khazad Legacy-Level Block Cipher"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KHAZAD, block-cipher-spn-mds, barreto2000khazad]
---

# 论文复现指南：The Khazad Legacy-Level Block Cipher（2000）

## 1. 论文信息与边界声明
- **论文**：Paulo S. L. M. Barreto, Vincent Rijmen, *"The Khazad Legacy-Level Block Cipher"*（First Open NESSIE Workshop (2000)，2000；库内 slug `barreto2000khazad`）。
- **原始链接**：https://www.cosic.esat.kuleuven.be/nessie/workshop/submissions/khazad.zip
- **关联算法**：`khazad`｜分类：`block-cipher/spn-mds`。
- **严格边界**：KHAZAD full involution proof (8-bit P/Q S-box + 8x8 Hadamard GF(2^8) MDS theta with exact branch number 9) and 8-round roundtrip.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Specifies the NESSIE finalist 64-bit 8-round fully involutive SPN block cipher KHAZAD built from recursive 4-bit P/Q involutions and an involutive 8x8 GF(2^8) Hadamard MDS matrix.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch17.py::repro_barreto2000khazad`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.251s`（命令：`symagent repro-paper barreto2000khazad`）。
- **实测核心指标**：
  - `sbox_involution`: `True`
  - `sbox_du`: `8`
  - `sbox_nl`: `96`
  - `theta_involution`: `True`
  - `mds_branch_number`: `9`
  - `roundtrip_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- KHAZAD 为 8 轮全对合 64 位 SPN（P/Q 复合 8-bit 对合 S 盒 + GF(2^8) 对合 8×8 MDS），其对合性使加解密仅在轮常量顺序上相反。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper barreto2000khazad
symagent repro-paper barreto2000khazad --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch17.py`、`src/symagent/analysis/paper_repro_suite.py`
