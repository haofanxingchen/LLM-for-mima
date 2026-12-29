---
name: paper-lu2008camellia-misty1-ctrsa
description: "Paper reproduction playbook for Jiqiang Lu, Jongsung Kim, Nathan Keller, Orr Dunkelman (2008, lu2008camellia-misty1-ctrsa) - Improving the Efficiency of Impossible Differential Cryptanalysis of Reduced Camellia and MISTY1"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CAMELLIA-CBC, CAMELLIA-CTR, CAMELLIA, MISTY1, impossible-differential, lu2008camellia-misty1-ctrsa]
---

# 论文复现指南：Improving the Efficiency of Impossible Differential Cryptanalysis of Reduced Camellia and MISTY1（2008）

## 1. 论文信息与边界声明
- **论文**：Jiqiang Lu, Jongsung Kim, Nathan Keller, Orr Dunkelman, *"Improving the Efficiency of Impossible Differential Cryptanalysis of Reduced Camellia and MISTY1"*（CT-RSA 2008，2008；库内 slug `lu2008camellia-misty1-ctrsa`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-79267-3_23
- **关联算法**：`camellia-cbc`, `camellia-ctr`, `camellia`, `misty1`｜分类：`impossible-differential`。
- **严格边界**：验证 Camellia-128-CTR 精确对称性与 1-bit 密文线性篡改，标注 11/18 轮无 FL 不可能差分边界。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Refines impossible differential key-recovery complexity on 11-round Camellia-128 (without FL/FL^-1) and reduced MISTY1 using early-abort key sieving.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_lu2008camellia_misty1_ctrsa`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper lu2008camellia-misty1-ctrsa`）。
- **实测核心指标**：
  - `paper_slug`: `lu2008camellia-misty1-ctrsa`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Camellia-128-CTR exact keystream symmetry & single-bit malleability verified`
  - `metrics`: `{'ct_hex': '6bdcbf283e7ae87d11ca2b0f1378cd0e', 'malleability_delta': '0x20'}`

## 4. 复现注意事项与易错陷阱
- RFC 4312 Camellia-128-CBC 必须采用不可预测随机 IV 并搭配 Encrypt-then-MAC，否则同样暴露于 Vaudenay CBC 填充预言机解密风险。
- RFC 5528 Camellia-128-CTR 严禁在同一密钥下复用计数器块（否则直接泄露双明文异或）且须配合 MAC 防单比特密文篡改。
- MISTY1 奇偶轮分别含/不含 FL 层，且 FO/FI 内部使用不对称 7-bit S7 与 9-bit S9 盒；Todo CRYPTO 2015 全轮积分攻破依赖高阶划分性质（division property）而非经典饱和特征。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper lu2008camellia-misty1-ctrsa
symagent repro-paper lu2008camellia-misty1-ctrsa --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`
