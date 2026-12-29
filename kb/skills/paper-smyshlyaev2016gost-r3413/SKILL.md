---
name: paper-smyshlyaev2016gost-r3413
description: "Paper reproduction playbook for Stanislav Smyshlyaev, Evgeny Alekseev, Igor Oshkin, Vladislav Popov (2015, smyshlyaev2016gost-r3413) - GOST R 34.13-2015: Block Cipher Modes of Operation for Kuznyechik and Magma"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KUZNYECHIK-CMAC, KUZNYECHIK-CTR, KUZNYECHIK-CBC, MAGMA-CMAC, MAGMA-CTR, KUZNYECHIK, MAGMA, gost-modes-verification, smyshlyaev2016gost-r3413]
---

# 论文复现指南：GOST R 34.13-2015: Block Cipher Modes of Operation for Kuznyechik and Magma（2015）

## 1. 论文信息与边界声明
- **论文**：Stanislav Smyshlyaev, Evgeny Alekseev, Igor Oshkin, Vladislav Popov, *"GOST R 34.13-2015: Block Cipher Modes of Operation for Kuznyechik and Magma"*（TC26 / GOST R 34.13-2015，2015；库内 slug `smyshlyaev2016gost-r3413`）。
- **原始链接**：https://www.tc26.ru/en/standard/gost/GOST_R_3413-2015_eng.pdf
- **关联算法**：`kuznyechik-cmac`, `kuznyechik-ctr`, `kuznyechik-cbc`, `magma-cmac`, `magma-ctr`, `kuznyechik`, `magma`｜分类：`gost-modes-verification`。
- **严格边界**：逐比特命中 GOST R 34.13-2015 §A.1.6 Kuznyechik-CMAC 官方向量 336f4d296059fbe34ddeb35b37749c67 并联动全套 Wave-13 模式实测。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Normative Russian federal specification defining ECB, CTR, OFB, CBC, CFB, and OMAC1/CMAC block cipher modes and official test vectors for 128-bit Kuznyechik and 64-bit Magma.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_smyshlyaev2016gost_r3413`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.378s`（命令：`symagent repro-paper smyshlyaev2016gost-r3413`）。
- **实测核心指标**：
  - `verified`: `True`
  - `gost_r3413_a16_kuznyechik_cmac_tag`: `336f4d296059fbe34ddeb35b37749c67`
  - `gost_r3413_a16_exact_match`: `True`
  - `all_wave13_gost_seed_finalist_modes_ok`: `True`
  - `engine46_gost_audit_ok`: `True`

## 4. 复现注意事项与易错陷阱
- GOST R 34.13-2015 §5.6 Kuznyechik-CMAC (OMAC1) 采用 128-bit 分组与 Rb=0x87 子密钥派生，须严格区分整块（K1）与非整块 10* 填充（K2），内部碰撞界 2^64 块。
- GOST R 34.13-2015 §5.2 Kuznyechik-CTR 为 128-bit 并行计数器模式，严禁重用初始计数向量且必须搭配 Kuznyechik-CMAC 或切换至 MGM 实现完整性认证。
- GOST R 34.13-2015 §5.5 Kuznyechik-CBC 须使用不可预测随机 IV 与 Encrypt-then-MAC，否则同样暴露于 CBC 填充预言机解密风险。
- GOST R 34.13-2015 §5.6 64-bit Magma-CMAC 使用 GF(2^64) 常量 Rb=0x1B，受 64-bit 生日界制约在 2^32 块（~32GB）即面临内部碰撞伪造风险。
- GOST R 34.13-2015 §5.2 64-bit Magma-CTR 受 Sweet32 级 2^32 分组生日界限制，长会话通信必须严格密钥轮换或迁移至 128-bit Kuznyechik。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper smyshlyaev2016gost-r3413
symagent repro-paper smyshlyaev2016gost-r3413 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`
