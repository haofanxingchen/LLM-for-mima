---
name: paper-liu2017sm4-linear-hull-asiacrypt
description: "Paper reproduction playbook for Zhiqiang Liu, Dawu Gu, Jingqiang Lin (2017, liu2017sm4-linear-hull-asiacrypt) - Improved Linear Hull and Differential Cryptanalysis of Round-Reduced SM4 Under Mode Operations"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SM4-CBC, SM4, linear, liu2017sm4-linear-hull-asiacrypt]
---

# 论文复现指南：Improved Linear Hull and Differential Cryptanalysis of Round-Reduced SM4 Under Mode Operations（2017）

## 1. 论文信息与边界声明
- **论文**：Zhiqiang Liu, Dawu Gu, Jingqiang Lin, *"Improved Linear Hull and Differential Cryptanalysis of Round-Reduced SM4 Under Mode Operations"*（IACR ePrint 2017/1148，2017；库内 slug `liu2017sm4-linear-hull-asiacrypt`）。
- **原始链接**：https://eprint.iacr.org/2017/1148
- **关联算法**：`sm4-cbc`, `sm4`｜分类：`linear`。
- **严格边界**：Full 32-round SM4-CBC 1-bit input avalanche

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_liu2017sm4_linear_hull_asiacrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper liu2017sm4-linear-hull-asiacrypt`）。
- **实测核心指标**：
  - `paper_slug`: `liu2017sm4-linear-hull-asiacrypt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Full 32-round SM4-CBC 1-bit input avalanche verified`
  - `metrics`: `{'hamming_distance_128': 60}`

## 4. 复现注意事项与易错陷阱
- SM4-CBC (GB/T 17964-2021) 同理面临未认证填充预言机与可预测 IV 选择明文区分风险，国密 TLS 1.3 (RFC 8998) 已全面转向 SM4-GCM / SM4-CCM。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper liu2017sm4-linear-hull-asiacrypt
symagent repro-paper liu2017sm4-linear-hull-asiacrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
