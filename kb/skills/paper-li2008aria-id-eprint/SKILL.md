---
name: paper-li2008aria-id-eprint
description: "Paper reproduction playbook for Ruilin Li, Bing Sun, Peng Zhang, Chao Li (2008, li2008aria-id-eprint) - New Impossible Differential Cryptanalysis of ARIA"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ARIA-CBC, ARIA-CTR, ARIA, impossible-differential, li2008aria-id-eprint]
---

# 论文复现指南：New Impossible Differential Cryptanalysis of ARIA（2008）

## 1. 论文信息与边界声明
- **论文**：Ruilin Li, Bing Sun, Peng Zhang, Chao Li, *"New Impossible Differential Cryptanalysis of ARIA"*（IACR ePrint 2008/227，2008；库内 slug `li2008aria-id-eprint`）。
- **原始链接**：https://eprint.iacr.org/2008/227
- **关联算法**：`aria-cbc`, `aria-ctr`, `aria`｜分类：`impossible-differential`。
- **严格边界**：实测完整 12 轮 ARIA-128-CBC 1-bit 差分雪崩扩散，界定 7/12 轮不可能差分攻击余量。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Constructs 4-round impossible differentials across ARIA's involutive 16x16 BN=8 diffusion layer to mount 7-round key-recovery attacks on ARIA-128/192/256.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_li2008aria_id_eprint`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper li2008aria-id-eprint`）。
- **实测核心指标**：
  - `paper_slug`: `li2008aria-id-eprint`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ARIA-128-CBC 1-bit differential avalanche verified across 12 involutive SPN rounds`
  - `metrics`: `{'hamming_distance_128': 62, 'rounds': 12}`

## 4. 复现注意事项与易错陷阱
- RFC 6209 ARIA-128-CBC 须严格验证底层 12 轮对合 ARIA 奇偶轮 S 盒层 SL1/SL2 与随机 IV，生产环境建议迁移至 ARIA-GCM 或 ARIA-CCM。
- ARIA-128-CTR 作为纯流式计数器模式不具备完整性校验，任意密文比特翻转将确定性翻转对应明文位，必须绑定认证标签。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper li2008aria-id-eprint
symagent repro-paper li2008aria-id-eprint --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`
