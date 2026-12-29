---
name: paper-liu2021aegis-weak-tosc
description: "Paper reproduction playbook for Fukang Liu, Takanori Isobe, Willi Meier, Kosei Sakamoto (2021, liu2021aegis-weak-tosc) - Weak Keys in Reduced AEGIS and Tiaoxin"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AEGIS, AEGIS-128, AEGIS-256, aead-weak-keys, liu2021aegis-weak-tosc]
---

# 论文复现指南：Weak Keys in Reduced AEGIS and Tiaoxin（2021）

## 1. 论文信息与边界声明
- **论文**：Fukang Liu, Takanori Isobe, Willi Meier, Kosei Sakamoto, *"Weak Keys in Reduced AEGIS and Tiaoxin"*（IACR ToSC 2021(2)，2021；库内 slug `liu2021aegis-weak-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2021.i2.104-139
- **关联算法**：`aegis`, `aegis-128`, `aegis-256`｜分类：`aead-weak-keys`。
- **严格边界**：实测完整 10 轮初始化 AEGIS-128L 的单比特 Nonce 标签完全雪崩，对照降轮弱密钥边界。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Identifies weak-key classes and state-recovery distinguishers on reduced-initialization AEGIS-128/128L/256 and Tiaoxin-346, guiding parameter hardening in RFC 10032.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_liu2021aegis_weak`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper liu2021aegis-weak-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `aegis128l_1bit_nonce_tag_hd`: `67`

## 4. 复现注意事项与易错陷阱
- 5 状态 AEGIS-128（SAC 2013）在 ToSC 2025(3) 下存在 2^126.46 多维线性密钥流区分器；生产环境应优先升级至 IRTF RFC 10032 8 状态 AEGIS-128L 或 6 状态 AEGIS-256。
- AEGIS-256 (RFC 10032) 维护 6×128-bit 状态（非 AEGIS-128L 的 8 状态），初始化循环 16 拍并支持 128-bit 与 256-bit 双标签，存在 2^178 级线性密流偏差但严禁重复使用 256-bit Nonce。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper liu2021aegis-weak-tosc
symagent repro-paper liu2021aegis-weak-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`
