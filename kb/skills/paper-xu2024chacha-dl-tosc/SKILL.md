---
name: paper-xu2024chacha-dl-tosc
description: "Paper reproduction playbook for Zhichao Xu, Hong Xu, Lin Tan, Wenfeng Qi (2024, xu2024chacha-dl-tosc) - Differential-Linear Cryptanalysis of Reduced Round ChaCha"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CHACHA20, CHACHA8, HCHACHA20, arx-differential-linear, xu2024chacha-dl-tosc]
---

# 论文复现指南：Differential-Linear Cryptanalysis of Reduced Round ChaCha（2024）

## 1. 论文信息与边界声明
- **论文**：Zhichao Xu, Hong Xu, Lin Tan, Wenfeng Qi, *"Differential-Linear Cryptanalysis of Reduced Round ChaCha"*（IACR ToSC 2024(2)，2024；库内 slug `xu2024chacha-dl-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i2.166-189
- **关联算法**：`chacha20`, `chacha8`, `hchacha20`｜分类：`arx-differential-linear`。
- **严格边界**：逐比特验证 IRTF HChaCha20 §2.2.1 官方向量并实测 3 轮 ChaCha 新鲜密钥 DL 区分器（7.25/7.5⊕ 轮结论不外推至完整 20 轮）。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Improves 7.25-round and 7.5-round differential-linear distinguishers and PNB key recovery on ChaCha (boosting backward linear correlation from 2^-16.85 to 2^-11.25), also bounding reduced HChaCha20 subkey derivation.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_xu2024chacha_dl_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.039s`（命令：`symagent repro-paper xu2024chacha-dl-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `xu2024chacha-dl-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `IRTF HChaCha20 §2.2.1 subkey vector & reduced-round ChaCha differential-linear distinguisher verified`
  - `metrics`: `{'hchacha20_subkey_hex': '82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc', 'chacha_2r_dl_confirmed': 12}`

## 4. 复现注意事项与易错陷阱
- ChaCha8（4 次双轮）是当前国际顶会 ARX 差分-线性 + 同步 PNB 密钥恢复的前沿靶标（已达 7.25/8 轮），在新鲜密钥复现实验时须确保两半拆分独立以排除固定密钥伪相关性。
- HChaCha20（draft-irtf-cfrg-xchacha §2.2）执行无前馈 20 轮 ChaCha 并提取行 0 与行 3（字 0..3, 12..15），严禁误加初态前馈或混用 HSalsa20 提取索引。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper xu2024chacha-dl-tosc
symagent repro-paper xu2024chacha-dl-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`
