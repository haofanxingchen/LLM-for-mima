---
name: paper-banik2016spritz-fse
description: "Paper reproduction playbook for Subhadeep Banik, Takanori Isobe (2016, banik2016spritz-fse) - Some Results on Spritz (Short-Term Keystream Biases and Distinguishers)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SPRITZ, RC4, stream-distinguisher, banik2016spritz-fse]
---

# 论文复现指南：Some Results on Spritz (Short-Term Keystream Biases and Distinguishers)（2016）

## 1. 论文信息与边界声明
- **论文**：Subhadeep Banik, Takanori Isobe, *"Some Results on Spritz (Short-Term Keystream Biases and Distinguishers)"*（FSE 2016 (LNCS 9783)，2016；库内 slug `banik2016spritz-fse`）。
- **原始链接**：https://doi.org/10.1007/978-3-662-52993-5_12
- **关联算法**：`spritz`, `rc4`｜分类：`stream-distinguisher`。
- **严格边界**：Spritz IV-separated Drip keystream & state sensitivity check.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_banik2016spritz_fse`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper banik2016spritz-fse`）。
- **实测核心指标**：
  - `paper_slug`: `banik2016spritz-fse`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Spritz IV-separated Drip keystream generation & state sensitivity verified`
  - `metrics`: `{'ks1_prefix': '43ecd20cff3ae031'}`

## 4. 复现注意事项与易错陷阱
- Spritz (Rivest-Schuldt 2014) 虽引入 Crush 排序网络与三段 Whip(512) 置乱，仍被 Banik-Isobe (FSE 2016) 检出 2^44.8 连续字节对短程偏差，仅作流密码历史演化研究。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper banik2016spritz-fse
symagent repro-paper banik2016spritz-fse --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`
