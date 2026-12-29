---
name: paper-aumasson2012siphash128-ext
description: "Paper reproduction playbook for Jean-Philippe Aumasson, Daniel J. Bernstein (2012, aumasson2012siphash128-ext) - SipHash-2-4-128: Extending SipHash to 128-Bit Tags Against Birthday Collisions"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SIPHASH-128, SIPHASH, mac-mode, aumasson2012siphash128-ext]
---

# 论文复现指南：SipHash-2-4-128: Extending SipHash to 128-Bit Tags Against Birthday Collisions（2012）

## 1. 论文信息与边界声明
- **论文**：Jean-Philippe Aumasson, Daniel J. Bernstein, *"SipHash-2-4-128: Extending SipHash to 128-Bit Tags Against Birthday Collisions"*（SipHash Reference Specification (128-Bit Mode)，2012；库内 slug `aumasson2012siphash128-ext`）。
- **原始链接**：https://github.com/veorq/SipHash#siphash-128
- **关联算法**：`siphash-128`, `siphash`｜分类：`mac-mode`。
- **严格边界**：SipHash-2-4-128 official vectors & 0xEE separation

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_aumasson2012siphash128_ext`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper aumasson2012siphash128-ext`）。
- **实测核心指标**：
  - `paper_slug`: `aumasson2012siphash128-ext`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `SipHash-2-4-128 official vectors and 0xEE domain separation from 64-bit SipHash verified`
  - `metrics`: `{'tag0': 'a3817f04ba25a8e66df67214c7550293', 'tag15': '5493e99933b0a8117e08ec0f97cfc3d9'}`

## 4. 复现注意事项与易错陷阱
- SipHash-2-4-128 初始化必须对 v1 异或 0xEE（区别于 64-bit SipHash-2-4），并执行两次终结（v2^=0xEE 后取 h0，再 v1^=0xDD 后取 h1）方能输出正确 16 字节标签。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper aumasson2012siphash128-ext
symagent repro-paper aumasson2012siphash128-ext --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
