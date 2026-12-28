---
name: paper-aumasson2012siphash-spec
description: "Paper reproduction playbook for Jean-Philippe Aumasson, Daniel J. Bernstein (2012, aumasson2012siphash-spec) - SipHash: A Fast Short-Input PRF (SipHash-2-4 and SipHash-1-3)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SIPHASH-1-3, SIPHASH, 1.2-B, aumasson2012siphash-spec]
---

# 论文复现指南：SipHash: A Fast Short-Input PRF (SipHash-2-4 and SipHash-1-3)（2012）

## 1. 论文信息与边界声明
- **论文**：Jean-Philippe Aumasson, Daniel J. Bernstein, *"SipHash: A Fast Short-Input PRF (SipHash-2-4 and SipHash-1-3)"*（INDOCRYPT 2012 (LNCS 7668)，2012；库内 slug `aumasson2012siphash-spec`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-34931-7_28
- **关联算法**：`siphash-1-3`, `siphash`｜分类：`1.2-B`。
- **严格边界**：Verifies official SipHash-2-4 vectors and SipHash-1-3 0B/15B tags on shared SipRound engine.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_aumasson2012siphash_spec`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper aumasson2012siphash-spec`）。
- **实测核心指标**：
  - `paper_slug`: `aumasson2012siphash-spec`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `SipHash-2-4 official vectors & SipHash-1-3 tags verified`
  - `metrics`: `{'sip13_len0': 'dcc40f055801acab', 'sip13_len15': '5699512a6dd820d3'}`

## 4. 复现注意事项与易错陷阱
- SipHash-1-3 每 8 字节消息块仅执行 1 轮压缩 SipRound、末态执行 3 轮终止 SipRound，末块高位字节须准确编码 len(msg) mod 256，输出为 64-bit 小端标签。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper aumasson2012siphash-spec
symagent repro-paper aumasson2012siphash-spec --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`
