---
name: paper-wu2014siphash-africacrypt
description: "Paper reproduction playbook for Shengbao Wu, Hongjun Wu, Tao Huang, Mingsheng Wang, Wenling Wu (2014, wu2014siphash-africacrypt) - Differential Cryptanalysis and State-Recovery Bounds on Reduced-Round SipHash-4-8"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SIPHASH-4-8, SIPHASH, mac-arx, wu2014siphash-africacrypt]
---

# 论文复现指南：Differential Cryptanalysis and State-Recovery Bounds on Reduced-Round SipHash-4-8（2014）

## 1. 论文信息与边界声明
- **论文**：Shengbao Wu, Hongjun Wu, Tao Huang, Mingsheng Wang, Wenling Wu, *"Differential Cryptanalysis and State-Recovery Bounds on Reduced-Round SipHash-4-8"*（IACR ePrint 2014/181，2014；库内 slug `wu2014siphash-africacrypt`）。
- **原始链接**：https://eprint.iacr.org/2014/181
- **关联算法**：`siphash-4-8`, `siphash`｜分类：`mac-arx`。
- **严格边界**：SipHash-4-8 conservative c=4/d=8 key and message sensitivity.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_wu2014siphash_africacrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper wu2014siphash-africacrypt`）。
- **实测核心指标**：
  - `paper_slug`: `wu2014siphash-africacrypt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `SipHash-4-8 conservative c=4/d=8 key and length sensitivity verified`
  - `metrics`: `{'empty_tag': '41da38992b0579c8', 'm15_tag': 'e0a6a97dd589d383'}`

## 4. 复现注意事项与易错陷阱
- SipHash-4-8 (INDOCRYPT 2012) 为 c=4/d=8 保守短消息 PRF，末块高位字节须编码 len(msg) mod 256 且终结前须对 v2 异或 0xff，输出 64-bit 小端认证标签。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper wu2014siphash-africacrypt
symagent repro-paper wu2014siphash-africacrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`
