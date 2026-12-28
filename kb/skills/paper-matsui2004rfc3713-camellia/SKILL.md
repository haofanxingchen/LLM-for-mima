---
name: paper-matsui2004rfc3713-camellia
description: "Paper reproduction playbook for Mitsuru Matsui, Junko Nakajima, Shiho Moriai (2004, matsui2004rfc3713-camellia) - A Description of the Camellia Encryption Algorithm (IETF RFC 3713 / ISO 18033-3)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CAMELLIA-CMAC, CAMELLIA-GCM, CAMELLIA, 1.2-B, matsui2004rfc3713-camellia]
---

# 论文复现指南：A Description of the Camellia Encryption Algorithm (IETF RFC 3713 / ISO 18033-3)（2004）

## 1. 论文信息与边界声明
- **论文**：Mitsuru Matsui, Junko Nakajima, Shiho Moriai, *"A Description of the Camellia Encryption Algorithm (IETF RFC 3713 / ISO 18033-3)"*（IETF RFC 3713，2004；库内 slug `matsui2004rfc3713-camellia`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc3713
- **关联算法**：`camellia-cmac`, `camellia-gcm`, `camellia`｜分类：`1.2-B`。
- **严格边界**：Verifies Camellia-128-CMAC empty and 16-byte vectors over RFC 3713 Camellia.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_matsui2004rfc3713_camellia`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper matsui2004rfc3713-camellia`）。
- **实测核心指标**：
  - `paper_slug`: `matsui2004rfc3713-camellia`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `RFC 3713 Camellia-128-CMAC verified across empty & 16B vectors`
  - `metrics`: `{'empty_tag': '857ebdbf5da9e55e8138ca9cca9102da'}`

## 4. 复现注意事项与易错陷阱
- Camellia-CMAC (ISO 9797-1 / RFC 3713) 底层 18/24 轮 Camellia 含 FL/FL^-1 层，须确保 Camellia 块加密与 OMAC1 的 K1/K2 域分离常量 0x87 均严格对齐标准。
- Camellia-GCM (RFC 6367) 与 ARIA-GCM (RFC 6209) 同样受制于 NIST SP 800-38D GHASH 的 Nonce 唯一性与 2^39-256 比特单消息长度上限，不可在无防重放计数机制下复用 96-bit IV。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper matsui2004rfc3713-camellia
symagent repro-paper matsui2004rfc3713-camellia --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`
