---
name: paper-wang2010sm3-spec
description: "Paper reproduction playbook for Xiaoyun Wang, OSCCA SM3 Design Team (2010, wang2010sm3-spec) - Cryptographic Hash Algorithm SM3 and HKDF-SM3 Security Specification"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HKDF-SM3, HMAC-SM3, SM3, kdf-shangmi, wang2010sm3-spec]
---

# 论文复现指南：Cryptographic Hash Algorithm SM3 and HKDF-SM3 Security Specification（2010）

## 1. 论文信息与边界声明
- **论文**：Xiaoyun Wang, OSCCA SM3 Design Team, *"Cryptographic Hash Algorithm SM3 and HKDF-SM3 Security Specification"*（GM/T 0004-2012 / GB/T 32905-2016，2010；库内 slug `wang2010sm3-spec`）。
- **原始链接**：https://www.sca.gov.cn/sca/xwdt/2010-12/17/content_1002389.shtml
- **关联算法**：`hkdf-sm3`, `hmac-sm3`, `sm3`｜分类：`kdf-shangmi`。
- **严格边界**：RFC 8998 HKDF-SM3 empty-salt zero-padding equivalence check.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_wang2010sm3_spec`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper wang2010sm3-spec`）。
- **实测核心指标**：
  - `paper_slug`: `wang2010sm3-spec`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `RFC 8998 HKDF-SM3 empty-salt zero-padding equivalence verified`
  - `metrics`: `{'prk_prefix': '39eb0794aa5612b5'}`

## 4. 复现注意事项与易错陷阱
- HKDF-SM3 (RFC 8998 TLS 1.3 国密套件) 遵循 RFC 5869 两阶段提取与扩展，空盐须零填充至 32B (SM3 摘要长)，info 字段应严格绑定 TLS 1.3 标签防止跨协议密钥混淆。
- HMAC-SM3 (RFC 8998 / GB/T 32905-2016) 块长 B=64 字节、输出 32 字节；超长密钥先经 SM3 压缩至 32B，且纯 Python 实现应校验大端序消息扩展与 P0/P1 置换位偏移。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper wang2010sm3-spec
symagent repro-paper wang2010sm3-spec --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`
