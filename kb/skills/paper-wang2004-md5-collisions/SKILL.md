---
name: paper-wang2004-md5-collisions
description: "Paper reproduction playbook for Xiaoyun Wang, Dengguo Feng, Xuejia Lai, Hongbo Yu (2004, wang2004collisions) - Collisions for Hash Functions MD4, MD5, HAVAL-128 and RIPEMD."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, MD5, hash, collision, message-modification, EUROCRYPT-2005, wang2004collisions]
---

- **严格边界**：核验 MD5 RFC 1321 官方向量并实时完成第 0 步精确单步消息修改命中目标寄存器；不含完整 64 步双块碰撞消息搜索。

# 论文复现指南：MD4/MD5 模差分碰撞与单步消息修改（EUROCRYPT 2005）

## 1. 论文信息与边界声明
- **论文**：Xiaoyun Wang, Dengguo Feng, Xuejia Lai, Hongbo Yu, *"Collisions for Hash Functions MD4, MD5, HAVAL-128 and RIPEMD"*（CRYPTO 2004 / ePrint 2004/199，2004，库内 slug `wang2004collisions`，链接 `https://eprint.iacr.org/2004/199`）。
- **复现边界**：MD5 compression trace aligned with hashlib.md5 + step-4 single-step message modification; not full collision search。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 王小云等针对 MD4/MD5 构造双块模差分路径与有符号比特充分条件，并提出消息修改技术确定性满足第一轮全部条件，将 MD5 碰撞复杂度降至实用级。
2. 在 MD5 第一轮（步 0–15）中，消息字 $M_t$ 直接进入步函数，可按目标状态变量 $b_{t+1}$ 精确反解 $M_t$。

## 3. 平台复现思路与实测结果
- **复现思路**：先将平台 `hash_diff.md5_digest` 与 Python `hashlib.md5` 精确对齐，再调用 `modify_md5_word` 在第 4 步精确反解消息字强制 `actual_b == 0x89abcdef`。
- **实测验证结果**（`symagent repro-paper wang2004collisions`）：
  - `hashlib_aligned`: `True`
  - `step`: `4`
  - `actual_b`: `89abcdef`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- MD5 采用小端 32-bit 字序，消息填充与消息字解析必须与 `hashlib.md5` 逐字节一致。
- 单步修改仅覆盖步 0–15；步 16–63 的多步消息修改需处理跨轮回溯副作用。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper wang2004collisions
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/hash_diff.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch10.py::_repro_383_wang2004_md5_collisions`｜命令：`symagent repro-paper wang2004collisions`
- **严格边界**：核验 MD5 RFC 1321 官方向量并实时完成第 0 步精确单步消息修改命中目标寄存器；不含完整 64 步双块碰撞消息搜索。
- **实测耗时**：`0.0s`
- **实测指标**：
  - `md5_rfc1321_kat_ok`: `True`
  - `step0_msg_mod_m0`: `0x6da28de`
  - `step0_target_hit`: `True`
  - `verified`: `True`
