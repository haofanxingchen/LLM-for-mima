---
name: paper-stevens2017-sha1-shattered
description: "Paper reproduction playbook for Marc Stevens, Elie Bursztein, Pierre Karpman, Ange Albertini, Yarik Markov (2017, stevens2017shattered) - The First Collision for Full SHA-1."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SHA-1, SHAttered, collision, hash, CRYPTO-2017, stevens2017shattered]
---

- **严格边界**：核验 SHA-1 官方向量并验证 80 步消息扩展在 GF(2) 上严格线性（SHAttered 扰动向量线性叠加基础）；不含 2^63 GPU 碰撞计算。

# 论文复现指南：SHA-1 首次实用碰撞（SHAttered，CRYPTO 2017）

## 1. 论文信息与边界声明
- **论文**：Marc Stevens, Elie Bursztein, Pierre Karpman, Ange Albertini, Yarik Markov, *"The First Collision for Full SHA-1"*（CRYPTO 2017，2017，库内 slug `stevens2017shattered`，链接 `https://www.iacr.org/archive/crypto2017/10401289/10401289.pdf`）。
- **复现边界**：SHA-1 80-word message schedule recurrence & compression alignment with hashlib.sha1; not 2^63.1 collision search。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. Stevens 等结合非线性首轮差分路径、局部碰撞干扰向量、boomerang/neutral-bits 加速与大规模 GPU 集群，以约 $2^{63.1}$ 次压缩调用首次生成完整 80 步 SHA-1 的实际双块 PDF 碰撞。
2. 精确的 80 字消息扩展递推 $W_t = \mathrm{ROL}_1(W_{t-3} \oplus W_{t-8} \oplus W_{t-14} \oplus W_{t-16})$ 是分析跨步干扰的核心。

## 3. 平台复现思路与实测结果
- **复现思路**：校验平台 SHA-1 压缩函数与 `hashlib.sha1` 精确一致，并独立核验 80 字消息扩展递推关系（`W[16]` 及全 80 字表）。
- **实测验证结果**（`symagent repro-paper stevens2017shattered`）：
  - `schedule_words`: `80`
  - `recurrence_verified`: `True`
  - `hashlib_aligned`: `True`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- SHA-1 消息扩展自带左旋 1 位，显著增加了步 16 以后保持局部碰撞的难度。
- 实用碰撞需要完整干扰向量与大规模算力，本复现为组件级轨迹与扩展核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper stevens2017shattered
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/hash_diff.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch10.py::_repro_386_stevens2017_sha1_shattered`｜命令：`symagent repro-paper stevens2017shattered`
- **严格边界**：核验 SHA-1 官方向量并验证 80 步消息扩展在 GF(2) 上严格线性（SHAttered 扰动向量线性叠加基础）；不含 2^63 GPU 碰撞计算。
- **实测耗时**：`0.0s`
- **实测指标**：
  - `sha1_kat_ok`: `True`
  - `sha1_msg_schedule_gf2_linear_80steps`: `True`
  - `verified`: `True`
