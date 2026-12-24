---
name: paper-bardeh2019-aes6-exchange-attack
description: Exchange Attack on 5/6-round AES (Bardeh-Ronjom, ASIACRYPT 2019) — real 128-bit AES-128 exact exchange invariants, pure black-box 5-round SR(5,4,4,4) Exchange Distinguisher vs 6-round control, and 6-round AES-128 2^88.2 CP complexity audit.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, aes_attack, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, black-box, exchange-attack, ASIACRYPT-2019, 6-round]
---

# 论文复现指南：6 轮 AES Exchange Attack（ASIACRYPT 2019）

## 1. 论文信息与边界声明
- **论文**：Achiya Bar-On (Navid Ghaedi Bardeh), Søren Rønjom, *"The Exchange Attack: How to Distinguish Six Rounds of AES with $2^{88.2}$ Chosen Plaintexts"*（ASIACRYPT 2019）。
- **复现范围**：
  1. 在真实 128-bit AES-128 上验证 1 完整轮对角内字节交换的 100% 精确差分不变性（`64/64`）；
  2. 在 `SR(5,4,4,4)` 上运行 100% 纯黑盒 5 轮 Exchange 区分器（4 组单对角陪集，约 49.7 万个逆对角碰撞对），并与 6 轮 `SR(6,4,4,4)` 对照；
  3. 审计完整 128-bit 6 轮 AES-128 的 $2^{88.2}$ 选择明文区分复杂度。
- **严格边界**：完整 128-bit 6 轮 AES-128 的 Exchange 区分器需 $2^{88.2}$ 选择明文（当前已知最低数据的 6 轮密钥无关区分器），不可在单机直接运行；标准单密钥黑盒 10 轮 AES-128 仍无实用破解。

## 2. 论文核心思想
- 定义明文交换算子 $\rho_v(P^1, P^2) = (P^3, P^4)$（交换单对角内子集或整条对角）。由于第 1 轮 S-box 按字节独立且 MixColumns 线性，交换后两对明文经第 1 轮满足严格差分等价 $E_1(P^1) \oplus E_1(P^2) \equiv E_1(P^3) \oplus E_1(P^4)$。
- 该结构使 5 轮逆对角碰撞对在交换后呈现极强的统计偏离（`SR(5,4,4,4)` 上同逆对角二次碰撞实测为 0），并在 6 轮完整 AES-128 上通过多对角交换实现 $2^{88.2}$ 选择明文的密钥无关区分。

## 3. 平台复现思路与实测结果
- **实现模块**：`src/symagent/analysis/aes_blackbox_exchange.py`（CLI 入口 `symagent aes-blackbox-frontier --mode exchange`）
- **实测结果（7.14 秒）**：
  - 真实 128-bit AES-128 1 完整轮对角内交换精确不变性：**`64/64`**；
  - `SR(5,4,4,4)` 纯黑盒 5 轮 Exchange 区分器：检查 `496,952` 个逆对角碰撞对，交换对同逆对角命中 **`0` 次**（随机期望 `7.58` 次，泊松 $p = 5.09 \times 10^{-4}$）；
  - `SR(6,4,4,4)` 对照组：检查 `491,216` 对，命中 **`4` 次**（与随机分布一致）。

## 4. 复现关键要点与易错陷阱
- **必须过滤平凡交换对**：仅统计在交换半字节与未交换半字节上均存在非零差分的碰撞对，避免 $(P^3, P^4) = (P^1, P^2)$ 造成虚假碰撞。

## 5. 复现命令与关联文件
```powershell
symagent aes-blackbox-frontier --mode exchange --seed 42
pytest tests/test_aes_blackbox_exchange_and_7r.py -k exchange
```
- 实现：`src/symagent/analysis/aes_blackbox_exchange.py`
- 测试：`tests/test_aes_blackbox_exchange_and_7r.py`
