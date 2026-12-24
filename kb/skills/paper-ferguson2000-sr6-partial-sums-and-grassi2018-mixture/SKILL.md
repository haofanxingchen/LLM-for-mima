---
name: paper-ferguson2000-sr6-partial-sums-and-grassi2018-mixture
description: Black-box AES 6-round Partial-Sums Integral full key recovery on Small-Scale AES SR(6,4,4,4) (Ferguson et al. FSE 2000) and Mixture Differential Cryptanalysis distinguisher (Grassi EUROCRYPT 2018).
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, aes_attack, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, black-box, partial-sums, integral, mixture-differential, FSE-2000, EUROCRYPT-2018]
---

# 黑盒 AES 前沿复现指南：6 轮 Partial-Sums 积分全密钥恢复（SR(6,4,4,4)）与 Mixture Differential 区分器

## 1. 论文信息与边界声明
- **论文**：
  1. Niels Ferguson, John Kelsey, Stefan Lucks, Bruce Schneier, Mike Stay, David Wagner, Doug Whiting, *"Improved Cryptanalysis of Rijndael"*（FSE 2000，6 轮 Partial-Sums 积分攻击）；
  2. Lorenzo Grassi, *"Mixture Differential Cryptanalysis: a New Approach to Distinguishers and Attacks on round-reduced AES"*（EUROCRYPT 2018）。
- **复现范围**：
  1. **100% 纯黑盒 6 轮 Partial-Sums 积分全密钥恢复（`SR(6,4,4,4)`）**：仅访问 6 轮黑盒选择明文加密预言机，通过 6 组单对角 $\Lambda$-set（共 $393,216$ 选择明文）完成全部 4 列 $K_6$ 与 $K'_5$ 过滤并反推恢复完整 64-bit 主密钥；
  2. **Mixture Differential 区分器**：在真实 128-bit AES-128 上验证 2 完整轮 `64/64` 精确混合差分不变性，并在 4 轮 `SR(4,4,4,4)` 上完成 100% 纯黑盒 4 轮混合差分区分（全部逆对角碰撞对的交换混合对 100% 同步碰撞，随机基线仅 $2^{-16}$）。
- **严格边界**：6 轮 Partial-Sums 攻击在完整 128-bit AES-128 上需约 $2^{35}$ 选择明文与 $2^{46.4}$ 时间；标准单密钥黑盒 10 轮 AES-128 仍无实用破解（最优已知仍为 $2^{126.18}$ Biclique）。

## 2. 论文核心思想
1. **Partial-Sums 逐阶段坍缩（Ferguson et al., FSE 2000）**：对于 4 完整轮单对角平衡性质后的第 5、6 轮，目标半字节仅依赖 $K_6$ 的 1 个逆对角（4 单元）与等效轮密钥 $K'_5 = \text{InvMC}(K_5)$ 的 1 单元。直接枚举需在每组密文上做 5 单元穷举，而 Partial-Sums 先将密文压缩为 4 单元奇偶表，再分阶段按 `(k0,k1) -> s1 -> (s1,k2) -> s2 -> (s2,k3) -> s3 -> k5'` 逐层折叠，将过滤复杂度大幅降阶。
2. **Mixture Differential 混合差分不变性（Grassi, EUROCRYPT 2018）**：对仅在 2 个对角 $D_{\{0,1\}}$ 上不同的明文对 $(P^1, P^2)$，交换对角 0 构造混合对 $(P^3, P^4)$。经过 1 轮后两对在列 0、列 1 互换；经过第 2 轮线性 MixColumns 后差分完全一致（$X_2^1 \oplus X_2^2 \equiv X_2^3 \oplus X_2^4$），从而穿透至第 4 轮输出表现为逆对角零差分 100% 同步触发。

## 3. 平台复现思路与实测结果
- **实现模块**：`src/symagent/analysis/aes_blackbox_6r.py`（CLI 入口 `symagent aes-blackbox-frontier --mode sr6|mixture`）
- **关键加速技巧**：
  - 使用 **256-bit 整数位掩码**保存单列 `(c0,c1) -> (c2,c3)` 奇偶表，Stage 1 仅需 256 次整数异或；
  - 预计算 `BALANCED_K5[65536]` 查表直接返回 16-bit 合法 $k'_5$ 位掩码，并跨 $\Lambda$-set 按位与剪枝。
- **实测结果**：
  - `sr6`（`SR(6,4,4,4)` 6 轮黑盒 CPA）：6 组 $\Lambda$-set（393,216 CP）各列候选数从 $2^{20}$ 精确衰减为 `[65658..]` → `[4165..]` → `[240..]` → `[10..]` → `[2,1,3,1]` → **`[1,1,1,1]`**，恢复完整 64-bit 主密钥 `30877432d1026706` 并经 16 组随机明文独立重加密验证通过，总耗时 **8.19 秒**；
  - `mixture`：真实 128-bit AES-128 2 完整轮精确不变性 **`64/64`**；`SR(4,4,4,4)` 509 明文（129,286 对）检出 6 个逆对角碰撞，混合对 **`6/6`（100%）** 同步命中相同逆对角（随机概率 $(2^{-16})^6 = 2^{-96}$），耗时 **0.020 秒**。

## 4. 复现关键要点与易错陷阱
- **InvMixColumns 等效轮密钥方向**：第 6 轮无 MixColumns，第 5 轮有 MixColumns，因此逆向剥离时必须使用 $K'_5 = \text{InvMC}(K_5)$，并注意 `SR` 逆移位后第 $c$ 列落于密文位置 `(4c, 4((c-1)%4)+1, 4((c-2)%4)+2, 4((c-3)%4)+3)`。
- **排除平凡明文对**：在 4 轮 Mixture Differential 碰撞检测中，必须跳过对角 0 或对角 1 完全相同的平凡对（否则交换混合对与原对重合，会虚高命中率）。

## 5. 复现命令与关联文件
```powershell
symagent aes-blackbox-frontier --mode sr6 --seed 42
symagent aes-blackbox-frontier --mode mixture --seed 42
pytest tests/test_aes_blackbox_6r.py
```
- 实现：`src/symagent/analysis/aes_blackbox_6r.py`
- 测试：`tests/test_aes_blackbox_6r.py`
