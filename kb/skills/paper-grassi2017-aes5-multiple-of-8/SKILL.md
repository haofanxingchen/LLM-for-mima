---
name: paper-grassi2017-aes5-multiple-of-8
description: Pure black-box 5-round AES Multiple-of-8 secret-key distinguisher (Grassi-Rechberger-Ronjom, EUROCRYPT 2017) verified empirically on SR(5,4,4,4) vs SR(6,4,4,4) control.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, aes_attack, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, black-box, multiple-of-8, subspace-trail, EUROCRYPT-2017]
---

# 论文复现指南：5 轮 AES Multiple-of-8 密钥无关区分器（EUROCRYPT 2017）

## 1. 论文信息与边界声明
- **论文**：Lorenzo Grassi, Christian Rechberger, Søren Rønjom, *"A New Structural-Differential Property of 5-Round AES"*（EUROCRYPT 2017）。
- **复现范围**：在精确小规模 AES `SR(5,4,4,4)` 上运行 **100% 纯黑盒 5 轮 Multiple-of-8 区分器**（4 组单对角陪集 × 4 个逆对角 = 16 项独立统计），并以 6 轮 `SR(6,4,4,4)` 作为对照。
- **严格边界**：该性质在 5 轮完整 128-bit AES-128 上同样以概率 1 成立，但单个单对角陪集需 $2^{32}$ 选择明文；在 `SR(5,4,4,4)` 上单对角陪集为 $2^{16}=65,536$，可在数秒内 100% 精确黑盒复现。

## 2. 论文核心思想
- 构造单对角陪集 $D_0 \oplus a$，经第 1 轮后形成完整列陪集 $C_0 \oplus b$。
- 利用 4 轮子空间轨迹对称性与第 5 轮（无 MixColumns）的逆对角结构，将 5 轮密文中落于同一逆对角碰撞（差分为零）的无序密文对集合按 8 元轨道进行无交划分。
- 由此证明：无论未知主密钥为何，5 轮 AES 对任意单对角陪集与任意逆对角，其碰撞对总数 $N$ **必然满足 $N \equiv 0 \pmod 8$**（确定性概率 1），而随机置换仅以 $1/8$ 概率满足。

## 3. 平台复现思路与实测结果
- **实现模块**：`src/symagent/analysis/aes_blackbox_6r.py` 中的 `blackbox_5r_multiple_of_8_distinguisher`（CLI 入口 `symagent aes-blackbox-frontier --mode mult8`）。
- **实现策略**：对每组单对角陪集的 65,536 个密文按 4 个逆对角分别建立长度 65,536 的桶计数表，直接以 $\sum \binom{k}{2}$ 在 $O(2^{16})$ 时间内精确统计无序碰撞对数，并对 5 轮与 6 轮对照输出 `N mod 8 == 0` 命中率。
- **验证标准**：5 轮 `SR(5,4,4,4)` 必须达到 **100%（`16/16`）模 8 为零**（随机误报率仅 $8^{-16}=2^{-48}$），同时 6 轮对照组不再保持模 8 为零。

## 4. 复现关键要点与易错陷阱
- **必须是无序对计数**：每桶 $k$ 个碰撞密文贡献 $k(k-1)/2$ 个无序对；若错误计为有序对 $k(k-1)$，模 8 结构会翻倍为模 16，破坏原始定理口径。
- **第 5 轮无 MixColumns**：遵循标准 AES 末轮省略 MixColumns 约定，碰撞检测应落在密文逆对角 `(4c, 4((c-1)%4)+1, 4((c-2)%4)+2, 4((c-3)%4)+3)` 上。

## 5. 复现命令与关联文件
```powershell
symagent aes-blackbox-frontier --mode mult8 --seed 42
pytest tests/test_aes_blackbox_6r.py -k multiple_of_8
```
- 实现：`src/symagent/analysis/aes_blackbox_6r.py`
- 测试：`tests/test_aes_blackbox_6r.py`
