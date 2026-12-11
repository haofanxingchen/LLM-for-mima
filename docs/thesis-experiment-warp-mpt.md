# 论文实验章素材：WARP × mpt 交叉验证与证据边界

> 用途：可直接改写进论文第 6 章“实验与评估”。  
> 日期：2026-12-11。  
> 注意：本节只写工具验证和证据边界，不声称新的攻击结果。

## 1. 实验目的

验证平台自带的 WARP-128 参考实现与外部 monomial prediction 工具 `mpt` 在以下方面是否一致：

1. nibble/bit 位序；
2. S 盒、轮常数、nibble 置换；
3. 积分区分器的 key-independent 输出位集合；
4. 多密钥采样对经验集合的影响。

## 2. 实验设置

| 项目 | 设置 |
| --- | --- |
| 算法 | WARP-128，128-bit block，41 轮 |
| 平台实现 | `src/symagent/ciphers/warp.py` |
| 外部工具 | `external/mpt`（Hadipour–Eichlseder, ToSC 2022） |
| 区分器 | 固定部分输入比特，其余输入取遍的小 cube |
| 平台判定 | 多个固定密钥下，输出位的 XOR 和是否相同 |
| mpt 判定 | monomial prediction 的 SAT 模型是否证明该位 key-independent |

## 3. 10 轮：精确匹配

- 活跃 nibble：`30, 31`（8-bit cube）
- 密钥：64 个固定密钥
- 平台经验集合：114 位
- mpt 认证集合：114 位
- 结果：**完全一致**

这说明平台的 WARP 位序、S 盒、轮常数和 nibble 置换与 mpt 模型一致。

## 4. 11–12 轮：认证下界 vs 经验候选

| 轮数 | 平台经验集合 | mpt 认证集合 | 关系 |
| ---: | ---: | ---: | --- |
| 11 | 72 | 69 | mpt ⊂ 平台；平台多 `{24, 25, 27}` |
| 12 | 19 | 16 | mpt ⊂ 平台；平台多 `{84, 85, 87}` |

解释：

- mpt 的 monomial prediction 是**充分条件**：它输出的位一定是 key-independent，但不保证找到全部；
- 平台多密钥枚举是**经验候选**：多出来的位可能是 mpt 漏掉的真性质，也可能是有限密钥下的巧合；
- 因此，论文中 mpt 的集合可以写“存在/已证明”，平台多出的位只能写“观察到”，除非补充代数或符号证明。

## 5. 多密钥收敛

同一 10 轮、8-bit cube 下：

| 密钥数 | 平台经验集合 |
| ---: | ---: |
| 2 | 95 |
| 8 | 65 |
| 16 | 64 |
| 64 | 64 |
| 256（伪随机） | 64 |

结论：**2 个密钥不足以判断积分性质**；至少需要数十个密钥，并最好用独立随机种子复核。

对 11/12 轮多出的 3 个位：

- 第二个独立 64-key 集合复现同样的多出位；
- 256 个伪随机密钥（`random.Random(1)`）仍复现同样的多出位；
- 这强烈说明它们不是单组密钥的偶然相等，但**仍不是形式化证明**。

### 5.1 网格扩展（2026-12-12）

把比较扩展到 5 个 cube × 8–12 轮：

| 活跃 nibble | 8 | 9 | 10 | 11 | 12 |
| --- | ---: | ---: | ---: | ---: | ---: |
| `[31]` | 116/116 | 100/100 | 64/64 | 20/20 | 0/0 |
| `[30,31]` | 128/128 | 125/125 | 114/114 | **72/69** | **19/16** |
| `[0,31]` | 128/128 | 117/117 | 74/74 | **22/21** | **1/0** |
| `[15,16]` | 128/128 | 117/117 | 74/74 | **22/21** | **1/0** |
| `[0,15]` | 128/128 | 116/116 | 73/73 | 21/21 | 0/0 |

结论：

- 8–10 轮所有 cube 完全一致；
- 11/12 轮的差距只在部分 cube 出现，且只多 1–3 个位；
- 这说明 mpt 的漏检是 **cube-dependent** 的方法学现象，不是单个 cube 的偶然；
- 这些多出的位仍只是“经验候选”，不能写成“已证明”。


## 6. 可写与不可写的结论

可以写：

- “平台 WARP 实现与 mpt 在 10 轮积分性质上逐位一致，验证了实现约定。”
- “在 11/12 轮，mpt 给出的认证集合是平台多密钥经验集合的严格子集。”
- “多密钥采样是必要的；2 个密钥会显著高估 key-independent 位集合。”
- “在 5 个 cube × 8–12 轮的网格中，mpt 的漏检只出现在 11/12 轮的部分 cube，且只多 1–3 位，表现为 cube-dependent 的方法学差距。”

不能写：

- “平台多出的 3 个位已经被证明是 WARP 的积分性质。”
- “mpt 的结果是完整的 key-independent 位集合。”
- “本实验给出了新的 WARP 攻击。”

## 7. XoodooSat 的工具接入

- 已选择性 checkout `XoodooSat` 源码，绕过 Windows 下 `#`/`<` 文件名导致的 checkout 失败；
- 在 WSL2 Ubuntu 中安装 `g++`/`make`/`cryptominisat`/`libm4ri-dev`/`python-sat`，`make` 构建成功；
- 运行 `./xoodoo -a 0 -r 3 -w 20 -t 4 -m 0`，找到 weight 18/19 的 3 轮 differential trail core；
- 结果写入实验 #108、报告 `data/reports/xoodoo-xoodoosat-3r-20261212.md`；
- 这是工具复现，不是新的 Xoodoo 攻击；XoodooSat 的搜索结果已在 AlgSAT（ePrint 2022/1641）中报告。

## 8. 复现命令

```powershell
python scripts\warp_mpt_crosscheck.py --rounds 10 --active 30 31 --key-count 64 --key-seed warp-crosscheck
python scripts\warp_mpt_crosscheck.py --rounds 11 --active 30 31 --random-keys 256 --random-seed 1
python scripts\warp_mpt_crosscheck.py --rounds 12 --active 30 31 --random-keys 256 --random-seed 1
```

实验记录：

- `#106 warp-mpt-crosscheck-10r-20261211`
- `#107 warp-mpt-crosscheck-sweep-20261211`

报告：

- `data/reports/warp-mpt-crosscheck-10r-20261211.md`
- `data/reports/warp-mpt-crosscheck-sweep-20261211.md`

## 9. 与已有工作的关系（查重结论）

- **WARP 的 bit-level 积分分析已有先例**：Hadipour–Eichlseder, *Integral Cryptanalysis of WARP based on Monomial Prediction*（ToSC 2022）已经用 monomial prediction 找到 20/21/22 轮 integral distinguisher，并把 22 轮区分器扩展为 32 轮 key recovery。本文的 21 轮、2^127 数据、26 个平衡比特只是该框架下的一个 **data/bit tradeoff**；论文中 21 轮的最优数据复杂度是 2^124（1 个平衡比特），22 轮最好结果是 2^127 数据、9 个平衡比特。因此不能写成“新的 21 轮最好区分器”。
- **更长的 WARP 攻击已经存在**：Sun–Wang–Wang, *Key-Recovery Attacks on CRAFT and WARP*（ePrint 2022/997）给出：
  - full-round WARP related-key key recovery，time/data 2^44.58；
  - 33-round single-key multiple zero-correlation linear attack，time 2^97.71、data 2^127.01、memory 2^100。
  所以 KB 中原先的 32 轮 integral 不是最长攻击；本轮已把这两条记录补进 KB。
- **11/12 轮多出的 3 个位**：没有在 WARP monomial prediction 论文的 reported tables 中找到同样的 cube/bit 组合；但由于数据复杂度是 2^127，即使成立也更像是“未被报告的低价值 tradeoff”，不足以支撑“新攻击”声明。mpt 的 monomial prediction 是充分条件，不是必要条件，漏检并不等于新性质。
- **XoodooSat**：AlgSAT/XoodooSat（ePrint 2022/1641）已经报告 3 轮 trail core 的搜索结果；本项目只是工具复现，不是新结果。

结论：本轮工作的定位是 **平台验证、KB 补全和证据边界**，不是新的 WARP 密码分析结果。

```powershell
python scripts\warp_mpt_crosscheck.py --rounds 10 --active 30 31 --key-count 64 --key-seed warp-crosscheck
python scripts\warp_mpt_crosscheck.py --rounds 11 --active 30 31 --random-keys 256 --random-seed 1
python scripts\warp_mpt_crosscheck.py --rounds 12 --active 30 31 --random-keys 256 --random-seed 1
```

实验记录：

- `#106 warp-mpt-crosscheck-10r-20261211`
- `#107 warp-mpt-crosscheck-sweep-20261211`

报告：

- `data/reports/warp-mpt-crosscheck-10r-20261211.md`
- `data/reports/warp-mpt-crosscheck-sweep-20261211.md`
