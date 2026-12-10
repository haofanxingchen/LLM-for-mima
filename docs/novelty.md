# 新颖性风险管理

> 目标：防止把“已经有人做过”的结果写成“首次/新颖”。自动检索只能降低风险，不能证明新颖。

## 1. 命令

```powershell
symagent novelty 37 --since 2022-01-01 --limit 5
```

输出：

- 本地 KB 中同 cipher/method 的已核验攻击记录；
- ePrint / OpenAlex / Crossref / arXiv / DBLP 的近期命中；
- 查询词、来源覆盖、错误；
- `novelty_risk`: `high` / `medium` / `low` / `unknown`；
- `novelty_gate`: 永远不允许自动声称 novel；
- 人工核对清单。

## 2. 风险标签

| 标签 | 含义 |
| --- | --- |
| high | 多条近期命中，重复风险高 |
| medium | 至少一条相关命中，需要读全文 |
| low | 至少 3 个来源成功、当前检索未命中；仍不是新颖性证明 |
| unknown | 来源覆盖不足或全部失败 |

## 3. 当前实测

```text
SM4 4 轮 differential: high
SIMON 8 轮 differential: high
SIMON 8 轮 differential-hull: medium
PRESENT 4 轮 linear-hull: medium
PRESENT 5 轮 differential-hull（同权重）: medium → covered
PRESENT 5 轮 linear-hull（端点扫描 #54）: high → covered
```

SM4 命中 2025 ePrint：

```text
Exploring Key-Recovery-Friendly Differential Distinguishers for SM4
and Their Performance in Differential Attacks (Full Version)
```

SIMON 命中 2026 Crossref：

```text
Automated differential–linear cryptanalysis of SIMON-like ciphers
via truncated differential
```

因此当前这些结果只能写成**平台复现/基线/方法验证**，不能写成新攻击。

人工复核记录：

```text
#45 SIMON 8 轮 hull: covered
  - 2021 Leurent et al. "Clustering Effect in Simon and Simeck" 已系统计算窗口内全部 trail；
  - 2025/178 进一步用动态窗口改进 SIMON 差分/线性 hull。
#37 SM4 4 轮: covered
  - 2025/714 研究 SM4 19 轮最优差分特征；4 轮只是基线。
#31 SIMON 8 轮 characteristic: covered
  - 2025/178 与 2026 SIMON-like 差分-线性工作覆盖该方向。
#22 PRESENT 4 轮 linear-hull: covered
  - 2024 "Improved Linear Key Recovery Attacks on PRESENT" 及既有聚类工作覆盖该区域。
```

命令：

```powershell
symagent novelty-review 45 --risk covered --note "..."
```

复核结论会写 `manual_novelty_review` 证据，不能自动改成 `novel`。

## 4. 人工核对清单

1. 打开每条命中论文，核对 cipher、method、rounds、probability/weight；
2. 区分 characteristic / hull / key recovery；
3. 核对输入输出差分、活跃 S 盒、数据/时间/存储复杂度；
4. 检查 ePrint/arXiv 预印本与正式版本是否重复；
5. 结果相同或更弱：只能写复现/基线；
6. 结果更强：仍需独立复现和同行审阅。

## 5. 平台边界

`novelty_scan` 证据会挂到实验上。它不会修改实验状态，也不会自动生成“novel”结论；它只是把“是否可能重复”变成可审查的数据。
