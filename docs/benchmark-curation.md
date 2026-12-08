# 攻击基准库整理方法与说明

## 1. 目标

按 PDF 中“子库三：最佳攻击记录基准库”的字段要求，整理：

- 算法及参数版本；
- 攻击类型（差分、线性、不可能差分、积分、回旋镖、MitM、Biclique、立方、碰撞、原像等）；
- 攻击模型（single-key / related-key / related-tweakey / weak-key / public-message / quantum）；
- 区分器轮数；
- 攻破轮数 / 总轮数；
- Time / Data / Memory（统一 `2^x`）；
- 出处（论文、ePrint、DOI、年份）；
- 是否核验。

## 2. 数据来源

| 来源 | 用途 | 备注 |
| --- | --- | --- |
| CryptArena 公开 API | 结构化攻击记录、论文链接、复杂度字段 | 二级索引，需按原文复核 |
| Wikipedia “Cipher security summary” / 各算法页 | AES、SIMON、SPECK 等最佳攻击表 | 用于补足 CryptArena 缺失的经典结果 |
| ePrint / DOI / 会议论文 | 原文核对 | 每条记录保留 `source_slug` |
| 人工整理 | PRESENT 差分/积分/统计饱和、Trivium 2025、SIMON 线性壳表等 | 见 `scripts/build_benchmarks.py` 的 `MANUAL` |

原始 JSON 存档：`data/external/cryptarena/`。

## 3. 生成流程

```powershell
# 1) 从 CryptArena 拉取原始 JSON
python scripts/fetch_cryptarena.py

# 2) 生成 curated YAML、文献来源、汇总报告
python scripts/build_benchmarks.py

# 3) 导入 SQLite
symagent ingest

# 4) 导出 CSV（Excel/论文表格）
symagent export --out data\exports\benchmarks.csv

# 5) 启动面板
symagent web
```

产物：

- `kb/benchmarks/collected.yaml`：结构化攻击记录（128 条）；
- `kb/literature/attack-sources.yaml`：攻击论文来源（100 条）；
- `docs/benchmark-report.md`：按算法汇总的 Markdown 报告；
- `docs/verification-log.md`：重点记录逐条核验日志；
- `data/benchmarks_curated.json`：便于二次处理的 JSON。

## 4. `verified` 的含义

本项目把 `verified` 定义为：

> **出处与指标已记录并交叉核对**，不等于平台已复现该攻击。

- `verified=true`：记录来自 `claim_kind=record` 且有明确 paper/ePrint/DOI 链接，或人工核对过原论文摘要；
- `verified=false`：索引估计、自动抽取、复杂度缺失、或模型/参数不明确；
- 论文中引用时，`verified=false` 只能作为“待核线索”，不能作为结论依据。

后续如果平台真正复现某个攻击，应新增 `reproduced` 字段（未来迁移），不要直接把 `verified` 当成“复现成功”。

## 5. 字段口径

- `rounds_broken`：密钥恢复/碰撞/原像实际攻破的轮数或步数；
- `distinguisher_rounds`：区分器轮数，不能与 `rounds_broken` 混用；
- `time_log2` / `data_log2` / `memory_log2`：以 2 为底的对数，缺失为 `null`；
- `model`：攻击模型，不是“攻击类型”；
- `attack_type`：方法大类（differential、linear、integral、cube、collision 等）；
- `notes`：保留原始标题、family、claim_kind、出处与整理备注。

## 6. 已知问题

1. CryptArena 的部分记录使用 `0` 表示“未给出复杂度”，脚本已统一转为 `null`；
2. 自动抽取可能把“1/31 轮”这类占位记录写成攻击，脚本已过滤 `rounds<=1` 且总轮数>1 的记录；
3. 部分论文只给区分器轮数或只给密钥恢复轮数，字段会留空而不是猜测；
4. 相关密钥/相关 tweakey 的模型由脚本根据 `family` 与 `setting` 推断，仍需人工复核；
5. 2025–2026 的记录（如 PRESENT 差分-线性、SM3 23 步碰撞、SHA-256 38/39 步碰撞）更新很快，投稿前需再次检索；
6. ZUC-128 目前没有公开的实用约减轮密钥恢复记录，表中只有一条“无记录”说明；
7. 侧信道/故障攻击暂不作为主表内容，避免与数学攻击的复杂度口径混在一起。

## 7. 下一步补录清单

- PRESENT：回旋镖/不可能差分、更多积分与差分-线性结果；
- SPECK/SIMON：小参数版本的线性/积分/旋转异或结果；
- SM4：积分、中间相遇、相关密钥；
- GIFT/SKINNY：更多单密钥与相关 tweakey 结果；
- Trivium/Grain/ZUC：区分器轮数与密钥恢复轮数的分列；
- Hash：第二原像、自由起始/半自由起始碰撞的完整表；
- 所有 `verified=false` 条目：逐条回原文补页码/表格/DOI。
