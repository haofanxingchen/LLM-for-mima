# 文献自动更新（gap-driven）

> 目标：不再由用户手工想检索词、手工搬文献。平台从**当前知识库缺口**生成查询，
> 调用公开元数据 API，自动分类并写入 `kb/literature/auto.yaml`，然后刷新 SQLite。
>
> 最近一次实际运行报告：[`literature-auto-report.md`](literature-auto-report.md)；
> 当前查询计划：[`literature-auto-plan.md`](literature-auto-plan.md)。

## 1. 一条命令

```powershell
cd D:\毕设相关\symagent
chcp 65001

# 只看当前会查什么
symagent literature-auto --plan

# 完整一轮：检索 → 去重 → 启发式分类 → auto.yaml → ingest
symagent literature-auto --sources crossref,arxiv,openalex,eprint --out docs/literature-auto-report.md

# 只演练，不写 YAML / 不 ingest
symagent literature-auto --dry-run --sources openalex,crossref

# 自己指定查询，跳过缺口计划
symagent literature-auto --query "TWINE integral cryptanalysis" --query "LBlock boomerang"

# 默认只处理本轮新增草稿；加 --promote-existing 才清理旧 inbox
symagent literature-auto --promote-existing
```

## 2. 查询不是硬编码的

`gap_plan()` 从 live DB 派生四类缺口：

| 来源 | 触发条件 | 例子 |
| --- | --- | --- |
| 算法近三年覆盖 | 2024+ 匹配文献 0/1 篇 | `"Grain-128AEAD" cryptanalysis` |
| 方法族覆盖 | integral / impossible / boomerang / DL / key-recovery 等近三年 <2 篇 | `integral cryptanalysis division property 2024` |
| Hash 子类 | I/J 近三年 <1 篇 | `preimage attack hash function 2024` |
| AI/自动研究 | LLM/automated cryptanalysis 近三年 <2 篇 | `LLM automated cryptanalysis 2024` |

算法名匹配使用别名 + 词边界，不直接用 `LIKE '%aes%'`，避免把 “aesthetic” 之类误算成 AES。

## 3. 自动分类

新条目先经过 `_looks_crypto` 过滤，再按标题/摘要关键词映射到老师 A–K：

| 命中 | 分类 |
| --- | --- |
| preimage / second-preimage | `1.2-J` |
| collision / SHA / MD5 / Keccak / SM3 | `1.2-H` |
| integral / division property / cube / zero-sum | `1.1-E` |
| boomerang / rectangle / related-key | `1.1-D` |
| differential-linear | `1.1-C` |
| impossible / truncated / rotational differential | `1.1-A` |
| linear / zero-correlation / linear hull | `1.1-B` |
| MILP / SAT / SMT / algebraic / automatic search | `1.1-F` |
| MITM / biclique / subspace | `1.1-G` |
| fixed point / super-sbox | `1.2-I` |
| LLM / neural / agent | `4-K` 或 `4-F` |
| 其余对称密码 | `1.1-K` |

分类置信度按标题/摘要加权：标题命中权重 2，摘要命中权重 1；输出 `confidence_band`
（high/medium/low）和 `needs_review`。只有 `confidence >= 0.55` 且通过 crypto 过滤的草稿
才会进入 `auto.yaml`；低置信度条目继续留在 inbox，等待人工/agent 复核。

## 4. 自动更新后的状态

`kb/literature/auto.yaml` 中的条目：

```yaml
status: auto
tags: [auto, auto-classified]
notes: SymAgent auto-updated 2026-...；分类为启发式，需人工复核。
```

注意：

- `status: auto` **不是 verified**。
- 自动分类只解决“先收进来、先归类”，不替代论文精读。
- 攻击记录字段（Time/Data/Memory/verified）仍需要读原文后写入 `overrides.yaml`。

## 5. 定时运行

### Windows 计划任务

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install_literature_task.ps1
# 或指定时间
powershell -ExecutionPolicy Bypass -File scripts\install_literature_task.ps1 -Time 04:10
```

注册后每天 03:30 运行：

```text
scripts\literature_auto.ps1
  -> symagent literature-auto
     --sources crossref,arxiv,openalex,eprint
     --since <两年前>-01-01
     --out docs\literature-auto-report.md
```

查看/删除：

```powershell
Start-ScheduledTask -TaskName "SymAgent Literature Auto"
Get-ScheduledTask -TaskName "SymAgent Literature Auto"
Unregister-ScheduledTask -TaskName "SymAgent Literature Auto" -Confirm:$false
```

### 手动 worker 形式

如果不使用计划任务，也可以把它放进现有的自治循环：

```powershell
# 每一轮 loop 开始前先更新文献，再生成假设/跑 pilot
symagent loop --limit 20 --run-pilots 1 --literature

# 后台 worker 同样支持
.\scripts\autonomy_worker.ps1 -Hours 5 -IntervalMinutes 30 -Literature
```

单独运行：

```powershell
symagent literature-auto --sources crossref,arxiv,openalex --out docs\literature-auto-report.md
```

## 6. 失败与去重

- 默认源顺序：`crossref, arxiv, openalex, eprint`，把更稳定的 Crossref/arXiv 放在前面。
- 每个源独立 try/except；某个源 403/限流不会阻塞其他源，错误写入 `update.errors`。
- HTTP GET 带 3 次重试（429/5xx，指数退避），但不会绕过 Cloudflare/Anubis 等人工验证页。
- 去重键：slug、规范化 URL（http→https、去尾斜杠）、规范化标题（去标点/HTML）；已有权威条目优先。
- 默认只把**本轮新增**的高置信度草稿移入 `auto.yaml`，避免第一次运行把旧 inbox 全部改分类。
- 每轮报告写入：
  - `data/literature_auto/last.json`
  - `data/literature_auto/<timestamp>.json`
  - `docs/literature-auto-report.md`（如果传了 `--out`）
