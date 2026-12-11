# 知识库更新：手动加论文与自动采集

> 目标：不依赖某一个人机验证页面，也能持续补充文献；你自己随时可以加论文。

## 1. 在 Web 面板里加论文

启动：

```powershell
cd D:\毕设相关\symagent
.\scripts\dev.ps1 web
```

打开 <http://127.0.0.1:8000/literature>，点击 **添加论文**，填写标题、作者、年份、URL、类别、标签和笔记，保存后立即写入 `kb/literature/user.yaml` 并导入 SQLite。

也可以在文献库页面直接点 **自动更新 inbox**，选择：

- `ePrint + GitHub`
- 仅 ePrint
- 仅 GitHub

自动更新结果进入：

```text
kb/literature/inbox.yaml    # ePrint 草稿
kb/literature/github.yaml   # GitHub 仓库候选
```

这两类都是 `status: draft`，不会被当成已核验结论。

## 2. 命令行加论文

```powershell
.\scripts\dev.ps1 paper-add `
  --title "论文标题" `
  --authors "作者" `
  --year 2026 `
  --venue "ePrint 2026/1234" `
  --url "https://eprint.iacr.org/2026/1234" `
  --category "1.1" `
  --subcategory "A" `
  --tags "differential,PRESENT,SAT" `
  --notes "待核验：区分器轮数与复杂度" `
  --ingest
```

- 写入 `kb/literature/user.yaml`；
- 自动去重：标题、URL、slug 任一重复都会拒绝；
- 默认 `status: user`，不会自动变成 `verified`；
- `--ingest` 会立即更新数据库。

## 3. 自动更新文献

默认使用 `all`：

```text
ePrint + OpenAlex + Crossref + arXiv + GitHub
```

```powershell
# 默认关键词 + 全部官方源
.\scripts\dev.ps1 update --limit 10 --ingest

# 指定关键词，可重复
.\scripts\dev.ps1 update --query "PRESENT linear" --query "SM4 cryptanalysis" --limit 10 --ingest

# 只保留标题/摘要含 PRESENT 的结果
# 大写缩写（PRESENT/SM4）按大小写精确匹配，避免匹配到英文动词 "present"
.\scripts\dev.ps1 update --query "differential cryptanalysis" --require PRESENT --limit 10 --ingest

# 只看会新增什么，不写 YAML、不导入
.\scripts\dev.ps1 update --source all --query "GIFT differential cryptanalysis" --dry-run

# 只用不需要验证的官方元数据 API
.\scripts\dev.ps1 update --source openalex,crossref,arxiv --query "PRESENT differential" --limit 10 --ingest

# 只查 GitHub 项目（代码/工具，不是论文替代品）
.\scripts\dev.ps1 update --source github --query "automatic cryptanalysis" --limit 10 --ingest

# 兼容旧行为：只查 ePrint + GitHub
.\scripts\dev.ps1 update --source both --limit 10 --ingest
```

对应脚本：

```powershell
.\scripts\update_kb.ps1
.\scripts\update_kb.ps1 -Query "PRESENT linear" -Limit 10 -Source all
.\scripts\update_kb.ps1 -Source openalex,crossref,arxiv
.\scripts\update_kb.ps1 -Source github
.\scripts\update_kb.ps1 -Query "differential cryptanalysis" -Require PRESENT
.\scripts\update_kb.ps1 -Query "GIFT differential cryptanalysis" -DryRun
```

### 官方源说明

| 源 | 认证 | 用途 |
| --- | --- | --- |
| ePrint | 无，但可能触发人机验证 | 密码学预印本 |
| OpenAlex | 无，建议带 `mailto` | 跨出版商元数据、摘要、引用数 |
| Crossref | 无，建议带 `mailto` | DOI 元数据 |
| arXiv | 无 | 预印本 |
| GitHub | 可选 `GITHUB_TOKEN` | 代码/工具/项目候选 |

OpenAlex/Crossref/arXiv/DBLP 的结果还会经过一个轻量“密码学领域”过滤，避免把 `presented differential quadrature` 这种非密码论文写进 inbox。

`OPENALEX_MAILTO` / `CROSSREF_MAILTO` 可以设置成你的邮箱，进入 polite pool：

```powershell
$env:OPENALEX_MAILTO = "you@example.com"
$env:CROSSREF_MAILTO = "you@example.com"
```

> DBLP 当前会返回 “Making sure you're not a bot!” 页面。我不会接入绕过人机验证的工具；因此 DBLP 不进入默认源。需要 DBLP 数据时，建议手动导出 BibTeX 或用有正式 API 的镜像。

### GitHub 搜索

GitHub API 未认证时约 10 次/分钟；设置 `GITHUB_TOKEN` 可提高限额：

```powershell
$env:GITHUB_TOKEN = "ghp_..."
.\scripts\dev.ps1 update --source github --query "cryptanalysis SAT" --limit 10 --ingest
```

GitHub 结果会记录 stars、更新时间、许可证和 topics，方便判断是否值得接入。低星/无许可证仓库也会作为 draft 进入 `github.yaml`，需要人工筛选；当前保留的示例包括 `kste/cryptosmt`、`cryptolu/sparkle`、`hadipourh/zeroplus`，以及 PRESENT/GIFT 的 SAT/神经差分分析仓库。

## 4. 定时自动更新

当前环境已创建一个 OpenCode 定时任务：

- 名称：`SymAgent 文献周更`
- 时间：每周一 09:00（Asia/Shanghai）
- 动作：`update_kb.ps1 -Query "symmetric cryptanalysis" -Limit 5 -Source all`
- automation id：`aut_255ca00d9001F95yxtFLUxLSKB`（可在 OpenCode 自动化列表中暂停/删除）

Windows 任务计划程序也可以每天跑一次：

```powershell
schtasks /Create /SC DAILY /TN "SymAgent-KB-Update" /TR "powershell -NoProfile -ExecutionPolicy Bypass -File D:\毕设相关\symagent\scripts\update_kb.ps1" /ST 09:00
```

注意：

- 自动采集只写 `draft`，不要直接当论文结论；
- 每天入库前建议看一遍 `inbox.yaml` / `github.yaml`；
- 真正的“核验”仍需要人工看原文或至少核对摘要/表格。

## 5. 审核草稿：从 inbox 提升到正式分类

```powershell
# 先看有哪些 draft
.\scripts\dev.ps1 inbox

# 提升一篇，保留 slug 和书目字段，移入 user.yaml
.\scripts\dev.ps1 paper-promote --slug eprint-2026-1234 --category "1.1" --subcategory "A" --status indexed --ingest
```

`paper-promote` 会把条目从 `inbox.yaml` / `github.yaml` 移到 `user.yaml`，并更新分类与状态；如果条目已经在 `user.yaml`，则原地更新。

删掉误采集的条目：

```powershell
.\scripts\dev.ps1 paper-remove --slug arxiv-2402-15779 --ingest
```

它会同时删除 YAML 条目与 SQLite 中的记录，避免 `ingest` 后残留。

如果手工编辑了 YAML（比如删掉一条），可以同步清理数据库：

```powershell
.\scripts\dev.ps1 ingest --prune
```

`--prune` 会删除“YAML 中已不存在”的论文，但会跳过仍被攻击记录 `source_slug` 引用的条目。

## 6. 去重与排序

- 去重范围：`kb/literature/` 下所有 `*.yaml` 的 `slug`、`url`、规范化标题；
- 新条目不会覆盖旧条目；
- 想人工分类时，把 `inbox.yaml` 里的条目移到 `curated-2026.yaml` 或 `index.yaml`，改 `category/subcategory/status`，再 `symagent ingest`。

## 7. 与“人机验证”的关系

自动更新按以下顺序工作：

1. 先尝试 ePrint 搜索；
2. 如果 ePrint 返回验证页、限流或 HTML 结构变化，记录错误并继续；
3. `--source both` 时仍然会跑 GitHub 搜索；
4. GitHub 结果作为“项目/工具候选”，不是论文替代品，但能帮你找到代码、测试向量、论文链接和作者主页。

这也是 `docs/related-platforms.md` 里“用 GitHub 项目辅助找资料”的落地方式。

## 8. 历史文献回填（2023–2025）

新增手工整理文件：

```text
kb/literature/curated-2023-2025.yaml
```

覆盖 2023–2025 的方法/论文，包括：

- PRESENT 线性密钥恢复（2024）
- CHAM 线性 hull（2024）
- PRINCE/QARMA/MANTIS 自动差分搜索（2024）
- SIMON/Simeck 差分-线性自动搜索（2024）
- GIFT 差分-线性/故障分析（2024–2025）
- DES 机器学习辅助线性分析（2025）
- TS-Hash / IoT Hash / MDS 扩散层（2024–2025）
- WARP 线性 SAT / GIFT related-key rectangle（2023）

这些条目默认 `status: indexed`，作者/实验参数写“see DOI”的条目需后续补全；不能因为收录就当作已核验结论。

同时补充代码/工具模板：

```text
CASCADA
Open-CP / OCP
AI Scientist v2
PaperBench
```

当前文献库从 190 增至 206 条，代码/工具模板从 26 增至 30 条。

## 9. 历史回填（2024 起）与覆盖报告

```powershell
symagent literature-backfill --start-year 2024 --end-year 2026 --prune --ingest
symagent coverage --out docs/kb-coverage.md
```

`literature-backfill` 的默认源是：

```text
eprint, openalex, crossref, arxiv, dblp
```

- 结果进入 `kb/literature/inbox.yaml`，默认 `status: draft`，不会自动标记为已核验。
- 与 `user.yaml` / curated / index 已有条目重复的草稿，可用 `--prune` 清理。
- DBLP 当前返回反爬页面，报告会记录错误；不会绕过人机验证。
- `--source` 可以只跑部分源，例如 `--source eprint,arxiv`。
- `--dry-run` 只统计新增/清理数量，不写文件。

`coverage` 统计年度、类别和子类分布，并报告“有历史条目、窗口内为 0”的近年缺口。当前 2024–2026 覆盖：

```text
窗口内 114 / 全部 257 条
2024: 31（基准 8）
2025: 28（基准 7）
2026: 55（基准 8）
近年缺口子类：0
```

新增的 curated 文件：

```text
kb/literature/curated-2023-2025.yaml
kb/literature/curated-2024-2026-methods.yaml
```

重点补录方向：

- PRESENT 线性密钥恢复（2024）
- CHAM 线性 hull（2024）
- 条件线性 / AES-like（2026）
- SIMON / Piccolo differential MITM（2025）
- PRINCEv2 biclique（2026）
- MD5 31-step 原像（2026）
- AES-256 free-start collision / Super-Sbox（2026）
- CNF/SMT 编码对比（2026）
- MechCrypto / verifiable LLM-guided analysis（2026）

### 9.1 重复文献别名

同一篇论文可能同时出现在 seed、benchmark-source 和 ePrint 索引中。不要直接删 YAML
条目（会丢 provenance），而是在：

```text
kb/literature/aliases.yaml
```

登记：

```yaml
aliases:
  duplicate-slug: canonical-slug
```

`ingest` 会：

- 跳过 alias 条目，只保留 canonical 论文；
- 用 alias 中缺失的 URL/abstract/notes 补全 canonical；
- 把 `attacks.source_slug` 自动重映射到 canonical；
- `ingest --prune` 删除旧的重复数据库行。

当前配置了 5 个别名，论文数从 235 降到 230，标题/URL 重复组均为 0。

### 9.2 元数据补全（Crossref）

```powershell
symagent paper-enrich --limit 20
symagent paper-enrich --limit 20 --apply --ingest
```

- 默认 dry-run，不写文件；
- 只处理缺 URL 或缺摘要的非 draft 论文；
- 用 Crossref 按标题检索，要求 normalized title 精确相等；
- 结果写入 `kb/literature/enrichment.yaml` 的 `overrides:`，不重写原始文献 YAML；
- `ingest` 只在原条目字段为空时应用 override，不覆盖已有 URL/摘要；
- 不把自动补全的摘要当作“已读全文”或“已核验结论”。
