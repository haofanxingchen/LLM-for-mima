# 可改装的 GitHub 开源项目与接入建议

平台不需要把所有东西都自己写。下面这些项目可以“拿来改装”，分别补文献检索、SQL 探索、参考管理和求解器后端。

## 1. 文献检索 / 论文库

### 1.1 arxiv-mcp-server

- 仓库：<https://github.com/blazickjp/arxiv-mcp-server>
- 用途：本地 arXiv 搜索、读取 LaTeX 分节、生成 BibTeX、主题订阅。
- 接入方式：
  1. 按仓库 README 安装（通常是 Python + `uv`/`pip`）；
  2. 在 OpenCode/Codex 的 MCP 配置里注册；
  3. 让智能体检索后把结果整理成 `kb/literature/inbox.yaml` 草稿，再由人工分类。
- 与 SymAgent 的关系：补“发现新论文”这一环；平台负责结构化入库、核验和攻击记录。

### 1.2 paper-search-mcp

- 仓库：<https://github.com/openags/paper-search-mcp>
- 用途：多源论文搜索与下载（arXiv 等）。
- 适合：批量补 PDF、补 DOI/BibTeX；注意下载权限与版权。

### 1.3 Zotero MCP / ZotSeek

- `zotero-mcp`：<https://github.com/kujenga/zotero-mcp>
- `ZotSeek`：<https://github.com/introfini/ZotSeek>
- 用途：把团队 Zotero 库暴露给 LLM；ZotSeek 是本地语义检索，能按含义找论文并跳到 PDF 页。
- 建议：如果组里已有 Zotero 库，优先接 Zotero MCP；没有的话先用 `kb/literature/` + ePrint 脚本。

### 1.4 本平台自带的 ePrint 检索脚本

```powershell
python scripts\search_eprint.py "PRESENT differential-linear" --limit 5
python scripts\search_eprint.py "SM4 linear" --limit 10 --append-draft kb\literature\inbox.yaml
symagent ingest
```

它不依赖第三方服务，直接抓 ePrint 搜索页，生成 `status: draft` 的 YAML，供人工分类。

### 1.5 官方元数据 API（推荐，不触发人机验证）

平台现在直接支持：

| 源 | 端点 | 说明 |
| --- | --- | --- |
| OpenAlex | `https://api.openalex.org/works` | 跨出版商元数据、摘要、引用数 |
| Crossref | `https://api.crossref.org/works` | DOI 元数据 |
| arXiv | `https://export.arxiv.org/api/query` | 预印本 Atom API |
| GitHub | `https://api.github.com/search/repositories` | 代码/工具候选，可配 `GITHUB_TOKEN` |

```powershell
.\scripts\dev.ps1 update --source openalex,crossref,arxiv --query "PRESENT differential" --limit 10 --ingest
```

> 不接入“绕过 DBLP/ePrint 人机验证”的爬虫。DBLP 当前返回 anti-bot 页面，因此不进入默认源；需要 DBLP 数据时手动导出 BibTeX。详见 `docs/kb-update.md`。

## 2. SQLite / 知识库探索

### 2.1 Datasette

- 仓库：<https://github.com/simonw/datasette>
- 用途：把 `data/symagent.sqlite3` 直接发布成可浏览的 Web UI + JSON API，支持 facets、过滤、CSV 导出。
- 已接入：

```powershell
symagent datasette --port 8001
# 打开 http://127.0.0.1:8001
```

- 元数据配置：`configs/datasette-metadata.json`（表说明、facets、默认页大小）。
- 与现有 Flask 面板互补：Flask 负责“面向任务”的页面；Datasette 负责“随意 SQL 探索/导数据”。
- 我们的 `search_docs` 是 FTS5 虚表，Datasette 也能直接查询。

### 2.2 sqlite-utils

- 仓库：<https://github.com/simonw/sqlite-utils>
- 用途：命令行导入/导出 CSV/JSON、建表、查询。
- 示例：

```powershell
sqlite-utils data\symagent.sqlite3 "select cipher_slug, attack_type, rounds_broken from attacks where verified=1" --csv
```

## 3. 求解器 / 密码分析后端

### 3.1 CLAASP

- 仓库：<https://github.com/Crypto-TII/claasp>
- 用途：从算法描述自动生成 MILP/SAT/SMT/CP 模型。
- 改装点：把 `analysis/registry.py` 的 `run_search` 增加一个 `engine="claasp"` 适配器；平台仍负责实验记录与复核。
- 注意：CLAASP 依赖 SageMath，安装较重；建议单独环境，不要塞进主 venv。

### 3.2 CryptoSMT

- 仓库：<https://github.com/kste/cryptosmt>
- 用途：SAT/SMT 差分/线性/原像搜索。
- 改装点：把 CryptoSMT 的求解脚本作为外部进程调用，结果 JSON 化后写入 `runs/results`。

### 3.3 SAND-Trail-Search

- 仓库：<https://github.com/sand-bar/SAND-Trail-Search>
- 用途：轨迹搜索框架；可作为差分/线性轨迹搜索的候选后端。

### 3.4 YAARX / Grain of Salt

- YAARX：ARX 模加差分分析；
- Grain of Salt：流密码 SAT 建模；
- 两者已在 `kb/code/templates.yaml` 中登记，适合做 SPECK/Trivium 的扩展。

## 4. 推荐接入顺序

| 优先级 | 项目 | 理由 |
|---:|---|---|
| 1 | Datasette | 零改造，立刻获得 SQL 探索/CSV/facets |
| 2 | `scripts/search_eprint.py` | 已内置，补文献最快 |
| 3 | Zotero MCP / ZotSeek | 组里有 Zotero 时收益最大 |
| 4 | CLAASP | 补 MILP/SAT/CP 模型生成，但依赖重 |
| 5 | arxiv-mcp-server / paper-search-mcp | 补 arXiv 发现与 PDF |

## 5. 改装原则

1. **外部工具只做“计算/检索”**，结果必须回到平台的 `runs/results/events`；
2. **不要直接信任外部工具的结论**，平台仍做 DDT/LAT/测试向量复核；
3. **许可证**：CLAASP 是 GPLv3，CryptoSMT 等也要逐一确认；平台代码保持独立进程调用，避免许可证传染；
4. **环境隔离**：SageMath/CLAASP、Datasette 建议独立 venv 或 Docker；
5. **可复现**：记录外部工具的 commit、版本、命令、随机种子和输出文件。
