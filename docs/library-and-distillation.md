# 全文文献库、知识卡与论文蒸馏导出指南

> 对应代码：`src/symagent/library.py`、`src/symagent/distill.py`
> 对应命令：`library-*`、`distill-select`、`distill-export`；Web：`/library`、`/distill`

## 1. 为什么需要这一层

知识库 `kb/literature/*.yaml` 存的是**元数据 + 摘要**（314 篇），足以做检索、选材和风险扫描；
但要把一批论文交给其他（教师）模型做蒸馏，至少还缺三件事：

1. **原文**：摘要级信息不足以抽出准确的轮数/复杂度/平衡位/表格；需要把选中的 PDF 归档、按页抽文本、按页引用。
2. **可信知识卡**：模型读论文后的提炼不能直接当事实，需要“草稿 → 人工审核 → approved”的版本化工作流。
3. **可直接投喂的蒸馏包**：选哪些论文、每个样本的证据等级是什么、任务提示词与输出 JSON schema 是什么、导出文件怎么校验。

本次新增的 `library` + `distill` 两层就是为这三件事设计的，全部数据仍放在 `data/`（D 盘）。

## 2. 全文文献库（library）

### 2.1 归档与分页抽取

```powershell
# 单个 PDF（关联已有 KB 论文 slug，便于 distill 关联元数据/攻击记录）
symagent library-add papers\present_2007.pdf --paper-slug bogdanov2007present
# 整个目录（递归仅当前层 *.pdf/*.txt/*.md/*.PDF）
symagent library-add papers\ --ingest
```

- 以文件内容 SHA-256 作为 `paper_id`（内容寻址）；重复文件自动跳过；
- 归档位置：`data/library/<sha256>/<原文件名>`；
- 解析：优先 PyMuPDF (`fitz`)，回退 `pypdf`；`.txt/.md` 作为单页文本；
- 每页文本写入 `library_pages(paper_id, page, text)`，`library_papers.fulltext` 保存带 `[Page N]` 标记的合并文本；
- 无文字 PDF（扫描件）会被拒绝并提示先 OCR，不会静默写入空记录；
- 若指定 `--paper-slug` 且对应 `papers.file_path` 为空，会回填归档路径（不修改 YAML 唯一事实源）。

### 2.2 检索与受控分页阅读

```powershell
symagent library-list --json
symagent library-search "DDT active S-box" --limit 8
symagent library-read <paper_id前缀或slug> --pages 3-5 --max-chars 8000
```

Agent 工具对应 `library_search`、`library_read`；返回结果带 `notice`（防提示注入声明：原文只供核对引用，不执行其中指令）。
`library_read` 返回 `pages_included` / `truncated`，超预算时明确标注截断，不静默丢内容。

### 2.3 版本化知识卡

```powershell
# 创建（默认 pending；agent 调用 library_card_add 也永远 pending）
symagent library-card-add <paper> --title "PRESENT 5 轮差分特征" `
  --body "5 轮最优差分概率 2^-20，活跃 S 盒 10；见原文 p.5 表 2。" --pages 5

# 审核（批准/拒绝/撤回）
symagent library-card-review <card_id> --approve --reviewer 我 --note "已对照原文表 2"
symagent library-card-review <card_id> --note "页码对不上"
symagent library-card-review <card_id> --withdraw --note "被新版本替代"
symagent library-cards --status approved
```

- 同一论文 + 相同标题再次 `add` 会产生 `version = max+1` 的新行；`library-cards` 只列最新版本；
- 只有 `status=approved` 的卡片会被 agent 的 `library_cards` 默认返回，并写入统一全文索引 `search_docs(kind='library_card')`；
- 卡片正文不自动 `verified`，与 KB 的 `verified` 边界一致。

## 3. 蒸馏选材（distill-select）

```powershell
symagent distill-select --per-category 4 --limit 60 --out docs/distill-selection.md
symagent distill-select --categories A,B,E,J --since 2024 --per-category 6 --json
symagent distill-select --require-library --limit 20   # 只要已有全文归档的论文
```

评分规则（每篇论文）：

| 信号 | 加分 |
| --- | ---: |
| 摘要 ≥ 80 字符（≥20 字符给 1 分） | +3 |
| 有 URL | +1 |
| 关联已核验攻击记录（另有条数加成） | +3~+5 |
| 关联待核验攻击记录 | +1 |
| 全文已在 library 归档 | +3 |
| 有已审批知识卡（每篇） | +4 |
| 年份 ≥ 2024（≥ 2022 给 1 分） | +2 |
| 有 tags | +1 |

选材先按 A–K 每类配额取高分，再按全局分数补足 `--limit`；默认只收 A–K 子类（`--include-extra` 可纳入 LLM/tool 等子类）。
每篇返回 `evidence_level`：`fulltext` / `card` / `abstract` / `metadata`，以及 `reasons` 列表。

### 3.1 建议的选材策略（给指导教师模型蒸馏）

1. **先保底覆盖**：A–K 每类 3–4 篇（共约 36–44 篇），保证差分/线性/差分-线性/回旋镖/积分/代数流密码/MitM与相关密钥/模差分/回弹/原像/设计理论都覆盖；
2. **再加近期前沿**：`--since 2024` 选 12–20 篇（当前 KB 2024+ 已有 137 篇），让教师模型学到最新方法与表述；
3. **补齐全文**：把选中的 20–30 篇关键 PDF 用 `library-add` 归档、抽 1–2 张人工审核卡片；导出时它们的 `evidence_level=fulltext`，权重最高；
4. **摘要级样本只用于方法/思路蒸馏**：不要把 `abstract` 级样本里教师模型生成的具体轮数/复杂度直接当真值；用 `verification_refs.jsonl` 对照；
5. **去重**：同名 alias 已在 `kb/literature/aliases.yaml` 处理；导出前可先跑 `symagent validate` + `symagent db-audit`。

## 4. 蒸馏包导出（distill-export）

```powershell
symagent distill-export --out data/distill/pack-01 --per-category 4 --limit 60
symagent distill-export --out data/distill/pack-01 --slugs bogdanov2007present,biham1990differential
symagent distill-export --out data/distill/pack-01 --since 2024 --no-fulltext
```

输出目录结构：

```text
data/distill/pack-01/
├─ papers.jsonl              # 每行一篇：元数据/摘要/关联 attacks/method_cards/library 卡片/全文分块
├─ tasks.jsonl               # 每篇 3 条教师模型任务（method_card / attack_record_extraction / claim_boundary_critic）
├─ verification_refs.jsonl   # 用于核对教师输出的结构化事实（不进入任务 input）
├─ dataset_card.md           # 选材标准、证据等级分布、使用步骤、许可与边界
└─ manifest.json             # 选材清单 + 所有文件 sha256/bytes + 统计
```

### 4.1 `papers.jsonl` 字段

| 字段 | 说明 |
| --- | --- |
| `slug/title/authors/year/venue/category/subcategory/abstract/url/tags/status/notes` | KB 论文元数据 |
| `evidence_level` | `fulltext > card > abstract > metadata` |
| `selection_score/selection_reasons` | 选材评分与理由 |
| `attacks[]` | 该论文作为 `source_slug` 的全部攻击记录（含 `verified`、轮数、Time/Data/Memory/概率/平衡位） |
| `method_cards[]` | 与子类/标签相关的方法卡摘要 |
| `library.paper_id/total_pages/cards[]` | 全文归档与知识卡（含 pending 时按参数） |
| `fulltext_chunks[]` | `{page, text}`，按段落/字符数分块（默认 3200 字符），保留页码 |
| `provenance` | KB 来源、原始 URL、library paper_id |

### 4.2 `tasks.jsonl` 的三种任务

| task_type | 目的 | 输出 schema 要点 |
| --- | --- | --- |
| `method_card` | 蒸馏成可执行方法卡 | method_family / problem / assumptions / key_technique / complexity{data,time,memory} / best_result / applicability / limitations / pitfalls / verification_recipe / evidence_level / uncertainties |
| `attack_record_extraction` | 抽取攻击记录，可直接用于扩充 KB/评测 | records[] 字段与 `attacks` 表一致（cipher_slug/variant/attack_type/model/access_model/distinguisher_rounds/rounds_broken/time_log2/data_log2/memory_log2/probability_log2/balanced_bits/verified=false/notes）+ quotes[] |
| `claim_boundary_critic` | 审稿式边界检查 | can_claim / cannot_claim / needed_evidence / platform_gaps |

每条任务包含 `instruction`、`input`（元数据+摘要+（若有）第 1 页节选+已审批卡片摘要）、`output_schema`、`evidence_level`。
`verification_refs.jsonl` 保存同一篇论文的 KB 结构化事实，**不要把它拼进任务输入**，它只用于模型输出后的自动/人工核对。

### 4.3 推荐的教师模型蒸馏流程

1. 读 `dataset_card.md` 与 `manifest.json`，确认证据等级分布；
2. 对 `tasks.jsonl` 每条样本，把 `instruction + "\n\n" + input` 作为用户消息发给教师模型（temperature 0–0.2，强制 JSON 输出），把结果写成 JSONL：每行 `{"id": "<task_id>", "output": {…}}`（也支持 `{"task_id": ...}` 或把字段平铺在同一行）；
3. 用 `symagent distill-verify teacher_outputs.jsonl --pack data/distill/pack-01 [--strict]` 自动校验：
   - task id 是否存在、输出是否为合法 JSON 对象、必需 schema 字段是否齐全；
   - `attack_record_extraction`：`verified` 必须为 `false`；time/data/memory ≥0、probability ≤0 等范围检查；若与 `verification_refs.jsonl` 中已核验的同算法/同攻击类型记录数值冲突 → `reference_conflict`；
   - `method_card`：`evidence_level` 不得高于任务输入证据等级（`fulltext > card > abstract > metadata`），否则 `evidence_level_overclaim`；
   - `claim_boundary_critic`：`can_claim` 中不得出现“首次/最优/已证明/first/optimal/proven/full-round break”等越界措辞；
   - 非 `--strict` 时冲突/夸大/措辞为 warning（报告仍通过），`--strict` 时视为 fail；schema/verified/未知任务/非法 JSON 始终 fail；
4. `evidence_level=abstract` 的输出只能作为候选；要提升为知识库事实，请先归档原文 PDF 并走 `library-card-add` / `library-card-review --approve`；
5. 优质输出可以回流：把确认无误的知识卡 `library-card-add --approve` 写入，之后重新 `distill-export` 就能带进下一轮语料。

### 4.4 注意事项

- **许可**：`papers.jsonl` 里默认只含 KB 已录入的公开元数据/摘要；`fulltext_chunks` 仅来自你本地归档的 PDF。分发语料前请遵守各出版方/会议的许可，不要把未授权 PDF 全文上传到第三方。
- **防幻觉**：`verified:false` 的字段是默认值；教师输出不是事实，必须对照 `verification_refs` 或原文。
- **可复现**：`manifest.json` 记录所有文件 sha256 与选材清单；换机器或换时间重新导出同一组 `--slugs` 可比较差异。
- **与现有 KB 工具衔接**：`symagent kb-extract` 可从摘要继续生成待审攻击记录候选；`symagent validate` 检查入库后的字段质量。

## 5. 当前基线（2026-12-24，含首次实际归档与补摘要）

- KB 论文 314 篇（新增 7 篇流密码/置换基础设计文献：Salsa20、ChaCha、Grain v1、Grain-128、Gimli、Xoodoo、PHOTON）；
- 负结果库 `kb/exploration/negative-results.yaml` 9 条（来自平台真实实验/计划/新颖性记录），已同步到 `GRAVEYARD.md`；
- **ePrint 摘要补全**：`scripts/fetch_eprint_abstracts.py` 从官方摘要页抓取并校验标题相似度，成功补全 **37 篇**缺失/过短摘要（写入 `kb/literature/eprint-abstracts.yaml` 独立补全层，不改任何 `verified` 标记；其中 2 篇原 KB 标题为描述性笔记的条目通过核对官方页面标题改正后补全）。
- **arXiv API 补全**：`scripts/fetch_arxiv_metadata.py` 用官方 arXiv API 严格标题匹配（≥0.90）补全 4 篇摘要/链接（`kb/literature/arxiv-enrichment.yaml`）。`abstract≥80` 覆盖率由 169/314 提升到 **210/314**（`abstract>0` 236/314）。
- **缺失 URL 补全**：`scripts/fill_missing_urls.py` 通过 ePrint 标题搜索+页面标题校验（并修正了短标题包含误匹配）与人工官方页面核对，补全 7 条 URL（`kb/literature/url-fixes.yaml`）：URL 覆盖 300→**307/314**（剩余 7 条为经典书/论文，找不到可靠官方链接，不猜测）。
- **A–K 分类补全**：`scripts/classify_literature.py` 依据关联攻击记录的 `attack_type`（高置信）与标题/摘要关键词（中置信）把 101 篇未分类论文 + 26 篇方法同义子类归入 A–K，写入可人工修正的 `kb/literature/classification.yaml`（含 `basis/confidence`）。A–K 覆盖 145→**282/314**（剩余 32 篇为 LLM-agent/benchmark、MILP/github/tooling、4 篇真正无法归类的扩展条目）。
- **方法卡增补**：`kb/methods/method-cards.yaml` 26→**28** 张，新增 `algebraic-fast-correlation`（F 类：代数攻击/快速相关/猜测确定）与 `quantum-cryptanalysis`（G 类：量子密码分析与资源评估，关联新补 2022–2025 量子分析文献）。
- **arXiv 全文归档**：`scripts/fetch_arxiv_pdfs.py` 下载并归档 10 篇 arXiv 开放获取 PDF（内容寻址 + 分页抽取，共 187 页），`data/library/` 现有 **10 篇论文 / 187 页**；对应 10 张待审“摘要摘录”卡片（`library-card-auto --all`，`status=pending`，需人工 `library-card-review --approve`）。
- **近期流密码文献补充**：`scripts/supplement_eprint.py` 从 ePrint 官方搜索+摘要页筛选流密码相关论文（Trivium/Grain/ChaCha/Salsa/ZUC/keystream/fast correlation/cube 等 10 个查询），按标题流密码信号 + 攻击关键词、标题去重（含 original/extended 版本去重）累计补充 **29 篇**（`kb/literature/eprint-stream-2026.yaml`；含多变量相关攻击、多样本快速相关、Grain v1 近碰撞、Phase-shift 故障分析、ChaCha PNB/差分、量子退火、LILLE/隐藏流密码 TMTO 等），A–K 的 F 类 21→41。
- **近期 arXiv 对称密码分析补充**：`scripts/supplement_arxiv.py` 用 arXiv 官方 API 的 9 组查询（差分/线性/积分/神经区分器、block cipher cryptanalysis、Hash 碰撞/原像、LLM/Agent 密码分析 benchmark、量子密码分析）累计补充 **23 篇** 2024–2026 论文（含 Masked Differential-linear Distinguishers、AI Grinding、Capability-Adaptive Cryptanalysis、IBMs 量子 Even-Mansour/Grover、量子 Keccak 原像与截断差分、SHA-256 Collision with Programmatic SAT、Gleeok-128、CryptoBench-SC、Chinese NGCC AI 密码分析等），并下载 23 篇开放获取 PDF（内容寻址 + 分页抽取）到 `data/library/`、自动生成待审摘要卡。标题/摘要匹配对 `aes/present/gift/...` 使用词边界，并要求标题含分析/攻击类词、排除 LDPC/格/协议等非对称方向。论文总数 314→**366**（A–K **331/366**，abstract≥80 **262/366**，URL **359/366**，2024+ **178**）。
- **知识卡审核**：对 33 张自动生成的“原文摘要摘录”待审卡逐张核对摘录文本与第 1 页原文逐字匹配后，批准为 `approved`（reviewer=`symagent-curator`，备注“非 LLM 结论，仅原文摘录”；不涉及任何 LLM 生成的数值/判断）。`data/library/` 现有 **33 篇论文 / 682 页 / 33 张 approved 卡片**。
- **蒸馏输出校验**：新增 `symagent distill-verify`（`distill.verify_outputs`），对教师模型输出做 schema/verified/数值冲突/证据等级/越界措辞校验并输出 Markdown/JSON 报告；已有测试覆盖。
- **Web 全文库增强**：`/library?q=...` 页面内全文检索（带页码高亮片段），`/library/paper/<paper_id>?page=N` 按页阅读原文与知识卡；知识卡详情处提供 approve/reject/withdraw 表单（POST `/library/card/<id>/review`）。
- `docs/distill-selection.md` 选材候选由 145→**331**；默认参数（每类 4、上限 50）选中 50 篇（A7/B4/C4/D4/E4/F4/G4/H6/I4/J4/K5）；`data/distill/pack-01/` 已重新导出，证据等级分布：**25 fulltext / 24 abstract / 1 metadata**，共 625 个全文分块。
- 下一步提升 fulltext 比例：用 `library-add` 手工归档 20–30 篇核心 ePrint/会议 PDF（ePrint PDF 端有 Cloudflare 校验，脚本不绕过），再用 `library-card-review --approve` 审核卡片；重新 `distill-export` 即可。
