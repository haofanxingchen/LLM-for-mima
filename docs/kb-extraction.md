# 文献结构化抽取：从摘要到可复核候选

> 代码：`src/symagent/kb_extract.py`
> 命令：`symagent kb-extract`、`symagent kb-candidates`
> 输出：`kb/benchmarks/candidates.yaml`（候选，不是事实）
> 相关论文：DKG（ePrint 2026/2838）、MechCrypto（ePrint 2026/3050）

## 1. 为什么做抽取

知识库的瓶颈不是“再加一张表”，而是把分散在论文里的攻击记录变成**结构化、可核对**的条目。当前 136 条攻击记录中，仍有不少缺概率/轮数/复杂度；人工逐篇填很慢。

抽取器只做一件事：

```text
论文标题/摘要
  → LLM 或保守正则
  → 攻击记录候选
  → schema 校验
  → candidates.yaml
  → 人工回原文核对
  → collected.yaml
  → symagent ingest
```

**候选永远不会自动进入 `attacks` 表，永远不会自动 `verified: true`。**

## 2. 候选 schema

```yaml
- id: cand-20261210225254-001
  cipher_slug: aes
  variant: null
  attack_type: linear
  model: null
  distinguisher_rounds: 4
  rounds_broken: null
  total_rounds: null
  time_log2: null
  data_log2: null
  memory_log2: null
  probability_log2: null
  quote: "Notably, it enables the construction of a linear distinguisher for 4-round AES..."
  confidence: 0.35
  verified: false
  status: pending
  source_slug: eprint-2026-1563
  year: 2026
  paper_title: "A Generalized Framework for Conditional Linear Cryptanalysis..."
  extracted_by: heuristic
  extraction_model: regex
  review_status: pending
```

字段口径与 `kb/benchmarks/collected.yaml` 一致：Time/Data/Memory/概率均用 `log2` 浮点；`distinguisher_rounds` 与 `rounds_broken` 分开。

## 3. 校验规则

`validate_record()`：

- `cipher_slug` 必须存在于 `ciphers` 表；
- `attack_type` 必须在允许枚举内；
- `distinguisher_rounds`/`rounds_broken` 至少一个；
- `rounds_broken <= total_rounds`（若 total 有值）；
- 必须有 `quote`（来自摘要的逐字片段）；
- 数值范围 0–200 轮、log2 在 [-1000, 1000]；
- `confidence` 截断到 0–1；
- 统一写 `verified: false`、`status: pending`。

不合格候选进入报告的“被拒绝的候选”，不会写文件。

## 4. 两种引擎

### 4.1 LLM 模式

`--engine llm` 或 `auto`（有 Key 时优先）：

- 输入：论文标题/年份/摘要（最多 6000 字符）+ 允许的算法列表；
- 输出：JSON `{"records": [...]}`；
- 要求每个数字有 `quote`；不确定填 null；
- 记录 token 用量到 `llm_usage`，purpose=`kb_extract`。

Prompt 见 `kb_extract.EXTRACT_PROMPT`。关键约束：

- 不得混用总轮数/区分器轮数/密钥恢复轮数；
- 不得编造 cipher/variant/年份；
- 摘要没有具体结果就返回空数组。

### 4.2 保守正则模式

`--engine heuristic`，不需要 Key：

- 只在**同一句**同时出现算法名和 `N-round` 时抽取；
- 跳过否定句（`not a 5-round attack on DES`）；
- 只填 `distinguisher_rounds`，不把区分器写成完整攻击；
- 复杂度只在 `time/data/memory/probability ... 2^x` 明确出现时填；
- 置信度固定 0.35，明确标为弱候选。

正则模式是兜底，不追求召回；它的价值是让离线环境也能走通“抽取→校验→候选→人工”的流程。

## 5. 命令

```powershell
# 单篇论文，保守正则
symagent kb-extract --paper eprint-2026-1563 --engine heuristic

# LLM 抽取，写入候选（仍然 verified=false）
symagent kb-extract --paper eprint-2026-1563 --apply

# 按关键词批量抽取
symagent kb-extract --query "SM4 differential" --limit 10 --apply

# 生成报告
symagent kb-extract --query "GIFT differential" --limit 5 --out data\reports\kb-extract-gift.md

# 查看候选
symagent kb-candidates
symagent kb-candidates --status pending --json

# 审核：promote 写入 promoted.yaml（仍 verified=false）；reject 标记拒绝
symagent kb-candidates --promote cand-20261210225254-001 --reason "摘要核对通过，待全文核验"
symagent kb-candidates --reject cand-... --reason "只是区分器，不是攻击记录"

# 去重：把已存在于 attacks 表的候选标为 duplicate，避免重复入库
symagent kb-candidates --dedupe
```

`promote` 只表示“接受为可跟踪候选”，会写入 `kb/benchmarks/promoted.yaml`，字段仍为 `verified: false`；`symagent ingest` 后会出现在 attacks 表但不会进入已核验基准比较。只有人工回原文核对后，才能把对应记录合并到 `collected.yaml` 并改 `verified: true`。

Web 页面 `/candidates` 也支持筛选、promote/reject；`/eval` 展示离线/live 评测和评分卡。

LLM 工具：`extract_kb_record`（参数 `paper`/`query`/`engine`/`apply`）。

## 6. 人工核验流程

1. `symagent kb-candidates --status pending` 找到候选；
2. 打开 `source_slug` 对应论文，核对摘要/正文中的轮数、复杂度、攻击模型；
3. 确认 `quote` 确实支持数字；
4. 把确认的记录合并到 `kb/benchmarks/collected.yaml`；
5. 只有逐项核对后才写 `verified: true`；
6. `symagent ingest`，`symagent validate`，`symagent bench` 检查。

平台不会自动“提升”候选；`candidates.yaml` 不参与 `ingest_benchmarks()`，所以不会污染攻击表。

## 7. 当前示例

已生成 10 条候选，其中 5 条已提升并核验（`promoted.yaml`），5 条被 `--dedupe` 标记为已有 attacks 记录：

| 来源 | 内容 | 引擎 | 状态 |
| --- | --- | --- | --- |
| `eprint-2026-1563` | AES-128 4 轮条件线性密钥恢复（time/data 2^115.28, mem 2^61） | heuristic→full-text | promoted / full-text verified |
| `eprint-2026-2107` | SHAKE128 6 轮碰撞（2^47.82） | llm | duplicate（attacks #25111） |
| `eprint-2026-2107` | SHA3-224/256 6 轮近碰撞 | llm | promoted / abstract-level verified |
| `eprint-2026-3041` | SHA3-384 5 轮碰撞 | llm | duplicate（attacks #25108） |
| `eprint-2026-3041` | SHAKE256 4/5/6 轮碰撞 | llm | 4/5 promoted / 6 duplicate |
| `eprint-2026-3041` | SHA3-512 4 轮、SHAKE128 6 轮理论碰撞 | llm | duplicate |

示例：

```text
cand-20261210232515-001  sha3  SHAKE128  collision  6 轮  time_log2=47.82  duplicate
来源：eprint-2026-2107
quote：给出 6 轮 SHAKE128 首个经典实用碰撞（d=160，约 2^47.82）
```

它只表示“摘要里出现了该结果”，不表示平台已经核验；必须回原文核对 d=160、时间口径、是否经典/理论碰撞、是否可推广到完整 SHA-3。

补充：AES 记录已通过 `eprint.iacr.asia/2026/1563.pdf` 全文核对（45 页），确认 4 轮 AES 条件线性密钥恢复、time/data 2^115.28、memory 2^61；SHA-3 两条仍为摘要级核验。

## 8. 局限

1. **只看摘要**：摘要常省略完整复杂度/攻击模型；必须回全文；
2. **口径歧义**：`rounds_broken` 与 `distinguisher_rounds` 需要人工判断；
3. **LLM 幻觉风险**：quote 约束 + schema 校验降低但不能消除；
4. **多记录/多算法**：一篇论文可能含多条记录，当前按摘要候选；后续可做全文分段；
5. **不做实体消歧**：variant 名称可能不统一，仍需人工。

## 9. 下一步

- 接入 PDF 全文分段（`data/external/` 已有论文文本的可复用）；
- 增加 `kb-candidate-review` 命令（promote/reject 状态流转）；
- 把候选的 `paper → attack` 边接入知识图谱；
- 用 DKG 式的“定位-改写-三元组抽取-知识融合”做多跳抽取，而不是单摘要。
