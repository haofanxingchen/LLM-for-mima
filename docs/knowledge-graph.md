# 知识图谱：从四张表到可追溯的研究网络

> 代码：`src/symagent/graph.py`
> 命令：`symagent graph`、`symagent gaps`
> 数据源：SQLite（算法/文献/攻击/标准/模板/实验/计划）+ `kb/exploration/*.yaml`
> 相关论文：DKG（ePrint 2026/2838）、MechCrypto（ePrint 2026/3050）

## 1. 为什么需要图谱

原来的 KB 是四个独立子库：算法、文献、攻击基准、代码模板。它们各自能查，但回答不了这些问题：

- 这条 SM4 23 轮差分记录出自哪篇论文？平台跑过哪些相关实验？
- PRESENT 的 31 轮记录、标准、代码模板、实验 #10 之间是什么关系？
- 哪些算法“有文献记录但没有平台实验”“有实验但没有核验基准”“有标准但没有近年论文”？
- LLM 在做规划时，应该把哪些对象一起放进上下文，而不是把整张表倒进去？

图谱把这些对象变成带类型的节点和边。SQLite 仍是唯一事实源，图是**派生视图**，可以随时重建。

## 2. 节点类型

| 类型 | 例子 | 主要字段 |
| --- | --- | --- |
| `cipher` | `cipher:sm4` | slug、family、structure、block/key bits、rounds、verified |
| `variant` | `variant:speck:SPECK32/64` | block/key bits、rounds |
| `component` | `component:sm4:sbox:SM4 S-box` | kind、source、属性（DU/非线性度等） |
| `paper` | `paper:li2025sm4diff` | year、venue、category、url |
| `attack` | `attack:25142` | 区分器/攻破轮、Time/Data/Memory、概率、verified |
| `standard` | `standard:gb-t-32907-2016` | standard_id、organization、year、url |
| `capability` | `capability:sm4:differential:cpsat` | method、engine、kind、verifier、status |
| `template` | `template:cryptosmt` | solver、repo、tags |
| `experiment` | `experiment:57` | cipher、method、status、rounds、probability |
| `plan` | `plan:12` | source、kind、status、spec |
| `hypothesis` | `hypothesis:hash-rebound-sm4` | target、status、score |
| `evidence` | `evidence:105` | kind、sha256、path（默认不加载，`--evidence` 开启） |
| `method_card` | `method_card:differential` | slug、category(A–K)、attack_type、status、summary |
| `category` | `category:E` | 老师任务 A–K 方法类别 |

## 3. 边类型

| 边 | 方向 | 含义 |
| --- | --- | --- |
| `has_variant` | cipher → variant | 算法有该参数变体 |
| `has_component` | cipher → component | 算法包含 S 盒/线性层/常数 |
| `defined_by` | cipher → standard | 算法由该标准/设计规范定义 |
| `has_attack` | cipher → attack | 文献/索引中的攻击记录 |
| `reported_in` | attack → paper | 攻击记录的出处论文 |
| `supports` | cipher → capability | 平台已实现的搜索/验证能力 |
| `implemented_by` | cipher → template | 可复用的代码/工具模板 |
| `targets` | experiment/plan/hypothesis → cipher | 目标算法 |
| `tests` | plan → hypothesis | 计划检验的假设 |
| `produces` | plan → experiment | 计划产出的实验 |
| `supported_by` | experiment/plan → evidence | 证据链（可选） |
| `in_category` | paper/method_card → category | 论文/方法卡属于老师 A–K 方法类别 |
| `classified_as` | attack → method_card | 攻击记录按 attack_type 归入方法卡（含积分/差分-线性/boomerang 等别名映射） |
| `related_method` | method_card → method_card | 方法卡之间的相关方法关系 |
| `uses_method_card` | capability/experiment → method_card | 平台能力/实验使用方法卡 |

## 4. 构建规则与边界

- **来源可靠**：`attack → paper` 只使用 `attacks.source_slug`，不做标题模糊匹配；`cipher → paper` 不自动生成，避免“GIFT”这类短词误连。
- **标准共享**：一个标准可以同时定义多个算法（如 ISO/IEC 18033-3 含 AES/SM4/Camellia 等），所以 `defined_by` 会把同一标准下的算法连到同一个标准节点。
- **能力矩阵**：`capabilities.py` 是唯一能力源；图谱里的 `capability` 节点不会凭空产生。
- **实验/计划**：只从 SQLite 读取，不修改原始记录；图是只读视图。
- **证据**：默认不加载，避免 600+ 节点里塞满证据；需要时加 `--evidence`。
- **不是实体抽取**：当前没有从论文全文自动抽实体；`paper → cipher` 只通过攻击出处连接。下一步可以用 `kb-extract` 的候选记录补这条边。

## 5. 命令

```powershell
# 全图统计
symagent graph

# 以某个节点为中心，BFS 2 跳
symagent graph --focus cipher:sm4 --depth 2
symagent graph --focus experiment:57 --depth 2
symagent graph --focus paper:li2025sm4diff --depth 1

# 输出 Mermaid（可贴进论文/文档）
symagent graph --focus cipher:gift --mermaid

# 导出全图统计 Markdown
symagent graph --out docs/knowledge-graph-snapshot.md

# 导出完整 JSON 图谱（可写入 kb/graph/）
symagent graph --evidence --json-out kb/graph/knowledge_graph.json

# 持久化导出 kb/graph 全套（JSON + manifest + Mermaid 概览 + 快照）
python scripts/build_kb_graph.py

# 缺口雷达
symagent gaps --out docs/research-gaps.md
symagent gaps --cipher sm4 --json
```

Python：

```python
from symagent import graph
from symagent.db import init_db

conn = init_db()
sub = graph.focus(conn, "cipher:sm4", depth=2)
print(graph.focus_text(sub))
print(graph.to_mermaid(sub))
gaps = graph.gaps(conn)
```

API：

```text
GET /api/graph?focus=cipher:sm4&depth=2
GET /api/graph?evidence=1
GET /api/graph/gaps?cipher=sm4
GET /api/graph/mermaid?focus=cipher:sm4
```

LLM 工具：`get_knowledge_graph`（见 `agent/tools.py`）。

## 6. 缺口分数

`graph.gaps()` 对每个算法计算：

| flag | 权重 | 含义 |
| --- | ---: | --- |
| `no_verified_attack` | 3 | 没有已核验公开攻击记录 |
| `no_capability` | 2 | 没有可执行的搜索/验证能力 |
| `no_platform_experiment` | 2 | 平台没跑过该算法 |
| `platform_behind_benchmark` | 2 | 平台完成轮数 < 同方法公开区分器轮数 |
| `missing_probability` | 1 | 概率/相关字段缺失 |
| `missing_rounds` | 1 | 攻击记录缺轮数 |
| `no_standard` | 1 | 未关联标准/设计规范 |
| `stale_literature` | 1 | 近年文献覆盖不足 |
| `stale_experiment` | 1 | 180 天内没有新实验 |

分数只用于排序和规划，不是论文指标。当前快照见 `docs/research-gaps.md`。

## 7. 当前快照

生成时间 2026-12-24（持久化快照见 `kb/graph/knowledge_graph.json`、`kb/graph/graph_manifest.yaml` 与 `docs/knowledge-graph-snapshot.md`）：

```text
nodes=1651  edges=2650  isolated=64  average_degree=3.21
node_types: attack 216, capability 383, category 11, cipher 43, component 62,
            evidence 185, experiment 165, hypothesis 8, method_card 26,
            paper 342, plan 10, standard 45, template 56, variant 99
edge_types: classified_as 237, defined_by 63, has_attack 216, has_component 62,
            has_variant 99, implemented_by 30, in_category 203, mentions 288,
            produces 10, related_method 71, reported_in 216, supported_by 193,
            supports 383, targets 177, uses_method_card 402
```

节点规模含 evidence（185 个）；图谱新增了老师 A–K 方法类别（category）与 26 张可执行方法卡（method_card），使论文/攻击/能力/实验可以通过方法卡和类别互相连通。孤立节点降至 64 个，主要仍是没有攻击出处、标题/摘要未出现算法名的文献；它们仍可通过 FTS 检索，只是尚未进入 provenance 图。`mentions` 用保守的大小写敏感名称匹配标题与摘要，避免把普通英文词“present”误连成 PRESENT。

## 8. 局限与下一步

1. **文献→算法边稀疏**：下一步用 `kb-extract` 的候选记录 + 人工审核，把 `paper → attack → cipher` 连起来；
2. **没有全文实体抽取**：当前只处理结构化字段和摘要候选；
3. **图谱是派生视图**：不替代 SQLite，也不替代语义检索；持久化快照位于 `kb/graph/`，可由 `scripts/build_kb_graph.py` 重建；
4. **缺口分数是启发式**：不同攻击类型的复杂度不能直接比较，报告中已注明“同方法区分器轮数”；
5. **方法卡映射仍按 attack_type/slug 规则**：积分/差分-线性/boomerang/collision 等已有别名映射，复杂别名需在 `graph.py` 维护；
6. **可扩展**：后续可加入 `venue`、`author` 节点，或导出 GraphML 给 Gephi；当前已加入 `method_card` 与 `category` 方法论层。

## 9. 参考

- DKG: A Dual-Layer Knowledge Graph and LLM Co-Driven Framework for Fully Automated Side-Channel Analysis（ePrint 2026/2838）
- MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates（ePrint 2026/3050）
- CLAASP 的 primitive/component/model/solver/report 分层
- CryptoSMT 的“先单 trail、再 differential effect/clustering”流程
