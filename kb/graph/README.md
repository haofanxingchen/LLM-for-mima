# KB 知识图谱（持久化派生内容）

本目录是 SymAgent 知识库的**持久化图谱快照**，属于知识库内容的一部分；SQLite（`data/symagent.sqlite3`）仍是唯一事实源，图谱是由 `src/symagent/graph.py` 从 SQLite + `kb/exploration/*.yaml` 派生出来的只读网络。

## 文件

| 文件 | 内容 |
| --- | --- |
| `knowledge_graph.json` | 完整图谱：`nodes`、`edges`、`stats`、`views` 所需统计；当前包含 evidence 节点（185） |
| `graph_manifest.yaml` | 生成时间、来源、节点/边类型统计、孤立节点、高度节点等摘要 |
| `methods_overview.mmd` | 老师 A–K 方法类别 → 26 张方法卡的 Mermaid 概览图 |
| `docs/knowledge-graph-snapshot.md` | 人类可读的图谱快照报告（由脚本同步生成） |
| `docs/knowledge-graph.md` | 图谱设计、节点/边类型、命令与边界说明 |

## 当前快照（2026-12-24）

- 节点：**1651**；边：**2650**；孤立节点：**64**；平均度：**3.21**
- 节点类型：attack 216、capability 383、category 11、cipher 43、component 62、evidence 185、experiment 165、hypothesis 8、method_card 26、paper 342、plan 10、standard 45、template 56、variant 99
- 边类型：classified_as 237、defined_by 63、has_attack 216、has_component 62、has_variant 99、implemented_by 30、in_category 203、mentions 288、produces 10、related_method 71、reported_in 216、supported_by 193、supports 383、targets 177、uses_method_card 402

## 新增的方法论层（相对旧版图谱）

- `method_card` 节点：26 张可执行方法卡（A–K 类），字段含 slug、category、attack_type、status、summary 等；
- `category` 节点：A–K 方法类别（11 个），连接论文（按 `papers.subcategory`）与方法卡（按 `method_cards.category`）；
- 新边：
  - `in_category`：论文/方法卡 → A–K 方法类别
  - `classified_as`：攻击记录 → 方法卡（按 attack_type 映射；积分/DL/boomerang 等有明确别名映射）
  - `related_method`：方法卡 → 相关方法卡（来自方法卡 spec 的 `related`）
  - `uses_method_card`：capability / experiment → 方法卡

## 重新生成

```powershell
# 全量写回 kb/graph 与 docs/knowledge-graph-snapshot.md
$env:PYTHONPATH="D:\毕设相关\symagent-github\src"
python scripts/build_kb_graph.py

# 或只导出 JSON
symagent graph --evidence --json-out kb/graph/knowledge_graph.json

# 查看统计/邻域
symagent graph
symagent graph --focus method_card:differential --depth 1
symagent graph --focus cipher:aes --depth 2
```

## 边界

- 图谱是派生视图，不替代 SQLite、FTS 检索或正式声明契约；
- `mentions` 仍是保守标题/摘要匹配，不代表全文实体抽取；
- 方法卡/攻击的映射按 `attack_type`/slug 规则生成，复杂别名需在 `graph.py` 显式维护；
- 证据节点可选；本持久化快照 `include_evidence=true`，便于追溯实验证据链；
- 图谱中的攻击数值来自已入库 benchmark 记录，未核验记录仍保持 `verified=false`，不能把图谱边当作安全结论。
