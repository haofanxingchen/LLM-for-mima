# 知识库检索优化（准确性 + 速度）

> 目标：在继续扩大 KB 的同时，让 `symagent find`、Web 搜索、MCP/agent 的 `search_kb` 更快、更准。
>
> 基准脚本：`scripts/bench_search.py`；实测环境：Windows / Python 3.10 / SQLite FTS5 / 776 条索引文档（2026-12-12）。

## 1. 原来的问题

1. **每次查询要发 7 次 FTS 请求**：`search()` 对每个 kind 单独查一次，3 个 query variant 就是 21 次 SQL。
2. **短中文查询慢**：trigram FTS 需要 ≥3 字符；“差分”“线性”等 2 字查询只能走 LIKE，而旧的 LIKE 要分别扫 7 张表。
3. **中文方法词和英文文献对不上**：旧逻辑把“线性”扩展成单独的 `linear` 查询，丢失了“SM4”这个算法约束，容易返回一堆泛线性结果。
4. **FTS 排名没有字段权重**：标题、正文、标签权重相同，算法名/方法名不够突出。
5. **严格 AND 没有降级**：多词查询只要有一个词不匹配就 0 结果，不会尝试 OR 或标题锚点。

## 2. 改动

### 2.1 一次 FTS 查询 + 分组

`_search_fts()` 现在只发一条 SQL：

- `bm25(search_docs, 0.0, 0.0, 10.0, 1.0, 3.0)`：标题权重 10、正文 1、标签 3；
- 精确标题匹配优先；
- 在 Python 里按 `kind` 分组并做每类限额，避免“一个类别挤掉其他类别”。

### 2.2 查询规范化

新增 `_canonicalize_query()`：

```text
SM4 线性          -> SM4 linear
PRESENT 差分 聚类  -> PRESENT differential clustering
不可能差分        -> impossible differential
S盒               -> sbox
```

只替换中文 alias，避免把英文 `linear hull` 误替换成 `clustering`。这样算法/端点约束不会丢。

### 2.3 标题锚点

`_title_anchor()` 对查询 token 做一次标题前缀探测：

```text
SM4 线性 -> ciphers 结果强制补上 SM4
SPECK 差分 -> ciphers 结果补上 SPECK
```

只补齐 FTS 漏掉的类别，或把明显的算法命中放到最前；不会重排已经匹配的论文/攻击结果。

### 2.4 严格 AND → 宽松 OR

先跑严格 AND；如果总结果为 0，再跑 OR 模式。这样既保证精度，又避免多词查询直接空结果。

### 2.5 短查询统一 LIKE

`_search_like()` 不再分别扫描 `ciphers/papers/standards/attacks/templates/tasks/methods`，而是扫描一次 `search_docs`，再按 kind 分组。2 字中文查询的 SQL 从 7 条变成 1 条。

### 2.6 FTS 段合并

`rebuild_search_index()` 末尾执行 FTS5 `optimize`，在 KB 反复重建后合并段，保持查询延迟稳定。

## 3. 实测结果

同一台机器、同一数据库、`--repeat 20`：

| 查询 | 优化前 median | 优化后 median | 提速 |
| --- | ---: | ---: | ---: |
| `SM4 线性` | 20.00 ms | 8.36 ms | 2.4× |
| `PRESENT differential` | 21.49 ms | 4.50 ms | 4.8× |
| `差分`（2 字） | 29.56 ms | 12.26 ms | 2.4× |
| `SHA-256 collision` | 13.46 ms | 3.48 ms | 3.9× |
| `GIFT rectangle` | 13.47 ms | 2.35 ms | 5.7× |
| `linear hull` | 16.06 ms | 3.09 ms | 5.2× |
| `AES` | 12.29 ms | 2.74 ms | 4.5× |
| `方法卡` | 10.15 ms | 1.29 ms | 7.9× |
| `impossible differential` | 34.46 ms | 6.60 ms | 5.2× |
| `SPECK 差分` | 25.40 ms | 10.37 ms | 2.4× |

> 数据会随 KB 增长和机器状态变化；用 `scripts/bench_search.py` 复测。

## 4. 准确性改进示例

```powershell
symagent find "SM4 线性"
# ciphers 第一条现在是 SM4，而不是只因为正文提到 SM4 的 ZUC

symagent find "SPECK 差分"
# ciphers 第一条是 SPECK；papers/attacks 仍保留 SPECK 专用结果

symagent find "linear hull"
# 不会被错误规范化成 clustering
```

## 5. 复现

```powershell
cd D:\毕设相关\symagent
.\.venv\Scripts\activate
python scripts\bench_search.py --repeat 20
python scripts\bench_search.py --query "SM4 线性" --query "GIFT rectangle" --repeat 50
```

## 6. 后续可做

1. **向量/语义检索**：当前是词法 + 结构化检索，不替代 embedding；可在 FTS 结果上做轻量 rerank。
2. **查询缓存**：UI 重复查询可加 LRU（需按 DB 版本失效）。
3. **2 字中文 n-gram 索引**：如果短查询成为瓶颈，可增加 bigram 倒排表。
4. **拼写纠错/同义词扩展**：从 `terms.yaml` 扩展到算法别名（如“祖冲之”↔ZUC、“国密”↔SM4）。
