# 方法卡（Method Cards）

> 目的：把老师任务分解中的 A–K 类方法从“论文标题列表”提升为智能体可直接使用的方法论知识。方法卡不是攻击记录；具体算法的轮数/复杂度仍以 `kb/benchmarks/*.yaml` 的 `verified` 记录为准。

## 1. 为什么需要方法卡

通用 LLM 通常知道“什么是差分分析”，但不知道：

- 这个方法对当前算法结构是否适用；
- 建模时需要哪些变量、约束、目标函数；
- 概率/相关性/数据复杂度怎么算；
- 求解器输出后如何独立复核；
- 哪些常见错误会导致“假突破”；
- 有哪些现成工具和代表论文。

方法卡就是把这些“可执行细节”结构化，供 `get_research_context`、agent、campaign 和 Web 搜索共同使用。

## 2. 当前覆盖（26 张，A–K 每类至少 2 张）

| 类别 | 方法卡 |
| --- | --- |
| A 差分 | differential、truncated-differential、impossible-differential、rotational-xor、neural-distinguisher |
| B 线性 | linear、zero-correlation-linear |
| C 差分-线性 | differential-linear、differential-linear-dlct |
| D 回旋镖 | boomerang-rectangle、boomerang-bct |
| E 积分/可分性 | integral-division-property、monomial-prediction |
| F 代数/立方 | cube、conditional-cube |
| G MitM/密钥恢复 | meet-in-the-middle、biclique、key-recovery-stitching |
| H Hash 模差分 | modular-differential-collision、message-modification |
| I 回弹 | rebound-superbox、super-sbox |
| J 原像/第二原像 | preimage-second-preimage、herding-second-preimage |
| K 设计 | wide-trail-design、sbox-design |

## 3. 卡片字段

```yaml
- slug: differential
  name_zh: 经典差分分析
  name_en: Differential cryptanalysis
  teacher_category: A        # 老师 A–K
  attack_type: differential
  status: implemented        # implemented/partial/reference-only/planned
  applicable:
    primitives: [...]
    structures: [...]
    key_models: [...]
    access_models: [...]
  idea: ...                  # 一句话直觉
  workflow: [...]            # 可执行步骤
  complexity: ...            # 概率/数据/时间口径
  modeling:
    variables: [...]
    constraints: [...]
    objective: [...]
    engines: [...]
  verification:
    independent: ...         # DDT/LAT/pLayer/模加
    statistical: ...         # fresh-key/置信区间
    pitfalls: [...]          # 常见假突破
  tools: [...]               # 模板 slug
  papers: [...]              # 代表论文
  related: [...]             # 相邻方法
  platform_gap: ...          # 平台还缺什么
```

## 4. 使用方式

```powershell
symagent method-cards
symagent method-cards --category A
symagent method-cards --slug differential --json

symagent context --cipher present --method differential
symagent find "差分"
```

Agent 工具：

- `get_method_card(slug)`：读取完整卡片；
- `list_method_cards(category/status)`：列出卡片；
- `get_research_context`：自动把相关方法卡放进知识包。

## 5. 新增/修改方法卡

1. 在 `kb/methods/method-cards.yaml` 增加条目；
2. `symagent ingest` 导入 `method_cards` 表并重建 FTS；
3. `symagent validate` 检查；
4. 如果卡片引用新工具，把工具加入 `kb/code/templates.yaml`；
5. 如果卡片引用新论文，把论文加入 `kb/literature/*.yaml`。

## 6. 维护原则

- 不写未经核验的具体攻击数值；
- 复杂度公式要写清假设（概率型/积分型/零相关/神经）；
- “平台已实现”与“论文可行”分开；
- 常见陷阱要写“会导致什么错误结论”；
- 每张卡至少给 1 个独立复核方法和 1 个工具。
