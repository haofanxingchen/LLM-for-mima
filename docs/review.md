# LLM Reviewer / Rubric 审稿

> 借鉴 PaperBench 的 rubric、Agent Laboratory 的 reviewer 角色和 DescryptTool 的权限分离：LLM 只读实验结果，不执行、不改状态，只写审稿证据。

## 1. 命令

```powershell
symagent review 49
```

审稿输入：

- 实验状态、轮数、best_result、benchmark_comparison；
- `claim_contract` 的 verdict/checks/allowed_claims/unsupported_phrases；
- experiment_bundle / novelty_scan / reproduction_check 等证据；
- 本地 KB 与文献检索结果。

输出：

```json
{
  "verdict": "accept|revise|reject",
  "scores": {
    "soundness": 0,
    "reproducibility": 0,
    "novelty": 0,
    "significance": 0,
    "clarity": 0
  },
  "summary": "...",
  "required_checks": ["..."],
  "claim_boundary": "...",
  "must_not_claim": ["..."]
}
```

审稿结论写入 `llm_review` 证据，不自动修改实验状态。

## 2. 实测：SM4 5 轮

```text
symagent review 49
```

结果：

```text
verdict = revise
soundness = 3
reproducibility = 3
novelty = 1
```

审稿意见要点：

- 这是 5 轮差分特征（characteristic），不是 hull，也不是密钥恢复；
- novelty_scan 为 high，ePrint 2025/714 等命中文献尚未逐篇核对；
- 不能写“首次/新颖/最优”；
- 只能作为可复现的差分特征基线。

这与平台的人工 novelty 复核一致。

## 3. 审稿规则

- `partial`/`timeout`/`no_result` 不算成功；
- `claim_contract.verdict=fail` 不能 accept，只能 revise/reject；
- `low novelty risk` 不是新颖性证明；
- 必须区分 characteristic / differential / hull / key recovery；
- 没有独立复核/证据链不能 accept；
- 不能编造论文、复杂度或攻击结果。

## 4. 借鉴来源

- PaperBench: rubric-based grading, separate execution/grading；
- Agent Laboratory: literature → experimentation → report + reviewer；
- DescryptTool: Observer/Orchestrator 分离、可审计工具调用；
- KryptoPilot: 细粒度知识、持久 workspace、行为约束。
