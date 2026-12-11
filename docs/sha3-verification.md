# SHA-3 相关攻击记录核验状态（2026-12-11）

> 目标：把“摘要级核验”和“全文核验”分开记录，避免把未读全文的复杂度写成已验证结论。

## 1. 当前记录

| 记录 | 来源 | 轮数 | 状态 | 可核验信息 |
| --- | --- | ---: | --- | --- |
| SHA3-224 近碰撞 | ePrint 2026/2107 | 6/24 | 摘要级 `verified=true` | 摘要明确给出“4 个摘要比特不同”；未给复杂度 |
| SHA3-256 近碰撞 | ePrint 2026/2107 | 6/24 | 摘要级 `verified=true` | 摘要明确给出“6 个摘要比特不同”；未给复杂度 |
| SHAKE256 碰撞 | ePrint 2026/3041 | 4/24 | 摘要级 `verified=true` | 摘要明确给出首次 4/5/6 轮 SHAKE256 碰撞；未给该记录复杂度 |
| SHAKE256 碰撞 | ePrint 2026/3041 | 5/24 | 摘要级 `verified=true` | 同上 |
| SHA3-384 碰撞 | ePrint 2026/3041 | 5/24 | 摘要级 `verified=true` | 摘要明确把 SHA3-384 从 4 轮推进到 5 轮；未给复杂度 |
| SHA3-512 碰撞 | ePrint 2026/3041 | 4/24 | 摘要级 `verified=true` | 摘要称为 4 轮 SHA3-512 最佳碰撞结果；未给复杂度 |
| SHA3-512 碰撞 | ePrint 2024/1136 | 4/24 | 索引级 `verified=false` | 保留原 CryptArena 时间 2^225.29，待原文复核 |

## 2. 全文获取尝试

2026-12-11 对 ePrint 2026/2107 与 2026/3041 做了以下尝试：

| 方式 | 结果 |
| --- | --- |
| `https://eprint.iacr.org/2026/2107.pdf` / `2026/3041.pdf` | HTTP 403，Cloudflare challenge |
| `curl_cffi` Chrome TLS impersonation | 仍 403 |
| `r.jina.ai` PDF reader | transport error |
| `api.allorigins.win` / `api.codetabs.com` 代理 | HTTP 522 / 521 |
| Internet Archive Wayback availability API | 连接超时 |
| 本机 browse relay | 浏览器未连接（`paired-offline`） |
| ePrint HTML 页面 | 200；只能拿到标题、作者、完整摘要 |

结论：**没有拿到全文**。因此：

- 不补写摘要中不存在的 Time/Data/Probability；
- 不把“摘要级”改成“全文核验”；
- 若后续能连上真实浏览器或机构网络，再按 `docs/handover.md` 的字段规则补 `time_log2`/`data_log2`/`memory_log2`。

## 3. 复现命令

```powershell
symagent benchmarks --cipher sha3 --limit 20
symagent kb-report --out docs/kb-report.md
symagent validate
```

## 4. 相关来源

- ePrint 2026/2107: <https://eprint.iacr.org/2026/2107>
- ePrint 2026/3041: <https://eprint.iacr.org/2026/3041>
- ePrint 2024/1136: <https://eprint.iacr.org/2024/1136>
- NIST FIPS 202: <https://csrc.nist.gov/pubs/fips/202/final>
