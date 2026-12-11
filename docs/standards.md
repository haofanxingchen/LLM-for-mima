# 算法标准与规范库

## 1. 定位

`kb/standards/standards.yaml` 是平台新增的“标准文档库”，对应 PDF 子库二的“算法规范档案”。它回答三个问题：

1. 这个算法由哪个标准/规范定义？
2. 标准号、发布机构、年份、状态是什么？
3. 官方链接在哪里，是否已核验？

## 2. 当前覆盖（44 条）

| 机构 | 标准/规范 | 覆盖算法 |
| --- | --- | --- |
| NIST | FIPS 197 | AES |
| NIST | FIPS 180-4 | SHA-1 / SHA-2 |
| NIST | FIPS 202 | SHA-3 / SHAKE |
| NIST | SP 800-232 | Ascon AEAD/Hash/XOF |
| NIST | FIPS 46-3 | DES / 3DES（已撤销） |
| NIST | SP 800-38A / 38D | 分组密码模式 / GCM |
| SAC/TC260 | GB/T 32907-2016 | SM4 |
| SAC/TC260 | GB/T 32905-2016 | SM3 |
| SAC/TC260 | GB/T 33133.1-2016 | ZUC（第1部分：算法描述） |
| SAC/TC260 | GB/T 17964-2021 | 分组密码工作模式（已核验） |
| 3GPP | TS 35.221 | ZUC / 128-EEA3 / 128-EIA3 |
| ISO/IEC | 18033-3:2010 | Camellia / HIGHT / SM4 / SEED 等 |
| ISO/IEC | 29192-2:2019 | PRESENT / CLEFIA / LEA / TWINE 等 |
| ISO/IEC | 10118-3:2018 | SHA-3 / SM3 / RIPEMD-160 等 |
| ISO/IEC | 29167-21/22:2026 | SIMON / SPECK 安全服务 |
| IETF | RFC 1321 | MD5 |
| IETF | RFC 3713 | Camellia |
| IETF | RFC 7539 / 8439 | ChaCha20 / Poly1305 |
| IETF | RFC 8998 | TLS 1.3 SM2/SM3/SM4 |
| NSA | ePrint 2013/404 | SIMON / SPECK |
| academic | PRESENT / GIFT / SKINNY 设计规范 | PRESENT / GIFT / SKINNY |
| academic | LED / MIDORI / PRINCE / RECTANGLE / TEA-XTEA / SPARX / Alzette / PHOTON / Gimli / Xoodoo | 对应轻量级算法/组件 |
| academic | CHAM 设计规范（ICISC 2017） | CHAM-64/128、CHAM-128/128、CHAM-128/256 |
| academic | CRAFT 设计规范（ToSC 2019） | CRAFT-128 |
| NIST/academic | Grain-128AEADv2 规范（NIST LWC） | Grain-128AEAD |
| academic | LBlock 设计规范（ACISP 2011） | LBlock-80/128 |
| academic | Piccolo 设计规范（CHES 2011） | Piccolo-80/128 |
| academic | WARP 设计规范（SAC 2020） | WARP-128 |
| ECRYPT | eSTREAM Portfolio | Trivium / Grain / MICKEY 等 |

## 3. 字段

| 字段 | 含义 |
| --- | --- |
| `standard_id` | 标准号，如 FIPS 197、GB/T 32907-2016 |
| `title` | 标准/规范标题 |
| `organization` | 发布机构 |
| `year` | 发布/修订年份 |
| `status` | current / withdrawn / obsoleted / informational / design-spec / portfolio / national-standard |
| `algorithms` | 覆盖算法列表 |
| `scope` | 标准覆盖范围 |
| `url` | 官方/来源链接；没有稳定链接时留空 |
| `verified` | 标准号/标题/链接是否已核对 |
| `notes` | 待核事项、版本差异、全文获取方式 |

## 4. 当前缺口

- **GB/T 全文链接**：SM4/SM3/ZUC/GB/T 17964-2021 均已补国家标准全文公开系统链接。
- **ISO/IEC 链接**：18033-3、29192-2、10118-3 已换成 ISO 官方 standard 页面。
- **LEA 标准号**：KS X 3246 需要按 KISA/KS 目录复核。
- **GB/T 17964-2021**：已按 2021 版更新，替代 GB/T 17964-2008；此前误记为 GB/T 38635（SM9 系列）。
- **eSTREAM 最终列表**：作品集不是单一标准，需按 ECRYPT 归档核对最终版本。
- **ISO 算法清单**：18033-3/29192-2 的算法范围需按最新目录核对，避免把修订版算法写错。
- **设计规范链接**：LED/MIDORI/PRINCE/RECTANGLE/TEA-XTEA/SPARX/Alzette/PHOTON/Gimli/Xoodoo 的论文链接待补；CHAM/CRAFT/Grain-128AEAD/LBlock/Piccolo/WARP 已补 DOI/NIST 链接。

## 5. 使用方式

```powershell
symagent standards --org NIST
symagent standards --algorithm SM4
symagent find FIPS --kind standard
symagent web
# 打开「标准库」页面，可按机构/算法过滤
```

## 6. 与算法库/测试向量的关系

- `ciphers` 表回答“算法怎么实现”；
- `standards` 表回答“算法由什么标准定义”；
- `test_vectors` 表回答“实现是否正确”。

三者通过 `algorithms` 字段和人工交叉引用关联。后续可以在算法详情页直接显示“对应标准”链接。
