"""Canonical Cipher Lifecycle & Popularity Status Classification (常用 / 热门 / 废弃 / 遗留 / 学术).

Provides a deterministic, zero-hallucination 5-tier lifecycle badge for every symmetric
primitive in SymAgent:
  - `common`     (⭐ 常用): Active mainstream global/national/3GPP production standards.
  - `hot`        (🔥 热门): 2020–2026 frontier standards (NIST SP 800-232 / LWC), ZK/STARK
                            primitives, ultra-low-latency TBCs, and flagship cryptanalysis targets.
  - `deprecated` (⛔ 废弃): Officially withdrawn/deprecated standards or practically broken ciphers
                            that MUST NOT be deployed in new systems.
  - `legacy`     (🕰️ 遗留): Historical competition finalists, older feedback modes (OFB/CFB), or
                            superseded primitives retained for compatibility/comparison.
  - `academic`   (🔬 学术): Lightweight or specialized academic benchmark & teaching primitives.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Tuple

LIFECYCLE_ORDER: Tuple[str, ...] = ("common", "hot", "deprecated", "legacy", "academic")

LIFECYCLE_META: Dict[str, Dict[str, str]] = {
    "common": {
        "code": "common",
        "label_zh": "常用",
        "label_en": "Common Standard",
        "badge_text": "⭐ 常用",
        "css_class": "good",
        "summary": "现行主力生产标准（国际/国密/行业广泛部署）",
        "search_tokens": "常用 主流 标准 推荐 common standard production",
    },
    "hot": {
        "code": "hot",
        "label_zh": "热门",
        "label_en": "Hot / Frontier",
        "badge_text": "🔥 热门",
        "css_class": "hot",
        "summary": "2020–2026 国际前沿研究、新标准与高频密码分析热点",
        "search_tokens": "热门 前沿 新标准 热点 hot frontier trending",
    },
    "deprecated": {
        "code": "deprecated",
        "label_zh": "废弃",
        "label_en": "Deprecated / Broken",
        "badge_text": "⛔ 废弃",
        "css_class": "bad",
        "summary": "已被标准撤回/废弃或存在实用破译，严禁新系统部署",
        "search_tokens": "废弃 淘汰 破译 禁用 撤回 deprecated broken withdrawn obsolete",
    },
    "legacy": {
        "code": "legacy",
        "label_zh": "遗留",
        "label_en": "Legacy / Historical",
        "badge_text": "🕰️ 遗留",
        "css_class": "warn",
        "summary": "历史经典或旧工作模式，已被新一代标准替代",
        "search_tokens": "遗留 历史 旧版 legacy historical superseded",
    },
    "academic": {
        "code": "academic",
        "label_zh": "学术",
        "label_en": "Academic Benchmark",
        "badge_text": "🔬 学术",
        "css_class": "info",
        "summary": "学术界轻量级/专用研究与自动化分析基准原语",
        "search_tokens": "学术 研究 轻量 基准 academic research benchmark",
    },
}

# 1. Deprecated / Withdrawn / Practically Broken ciphers (with explicit Chinese rationale)
DEPRECATED_CIPHERS: Dict[str, str] = {
    "des": "FIPS 46-3 已正式撤回；56-bit 密钥可实用级穷举，严禁使用（推荐迁移至 AES / SM4）。",
    "des-cbc": "基于已撤回的 DES（56-bit 密钥 + 64-bit Sweet32 碰撞风险），严禁新系统部署。",
    "desx": "64-bit 分组且底层依赖已撤回 DES，NIST 已不再推荐（推荐 AES-GCM / ChaCha20-Poly1305）。",
    "3des": "NIST SP 800-131A 已正式废弃（2023 年底起禁止新用途），64-bit 分组受 Sweet32 威胁。",
    "3des-cbc": "3DES-CBC 已被 NIST 与 TLS 1.3 正式移除（Sweet32 攻击），请迁移至 AES-GCM。",
    "cmac-tdes": "基于已废弃 3DES 的 64-bit CMAC，NIST SP 800-131A 已停止批准新部署。",
    "md2": "RFC 6149 已移至 Historic 并废弃，存在原像与碰撞弱点。",
    "md4": "RFC 6150 已移至 Historic 并废弃，手工即可秒级构造碰撞。",
    "md5": "RFC 6151 已正式废弃，毫秒级实用碰撞与前缀碰撞破译（推荐 SHA-256 / SHA-3 / BLAKE3）。",
    "hmac-md5": "底层哈希 MD5 已严重破译并被 TLS 1.3/现代规范淘汰，仅用于历史兼容。",
    "sha1": "NIST SP 800-131A 正式废弃，SHAttered 与 Chosen-Prefix 已实现实用级碰撞（推荐 SHA-256 / SHA-3）。",
    "hmac-sha1": "基于已弃用 SHA-1 的旧认证码，现代协议推荐迁移至 HMAC-SHA256 / KMAC。",
    "hkdf-sha1": "基于已弃用 SHA-1 的密钥派生，新协议应使用 HKDF-SHA256 / HKDF-SM3。",
    "pbkdf2-sha1": "基于旧版 SHA-1 的口令派生，推荐使用 Argon2id 或 PBKDF2-SHA256。",
    "shacal1": "基于已破译 SHA-1 压缩函数的分组密码，存在相关密钥矩形攻击。",
    "rc2": "40–64 bit 弱密钥与 64-bit 分组遗留加密算法，已被现代标准全面淘汰。",
    "rc4": "RFC 7465 全面禁止在 TLS 中使用，密钥流存在严重统计偏差可实用恢复明文。",
    "spritz": "RC4 改良方案但存在显著统计区分器，未获标准化且不再推荐使用。",
    "feal": "早期 64-bit 分组密码，已被差分与线性密码分析彻底破译（经典教学反例）。",
    "skipjack": "NIST 已正式撤回的 64-bit/80-bit 旧标准，存在不可能差分与密钥长度不足。",
    "aes-ocb2": "Inoue 等人（CRYPTO 2019）实现实用级全破伪造与明文恢复，严禁使用（请换用 OCB3 / AES-GCM-SIV）。",
    "aes-ocb1": "OCB 早期第一代模式，已被更安全规范的 OCB3（RFC 7253）全面取代。",
    "aes-ff3-1": "NIST SP 800-38G Rev.1（2025）已正式撤回 FF3-1 批准状态，小域存在滑移/重构破译。",
    "aes-pcbc": "明文密文链接模式存在明文块互换不敏感缺陷，Kerberos v5 起已废弃。",
    "aes-ige": "无限错误传播模式不提供抗篡改认证且对选择密文敏感，不建议新协议采用。",
    "aes-cbc-mac": "原始单密钥 CBC-MAC 对变长消息存在长度扩展伪造，新系统请使用 AES-CMAC。",
    "morus": "Ashur 等人（2019）提出实用级状态恢复攻击，已退出 CAESAR 推荐组合。",
    "kasumi": "Dunkelman-Keller-Shamir（CRYPTO 2010）实用级相关密钥三明治攻破全 8 轮，3G 旧算法已被 SNOW-3G/ZUC 取代。",
    "kasumi-f9": "基于 KASUMI 的 3G 完整性算法，已被 4G/5G 的 EIA2（SNOW-3G）/ EIA3（ZUC）取代。",
    "misty1": "Todo（CRYPTO 2015）利用可分性积分攻击攻破全 8 轮（含 FL 层），已移出推荐标准。",
    "tea": "存在等效密钥与简单相关密钥差分缺陷，已被 XTEA 及现代 AES/SPECK 取代。",
    "xxtea": "存在选择明文全轮破译攻击，不建议用于任何安全关键场景。",
    "blowfish": "64-bit 分组受 Sweet32 碰撞威胁，设计者公开建议新系统迁移至 AES / Twofish。",
    "blowfish-cbc": "64-bit 分组 CBC 模式受 Sweet32 攻击威胁，已停止推荐。",
    "blowfish-ctr": "64-bit 分组计数器模式高流量易发生计数器碰撞，已停止推荐。",
    "idea": "64-bit 分组旧算法（PGP 早期），存在弱密钥类并受 Sweet32 限制，已被 AES 取代。",
    "idea-cbc": "64-bit 旧标准模式，已被 AES-GCM / ChaCha20-Poly1305 全面取代。",
    "cast128": "64-bit 分组旧标准（RFC 2144），已被现代 128-bit 分组密码取代。",
    "ripemd128": "128-bit 输出长度碰撞复杂度仅 2^64，已被 ISO/IEC 废弃。",
    "printcipher": "Leander 等人（CRYPTO 2011）不变子空间攻击攻破大量弱密钥，仅作研究反例。",
    "gimli": "Liu 等人（2020）提出全 24 轮实用级碰撞与零和区分器，不再推荐生产使用。",
    "grain-v1": "80-bit 密钥长度已不满足现代 128-bit 安全基线，已被 Grain-128AEAD 取代。",
    "snow-2": "早期 3GPP 候选流密码，已被 3GPP 正式采用的 SNOW-3G / SNOW-V 取代。",
    "chaskey-8": "8 轮原版存在 7 轮差分-线性逼近，设计者已正式升级为 12 轮 Chaskey（ISO/IEC 29192-6）。",
    "salsa20-8": "8 轮缩减版本已有公开密钥恢复分析，生产环境应使用 ChaCha20。",
}

# 2. Common / Mainstream Active Production Standards
COMMON_CIPHERS: Dict[str, str] = {
    # AES Core & Active Modes
    "aes": "全球最核心的现行对称分组加密标准（NIST FIPS 197 / ISO/IEC 18033-3），广泛用于 TLS/IPsec/硬件指令集。",
    "aes-192-cbc": "AES-192 标准 CBC 分组工作模式（NIST SP 800-38A）。",
    "aes-192-ctr": "AES-192 标准计数器并行加密模式（NIST SP 800-38A）。",
    "aes-192-gcm": "AES-192 认证加密主流标准（NIST SP 800-38D）。",
    "aes-256-cbc": "AES-256 经典 CBC 模式，后量子 256-bit 密钥广泛部署于企业与磁盘加密。",
    "aes-256-ccm": "AES-256-CCM 认证加密标准（NIST SP 800-38C），用于物联网与安全通信。",
    "aes-256-cmac": "AES-256-CMAC 标准消息认证码（NIST SP 800-38B）。",
    "aes-256-ctr": "AES-256-CTR 并行流式加密标准（NIST SP 800-38A）。",
    "aes-256-eax": "AES-256-EAX 通用二遍认证加密标准（ISO/IEC 19772）。",
    "aes-256-gcm": "TLS 1.3 / QUIC / 云基础设施最主力 256-bit 认证加密标准（NIST SP 800-38D）。",
    "aes-256-ocb": "AES-256-OCB3 单遍高速认证加密标准（RFC 7253 / ISO/IEC 19772）。",
    "aes-256-siv": "AES-256-SIV 抗 Nonce 误用确定性认证加密标准（RFC 5297）。",
    "aes-256-xts": "IEEE 1619 / NIST SP 800-38E 全盘/存储加密主力标准（BitLocker / FileVault / LUKS）。",
    "aes-cbc": "NIST SP 800-38A 经典 CBC 模式（需配合 Encrypt-then-MAC 认证使用）。",
    "aes-ccm": "NIST SP 800-38C 主力认证加密标准，广泛应用于 Wi-Fi WPA2/WPA3、蓝牙 BLE 与 Zigbee。",
    "aes-cmac": "NIST SP 800-38B / RFC 4493 标准分组密码消息认证码（车联网/金融/3GPP）。",
    "aes-ctr": "NIST SP 800-38A 主力高速并行计数器加密模式。",
    "aes-eax": "ISO/IEC 19772 认证加密标准，结构简洁无专利限制。",
    "aes-gcm": "TLS 1.3、IPsec、SSH 与现代 Web 通信绝对主力认证加密标准（NIST SP 800-38D）。",
    "aes-gcm-siv": "RFC 8452 抗 Nonce 误用认证加密主流标准，云 KMS 与现代密钥系统广泛采用。",
    "aes-gcm-siv-256": "RFC 8452 256-bit 抗 Nonce 误用与抗 Grover 量子高安全标准。",
    "aes-gmac": "NIST SP 800-38D 基于 GHASH 的高速消息认证标准。",
    "aes-kw": "NIST SP 800-38F / RFC 3394 标准密钥封装（Key Wrap）算法，HSM/KMS 常用。",
    "aes-kwp": "NIST SP 800-38F / RFC 5649 支持任意长度填充的标准密钥封装算法。",
    "aes-siv": "RFC 5297 抗 Nonce 误用确定性 AEAD 标准。",
    "aes-xts": "NIST SP 800-38E / IEEE 1619 磁盘扇区加密主力标准。",
    "ocb3": "RFC 7253 / ISO/IEC 19772 单遍高性能认证加密标准，CAESAR 最终入选组合。",
    "ghash": "AES-GCM 底层核心 GF(2^128) 泛哈希认证组件（NIST SP 800-38D）。",
    "polyval": "AES-GCM-SIV 与 HCTR2 核心底层泛哈希组件（RFC 8452）。",
    # ChaCha / Poly1305
    "chacha20": "IETF RFC 8439 主力软件高速流密码，无 AES-NI 硬件时首选，广泛用于 TLS/WireGuard/SSH。",
    "chacha20-poly1305": "TLS 1.3 / QUIC / WireGuard / SSH 核心主力 AEAD 标准（RFC 8439）。",
    "xchacha20": "192-bit 扩展 Nonce 流密码，libsodium/现代应用广泛部署避免随机 Nonce 碰撞。",
    "xchacha20-poly1305": "192-bit 安全随机 Nonce AEAD 工业主力方案（libsodium / Age / Tink）。",
    "hchacha20": "XChaCha20 核心子密钥派生函数，现代加密库广泛使用。",
    "poly1305": "RFC 8439 核心一次性高速素域消息认证码（搭配 ChaCha20）。",
    # SHA-2 / SHA-3 / BLAKE / KDF / MAC
    "sha224": "NIST FIPS 180-4 SHA-2 家族现行哈希标准。",
    "sha256": "全球最广泛部署的密码哈希标准（FIPS 180-4），支撑 TLS、数字签名、区块链与代码校验。",
    "sha384": "NIST FIPS 180-4 截断 384-bit SHA-2 标准，TLS 1.3 与 CNSA 2.0 常用。",
    "sha512": "NIST FIPS 180-4 64-bit 平台高速高安全哈希标准。",
    "sha512-224": "FIPS 180-4 抗长度扩展 64-bit 优化哈希标准。",
    "sha512-256": "FIPS 180-4 抗长度扩展 256-bit 哈希标准。",
    "sha3": "NIST FIPS 202 新一代海绵结构哈希标准（Keccak），抗长度扩展攻击。",
    "sha3-224": "FIPS 202 SHA-3 224-bit 标准哈希。",
    "sha3-384": "FIPS 202 SHA-3 384-bit 标准哈希。",
    "sha3-512": "FIPS 202 SHA-3 512-bit 高安全裕度哈希标准。",
    "shake128": "FIPS 202 可扩展输出函数（XOF），后量子标准 ML-KEM/ML-DSA 核心基础组件。",
    "shake256": "FIPS 202 256-bit 安全级别 XOF，NIST 后量子密码（PQC）核心基础组件。",
    "cshake": "NIST SP 800-185 域分离可定制 XOF 标准。",
    "kmac": "NIST SP 800-185 基于 Keccak 的标准密钥认证码与 PRF。",
    "kmac-xof128": "NIST SP 800-185 128-bit 可扩展输出认证标准。",
    "kmac-xof256": "NIST SP 800-185 256-bit 后量子级可扩展输出认证标准。",
    "blake2b": "RFC 7693 64-bit 平台主力高速哈希标准（WireGuard / Argon2 / libsodium）。",
    "blake2b-mac": "RFC 7693 原生密钥模式高速 MAC，无需 HMAC 双重嵌套。",
    "blake2s": "RFC 7693 32-bit/嵌入式高速哈希标准（WireGuard / 轻量协议常用）。",
    "blake2s-mac": "RFC 7693 32-bit 原生密钥高速认证码。",
    "blake3": "现代树形并行高速加密哈希标准，兼具极致吞吐、原生密钥模式与 XOF。",
    "blake3-kdf": "BLAKE3 原生上下文域分离密钥派生模式。",
    "blake3-keyed": "BLAKE3 原生 256-bit 密钥高速 MAC 模式。",
    "siphash": "短消息抗哈希洪水（HashDoS）事实标准 PRF（Python/Rust/Linux 内核默认哈希表算法）。",
    "hmac-sha224": "RFC 2104 / FIPS 198-1 现行标准 HMAC。",
    "hmac-sha256": "TLS / JWT / API 鉴权 / 云签名最常用的标准消息认证码。",
    "hmac-sha384": "高安全级别 TLS 1.3 / 政府通信常用 HMAC 标准。",
    "hmac-sha512": "64-bit 平台高安全级别主力 HMAC 标准。",
    "hmac-sha512-256": "基于 SHA-512/256 的现行 HMAC 标准。",
    "hmac-sha3": "基于 FIPS 202 SHA3-256 的现代 HMAC 标准。",
    "hmac-sha3-224": "基于 SHA3-224 的现行 HMAC 标准。",
    "hmac-sha3-384": "基于 SHA3-384 的高安全 HMAC 标准。",
    "hmac-sha3-512": "基于 SHA3-512 的 512-bit 级 HMAC 标准。",
    "hmac-blake2b": "搭配 BLAKE2b 的标准 HMAC 构造。",
    "hmac-blake2s": "搭配 BLAKE2s 的标准 HMAC 构造。",
    "hkdf-sha224": "RFC 5869 基于 SHA-224 的标准密钥派生函数。",
    "hkdf-sha256": "TLS 1.3 / Noise / Signal / HPKE 最核心主力密钥派生标准（RFC 5869）。",
    "hkdf-sha384": "TLS 1.3 高安全套件主力密钥派生标准（RFC 5869）。",
    "hkdf-sha512": "高安全密钥派生标准（RFC 5869）。",
    "hkdf-sha512-256": "基于 SHA-512/256 的 RFC 5869 密钥派生。",
    "hkdf-sha3-256": "基于 SHA3-256 的后量子友好密钥派生。",
    "hkdf-sha3-512": "基于 SHA3-512 的高安全密钥派生。",
    "hkdf-blake2b": "基于 BLAKE2b 的高性能密钥派生。",
    "hkdf-blake2s": "基于 BLAKE2s 的轻量高性能密钥派生。",
    "pbkdf2-sha224": "NIST SP 800-132 / RFC 8018 口令派生标准。",
    "pbkdf2-sha256": "RFC 8018 / NIST SP 800-132 广泛兼容的口令派生标准（企业/合规定期使用）。",
    "pbkdf2-sha384": "RFC 8018 高摘要长度口令派生标准。",
    "pbkdf2-sha512": "RFC 8018 64-bit 平台常用口令派生标准。",
    "pbkdf2-sha512-256": "基于 SHA-512/256 的 RFC 8018 口令派生。",
    "pbkdf2-sha3-256": "基于 SHA3-256 的口令派生标准。",
    "pbkdf2-sha3-512": "基于 SHA3-512 的口令派生标准。",
    "pbkdf2-blake2b": "基于 BLAKE2b 的口令派生。",
    "pbkdf2-blake2s": "基于 BLAKE2s 的口令派生。",
    "kbkdf-cmac": "NIST SP 800-108 基于 CMAC 的硬件/HSM 标准密钥派生函数。",
    "kbkdf-ctr": "NIST SP 800-108 计数器模式主力标准密钥派生函数。",
    "kbkdf-dpi": "NIST SP 800-108 双流水线标准密钥派生函数。",
    "kbkdf-fb": "NIST SP 800-108 反馈模式标准密钥派生函数。",
    "argon2": "PHC 竞赛冠军与 RFC 9106 现代口令哈希/KDF 绝对首选标准（抗 GPU/ASIC 内存困难）。",
    "scrypt": "RFC 7914 内存困难口令哈希主力标准，广泛应用于密钥库与加密货币。",
    # China GM (国密)
    "sm4": "中国商用密码主力分组标准（GB/T 32907 / ISO/IEC 18033-3），金融、政务、TLCP 全栈广泛部署。",
    "sm4-cbc": "国密 SM4-CBC 经典工作模式（GB/T 17964）。",
    "sm4-ccm": "国密 SM4-CCM 认证加密标准（RFC 8998 TLS 1.3 国密套件）。",
    "sm4-cmac": "国密 SM4-CMAC 标准消息认证码。",
    "sm4-ctr": "国密 SM4-CTR 并行加密工作模式。",
    "sm4-eax": "国密 SM4-EAX 认证加密模式。",
    "sm4-gcm": "国密 SM4-GCM 认证加密主力标准（RFC 8998 TLS 1.3 / 政务云/金融通信核心）。",
    "sm4-gcm-siv": "国密 SM4 抗 Nonce 误用认证加密方案，兼具国密合规与高鲁棒性。",
    "sm4-gmac": "国密 SM4-GMAC 高速消息认证模式。",
    "sm4-kw": "国密 SM4 密钥封装（Key Wrap）模式，用于国密 KMS/HSM。",
    "sm4-ocb": "国密 SM4-OCB3 单遍高性能认证加密模式。",
    "sm4-siv": "国密 SM4-SIV 抗 Nonce 误用确定性认证加密。",
    "sm4-xts": "国密 SM4-XTS 全盘与存储加密主力标准。",
    "sm3": "中国商用密码主力哈希标准（GB/T 32905 / ISO/IEC 10118-3），金融/政务/国密 TLS 核心。",
    "hmac-sm3": "国密 HMAC-SM3 认证码标准，广泛用于国密 TLS/VPN/金融报文。",
    "hkdf-sm3": "国密 HKDF-SM3 密钥派生标准（RFC 8998 TLS 1.3 国密套件）。",
    "pbkdf2-sm3": "国密 PBKDF2-SM3 口令密钥派生标准。",
    "zuc": "中国祖冲之序列密码与 3GPP 4G/5G 国际标准（128-EEA3），全球移动通信主力标准。",
    "zuc-256": "面向 5G/6G 后量子演进的 256-bit 祖冲之标准流密码。",
    "zuc-eia3": "3GPP 4G/5G 国际完整性保护标准（128-EIA3）。",
    # 3GPP & National Active Standards
    "snow-3g": "3GPP 3G/4G/5G 国际主力通信加密标准（UEA2 / EEA1）。",
    "snow-3g-uia2": "3GPP 3G/4G/5G 国际通信完整性认证标准（UIA2 / EIA1）。",
    "snow-v": "面向 5G 超高速空口通信设计的 256-bit AES-round 流密码标准。",
    "snow-v-gcm": "5G 高速认证加密模式（SNOW-V + GHASH）。",
    "camellia": "ISO/IEC 18033-3 / CRYPTREC / NESSIE 日本与国际标准 128-bit 分组密码。",
    "camellia-cbc": "Camellia 标准 CBC 加密模式（RFC 3713）。",
    "camellia-ccm": "Camellia-CCM 认证加密模式。",
    "camellia-cmac": "Camellia-CMAC 标准消息认证码。",
    "camellia-ctr": "Camellia-CTR 标准并行模式。",
    "camellia-gcm": "Camellia-GCM 认证加密标准（TLS 套件支持）。",
    "camellia-ocb": "Camellia-OCB3 单遍认证加密模式。",
    "camellia-xts": "Camellia-XTS 存储加密模式。",
    "aria": "韩国国家标准 KS X 1213 / RFC 5794 / ISO/IEC 18033-3 128-bit 分组密码。",
    "aria-cbc": "ARIA 标准 CBC 模式。",
    "aria-ccm": "ARIA-CCM 认证加密模式（RFC 6209）。",
    "aria-cmac": "ARIA-CMAC 标准消息认证码。",
    "aria-ctr": "ARIA-CTR 并行加密模式。",
    "aria-gcm": "ARIA-GCM 认证加密标准（RFC 6209 / TLS 支持）。",
    "aria-ocb": "ARIA-OCB3 单遍认证加密模式。",
    "aria-xts": "ARIA-XTS 存储加密模式。",
    "seed": "韩国国家标准 TTAS.KO-12.0004 / ISO/IEC 18033-3 / RFC 4269 分组密码。",
    "seed-cbc": "SEED 标准 CBC 加密模式（RFC 4269）。",
    "seed-cmac": "SEED-CMAC 认证码模式。",
    "seed-ctr": "SEED-CTR 并行加密模式。",
    "seed-gcm": "SEED-GCM 认证加密模式。",
    "kuznyechik": "俄罗斯联邦国家标准 GOST R 34.12-2015（128-bit 主力分组密码）。",
    "kuznyechik-cbc": "GOST R 34.13-2015 Kuznyechik CBC 标准模式。",
    "kuznyechik-cmac": "GOST R 34.13-2015 Kuznyechik OMAC/CMAC 标准认证模式。",
    "kuznyechik-ctr": "GOST R 34.13-2015 Kuznyechik CTR 标准加密模式。",
    "kuznyechik-mgm": "RFC 9058 Kuznyechik MGM 现代认证加密标准。",
    "magma": "俄罗斯联邦国家标准 GOST R 34.12-2015（64-bit 兼容标准，新场景优先 Kuznyechik）。",
    "magma-cbc": "GOST R 34.13-2015 Magma CBC 模式。",
    "magma-cmac": "GOST R 34.13-2015 Magma OMAC/CMAC 模式。",
    "magma-ctr": "GOST R 34.13-2015 Magma CTR 模式。",
    "magma-mgm": "RFC 9058 Magma MGM 认证加密模式。",
    "belt": "白俄罗斯国家标准 STB 34.101.31 256-bit 密钥分组密码。",
    "streebog": "俄罗斯国家标准 GOST R 34.11-2012 / RFC 6986 256/512-bit 哈希标准。",
    "hmac-streebog": "基于 Streebog 的 GOST 标准 HMAC。",
    "lsh": "韩国国家标准 KS X 3262 高速 SIMD 哈希标准。",
}

# 3. Hot / Frontier Research & New Standards (2020–2026)
HOT_CIPHERS: Dict[str, str] = {
    # NIST SP 800-232 Ascon & LWC Finalists
    "ascon": "NIST 轻量级密码标准竞赛冠军（NIST SP 800-232）与 CAESAR 胜出者，当前全球最热门轻量密码。",
    "ascon-aead128": "NIST SP 800-232（2025）正式定稿主力轻量级认证加密标准，物联网/嵌入式新世代核心。",
    "ascon-80pq": "Ascon 160-bit 抗量子密钥变体，后量子轻量级认证加密研究热点。",
    "ascon-hash256": "NIST SP 800-232（2025）正式轻量级 256-bit 哈希标准。",
    "ascon-xof": "Ascon 可扩展输出函数，轻量级海绵分析高频研究对象。",
    "ascon-xof128": "NIST SP 800-232（2025）正式轻量级 XOF 标准。",
    "ascon-cxof128": "NIST SP 800-232（2025）正式可定制域分离轻量 XOF 标准。",
    "ascon-mac": "Ascon 轻量级消息认证码，受广泛侧信道与伪造边界研究。",
    "ascon-prf": "Ascon 轻量级伪随机函数。",
    "ascon-prfshort": "Ascon 短输入低延迟轻量级 PRF。",
    "gift-cofb": "NIST LWC 决赛代表算法（GIFTb-128 + COFB），硬件面积效率与密码分析热点。",
    "sparkle": "NIST LWC 决赛 ARX 置换族（Alzette 驱动），软件轻量级速度标杆与分析热点。",
    "esch256": "NIST LWC 决赛 Sparkle 256-bit 轻量哈希，ARX 海绵分析热门靶标。",
    "esch384": "NIST LWC 决赛 Sparkle 384-bit 高安全哈希。",
    "schwaemm": "NIST LWC 决赛 Sparkle 驱动轻量级 AEAD。",
    "romulus": "NIST LWC 决赛唯一基于可调分组密码（Skinny-128-384+）的纵深防御 AEAD 族。",
    "romulus-h": "NIST LWC 决赛 Romulus-H 256-bit 双分组压密哈希，2024–2026 原像分析热点。",
    "romulus-m": "NIST LWC 决赛抗 Nonce 误用轻量级 AEAD（Romulus-M）。",
    "xoodyak": "NIST LWC 决赛 Cyclist 海绵套件（Keccak 团队设计），立方与代数分析热点。",
    "xoodyak-aead": "Xoodyak 认证加密模式，Keccak/Xoodoo 家族轻量代表。",
    "xoodoo": "384-bit 轻量级置换（Xoodyak 底层），差分/线性/积分分析高频研究对象。",
    "tinyjambu": "NIST LWC 决赛超小硬件面积 NLFSR 认证加密，立方与非线性逼近研究热点。",
    "tinyjambu-256": "NIST LWC 决赛 TinyJAMBU 256-bit 后量子密钥变体。",
    "isap": "NIST LWC 决赛抗侧信道（DPA/故障）重密钥轻量级 AEAD 标杆。",
    "isap-k-128a": "NIST LWC 决赛 Keccak-p[400] 驱动抗侧信道轻量级 AEAD。",
    "photon-beetle": "NIST LWC 决赛 PHOTON 海绵驱动极低开销认证加密。",
    "elephant": "NIST LWC 决赛无逆置换并行轻量级 AEAD（Spongent/Keccak）。",
    "grain-128aead": "NIST LWC 决赛唯一流密码架构轻量级认证加密。",
    # ZK / STARK / FHE / MPC Arithmetization-Oriented Frontier
    "poseidon": "ZK-SNARK/STARK 生态部署最广的算术友好海绵哈希（Filecoin/StarkNet/Plonk）。",
    "poseidon2": "新一代 ZK 算术友好置换（2023），高效内部线性层，Plonky3/ZK-Rollup 当前绝对热点。",
    "poseidon2-babybear": "RISC Zero / SP1 / Plonky3 核心 31-bit BabyBear 素域 Poseidon2 实例（2024–2026 顶流）。",
    "anemoi": "CRYPTO 2023 Flystel 算术友好置换，当前 ZK 代数/Gröbner 分析顶流靶标。",
    "rescue-prime": "STARK 生态经典 Marvellus 算术友好海绵哈希，持续受代数分析关注。",
    "rescue-xlix": "Rescue 优化变体，面向高效 ZK 电路验证。",
    "tip5": "Triton VM / Goldilocks 素域查找表+幂次混合 ZK 哈希，2023–2026 前沿分析热点。",
    "monolith": "EUROCRYPT 2024 超高速查找表驱动 ZK 哈希，2024–2026 前沿热点。",
    "griffin": "CRYPTO 2023 Hornet 结构算术友好置换，Gröbner/FreeLunch 代数攻击热点。",
    "reinforced-concrete": "CCS 2022 首个融合查找表与素域的快速 ZK 哈希。",
    "arion": "CCS 2023 广义三角网络（GTDS）算术友好哈希，2024–2026 代数分析热点。",
    "grendel": "基于 Legendre 符号的算术友好 ZK 置换，数论特征区分前沿靶标。",
    "hydra": "EUROCRYPT 2023 面向 MPC 的高速算术友好 PRF。",
    "neptune": "Poseidon 团队改进的低深度多分支 ZK 置换。",
    "pasta": "面向全同态加密（FHE）混合同态解密的高效流密码前沿。",
    "ciminion": "EUROCRYPT 2021 面向 MPC 的低乘法复杂度 Toffoli 素域对称原语。",
    "lowmc": "EUROCRYPT 2015 FHE/MPC/后量子签名（Picnic）核心靶标，高阶差分/代数分析顶流。",
    "mimc": "ASIACRYPT 2016 算术友好密码奠基之作，ZK 代数与高阶差分基准热点。",
    "gmimc": "广义 Feistel 算术友好密码，持续用于 ZK 代数复杂度对照。",
    # 2022–2026 Ultra-Low-Latency TBC / Wide-Block / High-Speed AEAD / 6G Frontier
    "vistrutah": "IACR ToSC 2025 256-bit 宽分组 AES-based 可调分组密码前沿。",
    "chilow": "EUROCRYPT 2025 超低延迟 32-bit 二次 Chi 硬件代码加密与指针认证前沿 TBC。",
    "chichi": "EUROCRYPT 2025 超低延迟 64-bit 二次 Chi 硬件指针认证 PRF 前沿。",
    "qarmav2": "ToSC 2023 ARM PAC 指针认证新一代反射式超低延迟 TBC（QARMA 全面升级版）。",
    "qarmav2-128": "ToSC 2023 128-bit 分组 / 256-bit 密钥后量子超低延迟 TBC。",
    "qarma64": "ARMv8.3-A 指针认证（PAC）实际部署的超低延迟反射式 TBC，顶会分析热点。",
    "qarma128": "128-bit 反射式超低延迟 TBC，2023–2026 中间相遇/不可能差分分析热点。",
    "princev2": "SAC 2020 PRINCE 安全性全面强化升级版超低延迟反射式密码。",
    "orthros": "ToSC 2021 双分支叠加超低延迟 PRF，近年广受差分/积分/不可区分性分析。",
    "bipbip": "TCHES 2023 24-bit 微型超低延迟指针认证 TBC，2024–2026 前沿靶标。",
    "scarf": "EUROCRYPT 2023 10-bit 缓存随机化超低延迟微型 TBC，2024–2026 前沿靶标。",
    "hctr2": "NIST 宽分组加密标准候选主力方案（基于 AES+POLYVAL），磁盘/存储加密新星。",
    "hctr2-256": "AES-256 驱动的后量子宽分组 HCTR2 加密方案。",
    "xaes-256-gcm": "NIST/Go/FiloSottile 2024 扩展 192-bit Nonce 的 FIPS 兼容 AES-256-GCM 热门新方案。",
    "rocca": "ToSC 2021 面向 6G 超百 Gbps 吞吐的 AES-round 高速 AEAD 前沿。",
    "rocca-s": "ToSC 2023 256-bit 后量子 6G 超高速 AEAD 升级版（Rocca-S）。",
    "aegis-128x2": "CFRG 标准化推进中的 2-lane SIMD 超高速 AEGIS 认证加密。",
    "aegis-128x4": "CFRG 标准化推进中的 4-lane AVX-512 超高速 AEGIS 认证加密。",
    "aegis-256": "CFRG 256-bit 后量子高速 AEGIS 认证加密标准草案。",
    "snow-vi": "ToSC 2022 面向 5G/6G 后量子演进的 256-bit AES-FSM 高速流密码。",
    "turboshake": "RFC 9861（2025）12 轮高速 Keccak XOF 新标准，兼顾速度与安全裕度。",
    "turboshake256": "RFC 9861（2025）256-bit 后量子安全级高速 XOF 新标准。",
    "kangarootwelve": "RFC 9861（2025）树形并行 TurboSHAKE 高速哈希标准。",
    "saturnin": "ToSC 2020 256-bit 宽分组后量子轻量级 SPN 套件，超 S 盒与量子分析热点。",
    "forkskinny": "ASIACRYPT 2019 分叉加密（Forkcipher）代表设计，2023–2026 分析热点。",
    "spook": "NIST LWC 第二轮抗侧信道代表（Clyde-128 + Shadow），掩码/LS-design 分析热点。",
    "deoxys-bc": "CAESAR 纵深防御冠军底层 TWEAKEY 密码，相关调柄自动搜索顶流基准。",
    "deoxys-i": "TWEAKEY 驱动的高速单遍认证加密。",
    "deoxys-ii": "CAESAR 纵深防御竞赛冠军（抗 Nonce 误用），TWEAKEY AEAD 标杆。",
    "colm": "CAESAR 纵深防御决赛全在线双层 AES 抗误用 AEAD，持续受承诺安全研究关注。",
    "aez": "鲁棒/任意扩展长度抗误用 AEAD 代表设计，持续受宽分组模式分析关注。",
    "alzette": "CRYPTO 2020 64-bit ARX S 盒（Sparkle 核心），ARX 自动化求解热点。",
    "speedy": "TCHES 2021 面向 CMOS 极低门延迟的 192-bit 6-bit S 盒密码，2023–2026 分析热点。",
    # Flagship Cryptanalysis Benchmark Targets
    "present": "ISO/IEC 29192-2 轻量级分组密码里程碑，全球自动化差分/线性/SAT 建模最经典基准。",
    "skinny": "CRYPTO 2016 TWEAKEY 轻量级分组密码之王，近年顶会密码分析论文数量最高原语之一。",
    "gift": "CHES 2017 修正 PRESENT 缺陷的新一代位片轻量 SPN，自动化搜索与 LWC 核心靶标。",
    "speck": "NSA 轻量级 ARX 分组密码族，神经区分器（Gohr CRYPTO 2019）与 ARX SAT/SMT 顶流基准。",
    "simon": "NSA 轻量级 AND-RX 硬件密码族，AND-RX 自动化建模与旋转异或分析核心基准。",
    "craft": "ToSC 2019 抗故障注入可调轻量级密码，TWEAKEY 与故障分析双热点。",
    "warp": "SAC 2020 32 分支轻量广义 Feistel 密码，2022–2026 GFN 自动化分析核心热点。",
}

# 4. Legacy / Historical Finalists & Superseded Modes
LEGACY_CIPHERS: Dict[str, str] = {
    "twofish": "AES 竞赛决赛五强（Schneier 等），安全性稳健但生态已被 AES 全面主导。",
    "twofish-cbc": "Twofish 历史 CBC 模式（PGP/遗留兼容）。",
    "twofish-ctr": "Twofish 历史 CTR 模式。",
    "twofish-gcm": "Twofish-GCM 历史认证加密组合。",
    "serpent": "AES 竞赛决赛五强（安全裕度极高但软件速度慢于 AES-NI）。",
    "serpent-cbc": "Serpent 历史 CBC 模式。",
    "serpent-ctr": "Serpent 历史 CTR 模式。",
    "serpent-gcm": "Serpent-GCM 历史认证加密组合。",
    "rc5": "Rivest 经典数据依赖循环移位分组密码，历史研究意义大于生产部署。",
    "rc6": "AES 竞赛决赛五强（整数乘法驱动），已被 AES 取代。",
    "rijndael-256": "AES 原始提交的 256-bit 宽分组版本（未纳入 FIPS 197，作宽分组历史对照）。",
    "safer": "Massey 设计的经典 PHT 扩散层密码，影响深远的历史设计。",
    "khazad": "NESSIE 64-bit 对合 SPN 遗留设计，受 64-bit 分组长度限制。",
    "anubis": "NESSIE 128-bit 对合 SPN 遗留设计，AES 同门设计者作品。",
    "noekeon": "NESSIE 候选无密钥编排 128-bit SPN，影响现代位片设计但未标准化。",
    "ripemd160": "ISO/IEC 10118-3 160-bit 历史哈希（比特币早期地址兼容），新系统推荐 SHA-256/SHA-3。",
    "hmac-ripemd160": "基于历史 RIPEMD-160 的旧认证码。",
    "tiger": "早期面向 64-bit 平台设计的 192-bit 历史哈希，已被 SHA-2/BLAKE2 取代。",
    "whirlpool": "ISO/IEC 10118-3 基于类 AES 压缩函数的 512-bit 历史哈希（软件较慢）。",
    "groestl": "SHA-3 竞赛决赛五强（类 AES 宽轨迹哈希），Rebound 攻击经典研究对象。",
    "jh": "SHA-3 竞赛决赛五强（双射压缩函数哈希），经典历史候选。",
    "skein": "SHA-3 竞赛决赛五强（基于 Threefish ARX 哈希），经典历史候选。",
    "threefish": "Skein 底层 256/512-bit 大分组 ARX 可调分组密码，历史经典设计。",
    "threefish-1024": "Threefish 1024-bit 超宽分组 ARX 可调密码。",
    "salsa20": "eSTREAM 软件组胜出者，已被同作者改进的 ChaCha20（RFC 8439）广泛取代。",
    "salsa20-12": "eSTREAM 12 轮 Salsa20 历史版本。",
    "xsalsa20": "192-bit Nonce 扩展版 Salsa20（NaCl 早期），现代库已迁移至 XChaCha20。",
    "hsalsa20": "XSalsa20 子密钥派生历史组件，已被 HChaCha20 取代。",
    "hc128": "eSTREAM 软件组胜出者（大 S 盒查表流密码），已被 ChaCha20 取代。",
    "rabbit": "eSTREAM 软件组胜出者（RFC 4503），历史高速流密码。",
    "sosemanuk": "eSTREAM 软件组胜出者，历史流密码标准。",
    "mickey": "eSTREAM 硬件组胜出者，历史硬件流密码。",
    "trivium": "ISO/IEC 29192-3 / eSTREAM 硬件组经典 80-bit 流密码（立方攻击经典基准，密钥 80-bit 偏短）。",
    "grain-128": "eSTREAM 硬件家族 128-bit 旧版，已被 Grain-128AEAD 取代。",
    "xtea": "TEA 的修正版 64-bit 分组密码，受 64-bit 分组限制仅用于遗留/教学。",
    "shacal2": "NESSIE 选定基于 SHA-256 压缩函数的 256-bit 分组密码，历史经典设计。",
    "acorn": "CAESAR 轻量级最终组合算法，现多被 NIST 正式标准 Ascon 取代。",
    "aegis": "AEGIS-128L（CAESAR 高速胜出者），正逐步演进至 CFRG AEGIS-128X2/X4。",
    "aegis-128": "CAESAR 高速认证加密初版，正演进至 AEGIS-128L / AEGIS-128X4。",
    "aes-ff1": "NIST SP 800-38G 格式保留加密（FPE），因小域风险 NIST 持续收紧参数约束。",
    "chacha8": "8 轮极速缩减版 ChaCha（非 RFC 8439 全 20 轮，仅用于特定非高危场景）。",
    "chacha12": "12 轮高速版 ChaCha，兼顾速度但主流标准采用 20 轮 ChaCha20。",
    "aes-ofb": "NIST SP 800-38A 旧式输出反馈模式，现代协议优先使用 CTR/GCM。",
    "aes-cfb": "NIST SP 800-38A 旧式密文反馈模式，现代协议优先使用 CTR/GCM。",
    "aes-cbc-cts": "NIST SP 800-38A 密文窃取旧扩展模式，主要见于 Kerberos 兼容。",
    "sm4-ofb": "国密 SM4 旧式 OFB 反馈模式，新系统推荐 SM4-GCM / SM4-CTR。",
    "sm4-cfb": "国密 SM4 旧式 CFB 反馈模式，新系统推荐 SM4-GCM / SM4-CTR。",
    "sm4-cbc-cts": "国密 SM4 密文窃取兼容模式。",
    "aria-ofb": "ARIA 旧式 OFB 模式。",
    "aria-cfb": "ARIA 旧式 CFB 模式。",
    "camellia-ofb": "Camellia 旧式 OFB 模式。",
    "camellia-cfb": "Camellia 旧式 CFB 模式。",
    "kuznyechik-ofb": "GOST Kuznyechik 旧式 OFB 模式。",
    "kuznyechik-cfb": "GOST Kuznyechik 旧式 CFB 模式。",
    "magma-ofb": "GOST Magma 旧式 OFB 模式。",
    "magma-cfb": "GOST Magma 旧式 CFB 模式。",
}

# 5. Academic / Lightweight Benchmark Specific Notes (fallback for unlisted academic ciphers is automatic)
ACADEMIC_NOTES: Dict[str, str] = {
    "clefia": "ISO/IEC 29192-2 128-bit 广义 Feistel 轻量标准（Sony），GFN 扩散与不可能差分经典研究对象。",
    "lblock": "ACNS 2011 经典 64-bit 轻量级 Feistel 密码，自动化差分/不可能差分建模常用基准。",
    "twine": "SAC 2012 16 分支半字节广义 Feistel 密码，GFN 密钥恢复与中间相遇经典基准。",
    "piccolo": "CHES 2011 经典超轻量广义 Feistel 密码，密钥编排与不可能差分分析基准。",
    "mibs": "CANS 2009 轻量级 Feistel 密码，常用于 SAT/MILP 自动化建模对比。",
    "led": "CHES 2011 无密钥编排 Even-Mansour 类 AES 轻量密码，超 S 盒与滑移分析经典基准。",
    "klein": "RFIDSec 2011 轻量级 SPN，截断差分与可分性积分分析基准。",
    "midori": "ASIACRYPT 2015 低能耗 64/128-bit SPN，非线性不变子空间攻击经典研究对象。",
    "mantis": "CRYPTO 2016 超低延迟反射式可调分组密码（QARMA 同期），TWEAKEY 经典基准。",
    "prince": "ASIACRYPT 2012 首个单周期超低延迟反射式密码，开启低延迟密码研究浪潮（升级版为 PRINCEv2）。",
    "rectangle": "Sci. China Inf. Sci. 2015 位片轻量级 SPN，软硬件均衡分析经典基准。",
    "pride": "CRYPTO 2014 面向 8-bit 微控制器的轻量级 SPN，线性层分支数优化经典代表。",
    "joltik": "CAESAR 候选 64-bit TWEAKEY 轻量密码（Deoxys 同门），调柄自动化搜索基准。",
    "kiasu-bc": "CAESAR 候选基于 AES 调柄扩展的 TBC，相关调柄分析教学基准。",
    "hight": "ISO/IEC 18033-3 / CHES 2006 轻量级 64-bit ARX 广义 Feistel 密码。",
    "lea": "ISO/IEC 29192-2 / WISA 2013 韩国 128-bit 高速软件 ARX 轻量分组密码。",
    "cham": "ICISC 2017 超轻量无状态密钥编排 ARX 密码，相关密钥分析经典基准。",
    "sparx": "ASIACRYPT 2016 首个具备可证明抗差分/线性上界的 Long-Trail ARX 密码族。",
    "simeck": "CHES 2015 融合 SIMON 与 SPECK 硬件优势的轻量级 AND-RX 密码。",
    "katan": "CHES 2009 极小硬件门数位级移位寄存器轻量密码，立方与 Meet-in-the-Middle 基准。",
    "lilliput": "SAC 2015 轻量级扩展广义 Feistel 密码，GFN 密钥恢复分析基准。",
    "roadrunner": "LightSec 2015 面向 8-bit CPU 的位片 Feistel 轻量密码。",
    "pyjamask": "NIST LWC 第二轮抗侧信道掩码友好轻量分组密码。",
    "photon": "ISO/IEC 29192-5 / CRYPTO 2011 轻量级海绵哈希家族（PHOTON-Beetle 底层）。",
    "spongent": "ISO/IEC 29192-5 / CHES 2011 基于 PRESENT 类置换的极轻量海绵哈希。",
    "subterranean": "NIST LWC 第二轮极低能耗 257-bit 单循环二次 Chi 轻量置换套件。",
    "chaskey": "ISO/IEC 29192-6 12 轮轻量级 ARX 消息认证码（基于 Even-Mansour）。",
    "haraka": "ToSC 2016 面向后量子哈希签名（SPHINCS+）优化的短输入 AES-NI 哈希。",
    "kreyvium": "ToSC 2016 面向全同态加密（FHE）低乘深优化的 128-bit Trivium 衍生流密码。",
    "lol": "面向 5G 高速通信的 AES-round/LFSR 混合流密码设计。",
    "halfsiphash": "32-bit 平台轻量短消息哈希表 PRF（Python/嵌入式场景）。",
    "siphash-1-3": "SipHash 1-3 高速轻量变体（安全裕度低于主流 SipHash-2-4）。",
    "siphash-4-8": "SipHash 4-8 保守高安全裕度变体。",
    "blake2x": "BLAKE2 可扩展输出（XOF）衍生规范，新系统多直接采用 BLAKE3 / SHAKE。",
    "blake2bp": "BLAKE2b 4 路树形并行变体，新场景多迁移至 BLAKE3。",
    "blake2sp": "BLAKE2s 8 路树形并行变体，新场景多迁移至 BLAKE3。",
    "parallelhash": "NIST SP 800-185 基于 cSHAKE 的大消息并行哈希规范。",
    "tuplehash": "NIST SP 800-185 无歧义元组编码哈希规范。",
}


def resolve_cipher_lifecycle(
    slug: str,
    *,
    explicit_status: Optional[str] = None,
    explicit_note: Optional[str] = None,
    year: Optional[int] = None,
) -> Dict[str, str]:
    """Return canonical lifecycle metadata (`lifecycle_status`, `lifecycle_note`, labels, css)."""
    sl = str(slug or "").strip().lower()
    st = str(explicit_status or "").strip().lower()
    note = str(explicit_note or "").strip()

    if st not in LIFECYCLE_META:
        if sl in DEPRECATED_CIPHERS:
            st = "deprecated"
            note = note or DEPRECATED_CIPHERS[sl]
        elif sl in COMMON_CIPHERS:
            st = "common"
            note = note or COMMON_CIPHERS[sl]
        elif sl in HOT_CIPHERS:
            st = "hot"
            note = note or HOT_CIPHERS[sl]
        elif sl in LEGACY_CIPHERS:
            st = "legacy"
            note = note or LEGACY_CIPHERS[sl]
        elif sl in ACADEMIC_NOTES:
            st = "academic"
            note = note or ACADEMIC_NOTES[sl]
        elif year is not None and int(year) >= 2022:
            st = "hot"
            note = note or f"{year} 年发布的前沿对称密码设计。"
        else:
            st = "academic"
            note = note or "学术界对称密码研究与自动化密码分析基准原语。"

    meta = LIFECYCLE_META[st]
    if not note:
        note = meta["summary"]
    return {
        "lifecycle_status": st,
        "lifecycle_note": note,
        "lifecycle_label": meta["label_zh"],
        "lifecycle_label_en": meta["label_en"],
        "lifecycle_badge": meta["badge_text"],
        "lifecycle_css": meta["css_class"],
        "lifecycle_search_tokens": meta["search_tokens"],
    }


def enrich_cipher_row(row: Dict[str, Any]) -> Dict[str, Any]:
    """Attach live badge/label/css fields onto a cipher dict without losing DB values."""
    info = resolve_cipher_lifecycle(
        str(row.get("slug") or ""),
        explicit_status=row.get("lifecycle_status"),
        explicit_note=row.get("lifecycle_note"),
        year=row.get("year"),
    )
    out = dict(row)
    out.update(info)
    return out


def summarize_lifecycle_counts(rows: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    counts: Dict[str, int] = {k: 0 for k in LIFECYCLE_ORDER}
    for r in rows:
        st = str(r.get("lifecycle_status") or "academic").lower()
        if st not in counts:
            st = "academic"
        counts[st] += 1
    return [
        {
            "code": code,
            "count": counts[code],
            **LIFECYCLE_META[code],
        }
        for code in LIFECYCLE_ORDER
    ]
