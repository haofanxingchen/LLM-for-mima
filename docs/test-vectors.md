# 测试向量清单（自动生成）

> 共 118 组，已验证 118 组。由 `scripts/test_vector_report.py` 生成。

| 算法 | 变体 | Key | Plaintext / Message | Ciphertext / Digest | 来源 | 状态 |
| --- | --- | --- | --- | --- | --- | --- |
| aes | AES-128 | `000102030405060708090a0b0c0d0e0f` | `00112233445566778899aabbccddeeff` | `69c4e0d86a7b0430d8cdb78070b4c55a` | FIPS-197 Appendix C.1 | ✅ |
| aes | AES-128 | `00000000000000000000000000000000` | `00000000000000000000000000000000` | `66e94bd4ef8a2c3b884cfa59ca342b2e` | NIST AES known-answer test | ✅ |
| alzette | Alzette-A_c | `b7e15162` | `0000000000000000` | `44dd4de9e5581f2d` | SPARKLE specification Algorithm 2.4 | ✅ |
| alzette | Alzette-A_c | `b7e15162` | `0123456789abcdef` | `a5b649c9334b82a5` | SPARKLE specification Algorithm 2.4 | ✅ |
| ascon | Ascon-128 | `000102030405060708090a0b0c0d0e0f` | `-` | `e355159f292911f794cb1432a0103a8a` | Ascon v1.2 LWC KAT | ✅ |
| ascon | Ascon-128 | `000102030405060708090a0b0c0d0e0f` | `00` | `bc18c3f4e39eca7222490d967c79bffc92` | Ascon v1.2 LWC KAT | ✅ |
| ascon | Ascon-128a | `000102030405060708090a0b0c0d0e0f` | `-` | `7a834e6f09210957067b10fd831f0078` | Ascon v1.2 LWC KAT | ✅ |
| ascon | Ascon-128a | `000102030405060708090a0b0c0d0e0f` | `00` | `6e652b55bfdc8cad2ec43815b1666b1a3a` | Ascon v1.2 LWC KAT | ✅ |
| ascon | Ascon-Hash | `-` | `-` | `7346bc14f036e87ae03d0997913088f5f68411434b3cf8b54fa796a80d251f91` | Ascon v1.2 LWC KAT | ✅ |
| camellia | Camellia-128 | `0123456789abcdeffedcba9876543210` | `0123456789abcdeffedcba9876543210` | `67673138549669730857065648eabe43` | RFC 3713 Appendix A | ✅ |
| camellia | Camellia-192 | `0123456789abcdeffedcba98765432100011223344556677` | `0123456789abcdeffedcba9876543210` | `b4993401b3e996f84ee5cee7d79b09b9` | RFC 3713 Appendix A | ✅ |
| camellia | Camellia-256 | `0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff` | `0123456789abcdeffedcba9876543210` | `9acc237dff16d76c20ef7c919e3a7509` | RFC 3713 Appendix A | ✅ |
| chacha20 | ChaCha20 | `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` | `4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e` | `6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d` | RFC 8439 §2.4.2 | ✅ |
| chacha20 | ChaCha20 | `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` | `00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000` | `10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e` | RFC 8439 §2.3.2 block-function test vector | ✅ |
| cham | CHAM-128/128 | `000102030405060708090a0b0c0d0e0f` | `00112233445566778899aabbccddeeff` | `346074c3c50057b532ec648df7329348` | CHAM design paper / CASCADA test vector | ✅ |
| cham | CHAM-128/256 | `000102030405060708090a0b0c0d0e0ff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff` | `00112233445566778899aabbccddeeff` | `a0c899a85cd529c9380d67abc87a4f0c` | CHAM design paper / CASCADA test vector | ✅ |
| cham | CHAM-64/128 | `000102030405060708090a0b0c0d0e0f` | `0011223344556677` | `3c45bc63fadc4ebf` | CHAM design paper / CASCADA test vector | ✅ |
| clefia | CLEFIA-128 | `ffeeddccbbaa99887766554433221100` | `000102030405060708090a0b0c0d0e0f` | `de2bf2fd9b74aacdf1298555459494fd` | RFC 6114 Appendix A | ✅ |
| clefia | CLEFIA-192 | `ffeeddccbbaa99887766554433221100f0e0d0c0b0a09080` | `000102030405060708090a0b0c0d0e0f` | `e2482f649f028dc480dda184fde181ad` | RFC 6114 Appendix A | ✅ |
| clefia | CLEFIA-256 | `ffeeddccbbaa99887766554433221100f0e0d0c0b0a090807060504030201000` | `000102030405060708090a0b0c0d0e0f` | `a1397814289de80c10da46d1fa48b38a` | RFC 6114 Appendix A | ✅ |
| craft | CRAFT-64/128 | `27a6781a43f364bc916708d5fbb5aefe` | `5734f006d8d88a3e` | `a17d6bd4beeb996f` | CRAFT ToSC 2019 reference test vectors | ✅ |
| craft | CRAFT-64/128 | `00000000000000000000000000000000` | `0000000000000000` | `f630538883063100` | CRAFT ToSC 2019 reference test vectors | ✅ |
| des | DES | `133457799BBCDFF1` | `0123456789ABCDEF` | `85E813540F0AB405` | 经典 DES 示例（FIPS 46-3 / 教材常用） | ✅ |
| des | DES | `0E329232EA6D0D73` | `8787878787878787` | `0000000000000000` | FIPS 81 / classic DES known-answer example | ✅ |
| gift | GIFT-64 | `00000000000000000000000000000000` | `0000000000000000` | `f62bc3ef34f775ac` | GIFT official test vectors / URCA tests | ✅ |
| gift | GIFT-64 | `fedcba9876543210fedcba9876543210` | `fedcba9876543210` | `c1b71f66160ff587` | GIFT official test vectors / URCA tests | ✅ |
| gift | GIFT-64 | `bd91731eb6bc2713a1f9f6ffc75044e7` | `c450c7727a9b8a7d` | `e3272885fa94ba8b` | GIFT official test vectors / URCA tests | ✅ |
| gimli | Gimli-Hash | `-` | `-` | `b0634b2c0b082aedc5c0a2fe4ee3adcfc989ec05de6f00addb04b3aaac271f67` | Gimli corrected test vectors (authors) | ✅ |
| gimli | Gimli-Hash | `-` | `5468657265277320706c656e747920666f722074686520626f7468206f662075732c206d61792074686520626573742044776172662077696e2e` | `4afb3ff784c7ad6943d49cf5da79facfa7c4434e1ce44f5dd4b28f91a84d22c8` | Gimli corrected test vectors (authors) | ✅ |
| grain-128 | Grain-128 | `0123456789abcdef123456789abcdef0` | `00000000000000000000000000000000` | `afb5babfa8de896b4b9c6acaf7c4fbfd` | Grain-128 eSTREAM/reference vector | ✅ |
| grain-128 | Grain-128 | `80000000000000000000000000000000` | `00000000000000000000000000000000` | `c9e02c746a64b948e103677385ca0f96` | Grain-128 eSTREAM vector | ✅ |
| grain-128aead | Grain-128AEADv2 | `00000000000000000000000000000000` | `-` | `7137d5998c2de4a5` | Grain-128AEADv2 NIST LWC final test vector | ✅ |
| grain-128aead | Grain-128AEADv2 | `000102030405060708090a0b0c0d0e0f` | `00` | `21aaa5a068ea941db3` | Grain-128AEADv2 NIST LWC KAT | ✅ |
| hight | HIGHT | `00112233445566778899aabbccddeeff` | `0000000000000000` | `00f418aed94f03f2` | KISA HIGHT draft 5.1 | ✅ |
| hight | HIGHT | `ffeeddccbbaa99887766554433221100` | `0011223344556677` | `23ce9f72e543e6d8` | KISA HIGHT draft 5.2 | ✅ |
| lblock | LBlock-80 | `00000000000000000000` | `0000000000000000` | `c218185308e75bcd` | LBlock ACNS 2011 Appendix | ✅ |
| lblock | LBlock-80 | `0123456789abcdeffedc` | `0123456789abcdef` | `4b7179d8ebee0c26` | LBlock ACNS 2011 Appendix | ✅ |
| lea | LEA-128 | `0f1e2d3c4b5a69788796a5b4c3d2e1f0` | `101112131415161718191a1b1c1d1e1f` | `9fc84e3528c6c6185532c7a704648bfd` | LEA official test vector | ✅ |
| lea | LEA-192 | `0f1e2d3c4b5a69788796a5b4c3d2e1f0f0e1d2c3b4a59687` | `202122232425262728292a2b2c2d2e2f` | `6fb95e325aad1b878cdcf5357674c6f2` | LEA official test vector | ✅ |
| lea | LEA-256 | `0f1e2d3c4b5a69788796a5b4c3d2e1f0f0e1d2c3b4a5968778695a4b3c2d1e0f` | `303132333435363738393a3b3c3d3e3f` | `d651aff647b189c13a8900ca27f9e197` | LEA official test vector | ✅ |
| led | LED-128 | `0123456789abcdef0123456789abcdef` | `0123456789abcdef` | `3131c231205c3664` | LED CHES 2011 reference vector | ✅ |
| led | LED-64 | `0123456789abcdef` | `0123456789abcdef` | `fdd6fb9845f81456` | LED CHES 2011 reference vector | ✅ |
| md5 | MD5 | `-` | `-` | `d41d8cd98f00b204e9800998ecf8427e` | 标准 known-answer 向量（empty） | ✅ |
| md5 | MD5 | `-` | `616263` | `900150983cd24fb0d6963f7d28e17f72` | 标准 known-answer 向量（abc） | ✅ |
| midori | MIDORI-64 | `00000000000000000000000000000000` | `0000000000000000` | `3c9cceda2bbd449a` | MIDORI ASIACRYPT 2015 Appendix A | ✅ |
| midori | MIDORI-64 | `687ded3b3c85b3f35b1009863e2a8cbf` | `42c20fd3b586879e` | `66bcdc6270d901cd` | MIDORI ASIACRYPT 2015 Appendix A | ✅ |
| photon | PHOTON-128/16/16 | `-` | `-` | `ab68c00e242d3d14cae579d803ea3c83` | PHOTON reference implementation (ISO/IEC 29192-5 parameters) | ✅ |
| photon | PHOTON-128/16/16 | `-` | `6161616161616161` | `e536acb41d225ec52365e858b569cb3d` | PHOTON reference implementation (ISO/IEC 29192-5 parameters) | ✅ |
| piccolo | Piccolo-128 | `00112233445566778899aabbccddeeff` | `0123456789abcdef` | `5ec42cea657b89ff` | Piccolo CHES 2011 Appendix A | ✅ |
| piccolo | Piccolo-80 | `00112233445566778899` | `0123456789abcdef` | `8d2bff9935f84056` | Piccolo CHES 2011 Appendix A | ✅ |
| present | PRESENT-80 | `00000000000000000000` | `0000000000000000` | `5579c1387b228445` | PRESENT 设计文档 / ISO/IEC 29192-2 测试向量 | ✅ |
| present | PRESENT-80 | `00000000000000000000` | `FFFFFFFFFFFFFFFF` | `a112ffc72f68417b` | PRESENT design document / ISO/IEC 29192-2 test vector | ✅ |
| present | PRESENT-80 | `FFFFFFFFFFFFFFFFFFFF` | `0000000000000000` | `e72c46c0f5945049` | PRESENT design document / ISO/IEC 29192-2 test vector | ✅ |
| prince | PRINCE | `00000000000000000000000000000000` | `0000000000000000` | `818665aa0d02dfda` | PRINCE ePrint 2012/529 Appendix A | ✅ |
| prince | PRINCE | `0000000000000000ffffffffffffffff` | `0000000000000000` | `78a54cbe737bb7ef` | PRINCE ePrint 2012/529 Appendix A | ✅ |
| prince | PRINCE | `0000000000000000fedcba9876543210` | `0123456789abcdef` | `ae25ad3ca8fa9ccf` | PRINCE ePrint 2012/529 Appendix A | ✅ |
| rectangle | RECTANGLE-128 | `00000000000000000000000000000000` | `0000000000000000` | `aee6361344a499ee` | RECTANGLE ePrint 2014/084 Table 10 | ✅ |
| rectangle | RECTANGLE-80 | `00000000000000000000` | `0000000000000000` | `2d96e354e8b10874` | RECTANGLE ePrint 2014/084 Table 10 | ✅ |
| salsa20 | Salsa20/20 | `0000000000000000000000000000000000000000000000000000000000000000` | `00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000` | `9a97f65b9b4c721b960a672145fca8d4e32e67f9111ea979ce9c4826806aeee63de9c0da2bd7f91ebcb2639bf989c6251b29bf38d39a9bdce7c55f4b2ac12a39` | eSTREAM Salsa20 256-bit verified test vectors (salsa20-256.64), IV=0, stream[0..63] | ✅ |
| salsa20 | Salsa20/20-128 | `80000000000000000000000000000000` | `00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000` | `4dfa5e481da23ea09a31022050859936da52fcee218005164f267cb65f5cfd7f2b4f97e0ff16924a52df269515110a07f9e460bc65ef95da58f740b7d1dbb0aa` | eSTREAM Salsa20 test vectors, set 1 vector 0 (128-bit key) | ✅ |
| sha1 | SHA-1 | `-` | `-` | `da39a3ee5e6b4b0d3255bfef95601890afd80709` | 标准 known-answer 向量（empty） | ✅ |
| sha1 | SHA-1 | `-` | `616263` | `a9993e364706816aba3e25717850c26c9cd0d89d` | 标准 known-answer 向量（abc） | ✅ |
| sha256 | SHA-224 | `-` | `-` | `d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f` | 标准 known-answer 向量（empty） | ✅ |
| sha256 | SHA-224 | `-` | `616263` | `23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7` | 标准 known-answer 向量（abc） | ✅ |
| sha256 | SHA-256 | `-` | `-` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | 标准 known-answer 向量（empty） | ✅ |
| sha256 | SHA-256 | `-` | `616263` | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` | 标准 known-answer 向量（abc） | ✅ |
| sha3 | Keccak-256 | `-` | `-` | `c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470` | 标准 known-answer 向量（empty） | ✅ |
| sha3 | Keccak-256 | `-` | `616263` | `4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45` | 标准 known-answer 向量（abc） | ✅ |
| sha3 | SHA3-256 | `-` | `-` | `a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a` | 标准 known-answer 向量（empty） | ✅ |
| sha3 | SHA3-256 | `-` | `616263` | `3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532` | 标准 known-answer 向量（abc） | ✅ |
| sha3 | SHA3-384 | `-` | `-` | `0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004` | 标准 known-answer 向量（empty） | ✅ |
| sha3 | SHA3-384 | `-` | `616263` | `ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25` | 标准 known-answer 向量（abc） | ✅ |
| sha3 | SHA3-512 | `-` | `-` | `a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26` | 标准 known-answer 向量（empty） | ✅ |
| sha3 | SHA3-512 | `-` | `616263` | `b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0` | 标准 known-answer 向量（abc） | ✅ |
| sha3 | SHAKE128 | `-` | `-` | `7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26` | 标准 known-answer 向量（empty） | ✅ |
| sha3 | SHAKE128 | `-` | `616263` | `5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8` | 标准 known-answer 向量（abc） | ✅ |
| sha3 | SHAKE256 | `-` | `-` | `46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be` | 标准 known-answer 向量（empty） | ✅ |
| sha3 | SHAKE256 | `-` | `616263` | `483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4` | 标准 known-answer 向量（abc） | ✅ |
| sha512 | SHA-512 | `-` | `-` | `cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e` | 标准 known-answer 向量（empty） | ✅ |
| sha512 | SHA-512 | `-` | `616263` | `ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f` | 标准 known-answer 向量（abc） | ✅ |
| sha512 | SHA-512/224 | `-` | `-` | `6ed0dd02806fa89e25de060c19d3ac86cabb87d6a0ddd05c333b84f4` | 标准 known-answer 向量（empty） | ✅ |
| sha512 | SHA-512/224 | `-` | `616263` | `4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa` | 标准 known-answer 向量（abc） | ✅ |
| sha512 | SHA-512/256 | `-` | `-` | `c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a` | 标准 known-answer 向量（empty） | ✅ |
| sha512 | SHA-512/256 | `-` | `616263` | `53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23` | 标准 known-answer 向量（abc） | ✅ |
| simon | SIMON32/64 | `1918111009080100` | `65656877` | `c69be9bb` | NSA SIMON/SPECK implementation guide | ✅ |
| simon | SIMON64/128 | `1b1a1918131211100b0a090803020100` | `656b696c20646e75` | `44c8fc20b9dfa07a` | NSA SIMON/SPECK implementation guide | ✅ |
| skinny | SKINNY-128/128 | `4f55cfb0520cac52fd92c15f37073e93` | `f20adb0eb08b648a3b2eeed1f0adda14` | `22ff30d498ea62d7e45b476e33675b74` | SKINNY CRYPTO 2016 Appendix B.1 | ✅ |
| skinny | SKINNY-128/256 | `009cec81605d4ac1d2ae9e3085d7a1f31ac123ebfc00fddcf01046ceeddfcab3` | `3a0c47767a26a68dd382a695e7022e25` | `b731d98a4bde147a7ed4a6f16b9b587f` | SKINNY CRYPTO 2016 Appendix B.1 | ✅ |
| skinny | SKINNY-64/128 | `9eb93640d088da6376a39d1c8bea71e1` | `cf16cfe8fd0f98aa` | `6ceda1f43de92b9e` | SKINNY CRYPTO 2016 Appendix B.1 | ✅ |
| skinny | SKINNY-64/192 | `ed00c85b120d68618753e24bfd908f60b2dbb41b422dfcd0` | `530c61d35e8663c3` | `dd2cf1a8f330303c` | SKINNY CRYPTO 2016 Appendix B.1 | ✅ |
| skinny | SKINNY-64/64 | `f5269826fc681238` | `06034f957724d19d` | `bb39dfb2429b8ac7` | SKINNY CRYPTO 2016 Appendix B.1 | ✅ |
| sm3 | SM3-256 | `-` | `-` | `1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b` | 标准 known-answer 向量（empty） | ✅ |
| sm3 | SM3-256 | `-` | `616263` | `66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0` | 标准 known-answer 向量（abc） | ✅ |
| sm3 | SM3-256 | `-` | `61626364616263646162636461626364616263646162636461626364616263646162636461626364616263646162636461626364616263646162636461626364` | `debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732` | GB/T 32905-2016 标准示例（abcd × 16） | ✅ |
| sm4 | SM4 | `0123456789abcdeffedcba9876543210` | `0123456789abcdeffedcba9876543210` | `681edf34d206965e86b3e94f536e4246` | GB/T 32907-2016 附录 A | ✅ |
| sm4 | SM4 | `0123456789abcdeffedcba9876543210` | `AAAAAAAABBBBBBBBCCCCCCCCDDDDDDDD` | `5ec8143de509cff7b5179f8f474b8619` | draft-ribose-cfrg-sm4-04 Appendix A.2.1 (first block) | ✅ |
| sparx | SPARX-128/128 | `00112233445566778899aabbccddeeff` | `0123456789abcdeffedcba9876543210` | `1cee75407dbf23d8e0ee1597f42852d8` | SPARX reference implementation test vectors | ✅ |
| sparx | SPARX-128/256 | `00112233445566778899aabbccddeeffffeeddccbbaa99887766554433221100` | `0123456789abcdeffedcba9876543210` | `3328e63714c76ce632d15a54e4b0c820` | SPARX reference implementation test vectors | ✅ |
| sparx | SPARX-64/128 | `00112233445566778899aabbccddeeff` | `0123456789abcdef` | `2bbef15201f55f98` | SPARX reference implementation test vectors | ✅ |
| speck | SPECK32/64 | `1918111009080100` | `6574694c` | `a86842f2` | NSA SIMON/SPECK implementation guide | ✅ |
| speck | SPECK64/128 | `1b1a1918131211100b0a090803020100` | `3b7265747475432d` | `8c6fa548454e028b` | NSA SIMON/SPECK implementation guide | ✅ |
| tea | TEA | `00000000000000000000000000000000` | `0000000000000000` | `41ea3a0a94baa940` | published reference vector (Crypto++ tea.txt / Klockstone) | ✅ |
| tea | TEA | `ffffffffffffffffffffffffffffffff` | `ffffffffffffffff` | `319bbefb016abdb2` | published reference vector (Hawkynt Cipher test suite) | ✅ |
| tea | TEA | `0123456789abcdeffedcba9876543210` | `0123456789abcdef` | `17b5ba5198581091` | published reference vector (Hawkynt Cipher test suite) | ✅ |
| tea | TEA | `59454c4c4f57205355424d4152494e45` | `48454c4c4f313233` | `7adc06304f85383e` | published ASCII test vector (Hawkynt Cipher test suite) | ✅ |
| tea | TEA | `00000000000000000000000000000001` | `0000000000000000` | `0c6d2a1d930c3fab` | published single-bit key test vector (Hawkynt Cipher test suite) | ✅ |
| trivium | Trivium | `80000000000000000000` | `00000000000000000000000000000000` | `38eb86ff730d7a9caf8df13a4420540d` | eSTREAM Trivium test vectors | ✅ |
| trivium | Trivium | `0f62b5085bae0154a7fa` | `00000000000000000000000000000000` | `a4386c6d7624983fea8dbe7314e5fe1f` | Trivium reference example | ✅ |
| twine | TWINE-128 | `00112233445566778899aabbccddeeff` | `0123456789abcdef` | `979ff9b379b5a9b8` | TWINE SAC 2012 Table 11 | ✅ |
| twine | TWINE-80 | `00112233445566778899` | `0123456789abcdef` | `7c1f0f80b1df9c28` | TWINE SAC 2012 Table 11 | ✅ |
| warp | WARP-128 | `0123456789abcdeffedcba9876543210` | `00112233445566778899aabbccddeeff` | `923c64f92827ee62b9667dd2548fb12c` | WARP SAC 2020 Appendix A | ✅ |
| warp | WARP-128 | `0acd022f680a547fee03c0867b09e3d7` | `af6cdd90fc5a6eaa897bcd1208d391e1` | `6123995f1924d31425641acdd058dd46` | WARP SAC 2020 Appendix A | ✅ |
| xoodoo | Xoodoo[12] | `-` | `000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000` | `8dd8d589bffc63a9192d231b14a0a5ff0681b136fec1c7afbe7ce5aebd4075a770e8862ec9b7f5fef2ad4f8b62404f5e` | Xoodoo reference test vector | ✅ |
| xtea | XTEA | `00000000000000000000000000000000` | `0000000000000000` | `dee9d4d8f7131ed9` | published reference vector (Crypto++ tea.txt / Klockstone) | ✅ |
| xtea | XTEA | `0123456789abcdef0123456789abcdef` | `0123456789abcdef` | `27e795e076b2b537` | published pattern vector (Hawkynt Cipher test suite) | ✅ |
| zuc | ZUC-128 | `00000000000000000000000000000000` | `0000000000000000` | `27bede74018082da` | GB/T 33133 ZUC test vector 1 | ✅ |
| zuc | ZUC-128 | `ffffffffffffffffffffffffffffffff` | `0000000000000000` | `0657cfa07096398b` | GB/T 33133 ZUC test vector 2 | ✅ |
| zuc | ZUC-128 | `3d4c4be96a82fdaeb58f641db17b455b` | `0000000000000000` | `14f1c2723279c419` | GB/T 33133 ZUC test vector 3 | ✅ |
