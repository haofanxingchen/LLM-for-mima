from __future__ import annotations

from typing import Optional

from .acorn import Acorn128Cipher
from .aegis import Aegis128LCipher
from .aes import AesCipher
from .aes_ccm import AesCcmCipher
from .aes_cmac import AesCmacMac
from .aes_gcm import AesGcmCipher
from .aes_gcm_siv import AesGcmSivCipher
from .aes_siv import AesSivCipher
from .alzette import AlzetteCipher
from .anemoi import AnemoiPermutation
from .aria import AriaCipher
from .ascon import AsconAeadCipher, AsconHash
from .base import BlockCipher
from .belt import BeltCipher
from .blake2b import Blake2bHash
from .blake2s import Blake2sHash
from .blake3 import Blake3Hash
from .blowfish import BlowfishCipher
from .camellia import CamelliaCipher
from .cast128 import Cast128Cipher
from .chacha20_poly1305 import ChaCha20Poly1305Cipher
from .cham import ChamCipher
from .chaskey import ChaskeyMac
from .clefia import ClefiaCipher
from .craft import CraftCipher
from .deoxys_bc import DeoxysBcCipher
from .deoxys_ii import DeoxysIICipher
from .des import DesCipher
from .elephant import Elephant160Cipher
from .feal import FealCipher
from .forkskinny import ForkSkinnyCipher
from .ghash import GhashMac
from .gift import GiftCipher
from .gift_cofb import GiftCofbCipher
from .gimli import GimliHash, GimliPermutation
from .gmimc import GmimcCipher
from .grain128 import Grain128Cipher
from .grain128aead import Grain128AeadCipher
from .griffin import GriffinPermutation
from .groestl import GroestlHash
from .haraka import HarakaHash
from .hc128 import Hc128Cipher
from .hash import HashFunction
from .hight import HightCipher
from .hmac_sha256 import HmacSha256Mac
from .idea import IdeaCipher
from .isap import IsapA128aCipher
from .jh import JhHash
from .joltik import JoltikCipher
from .kangarootwelve import KangarooTwelveHash
from .kasumi import KasumiCipher
from .katan import KatanCipher
from .khazad import KhazadCipher
from .kiasu_bc import KiasuBcCipher
from .klein import KleinCipher
from .kreyvium import KreyviumCipher
from .kuznyechik import KuznyechikCipher
from .lblock import LblockCipher
from .lea import LeaCipher
from .led import LedCipher
from .lol import LolCipher
from .lowmc import LowMcCipher
from .lsh import LshHash
from .magma import MagmaCipher
from .mantis import MantisCipher
from .md2 import Md2Hash
from .md4 import Md4Hash
from .mickey import MickeyCipher
from .midori import Midori64Cipher
from .mimc import MimcCipher
from .misty1 import Misty1Cipher
from .monolith import MonolithHash
from .morus import Morus1280Cipher
from .noekeon import NoekeonCipher
from .ocb3 import AesOcb3Cipher
from .orthros import OrthrosPrf
from .pasta import PastaCipher
from .photon import PhotonCipher
from .photon_beetle import PhotonBeetleAeadCipher
from .piccolo import PiccoloCipher
from .poly1305 import Poly1305Mac
from .poseidon import PoseidonPermutation
from .poseidon2 import Poseidon2Permutation
from .present import PresentCipher
from .prince import PrinceCipher
from .princev2 import PrinceV2Cipher
from .printcipher import PrintCipher
from .pyjamask import PyjamaskCipher
from .qarma64 import Qarma64Cipher
from .qarmav2 import QarmaV2Cipher
from .rabbit import RabbitCipher
from .rc2 import Rc2Cipher
from .rc4 import Rc4Cipher
from .rc5 import Rc5Cipher
from .rc6 import Rc6Cipher
from .rectangle import RectangleCipher
from .reinforced_concrete import ReinforcedConcreteHash
from .rescue_prime import RescuePrimePermutation
from .ripemd128 import Ripemd128Hash
from .ripemd160 import Ripemd160Hash
from .rocca_s import RoccaSCipher
from .romulus import RomulusNCipher
from .saturnin import SaturninCipher
from .seed import SeedCipher
from .serpent import SerpentCipher
from .shacal2 import Shacal2Cipher
from .simeck import SimeckCipher
from .simon import SimonCipher, simon_from_variant
from .siphash import SipHashCipher
from .skein import SkeinHash
from .skinny import SkinnyCipher
from .skipjack import SkipjackCipher
from .sm4 import Sm4Cipher
from .sm4_gcm import Sm4GcmCipher
from .snow_3g import Snow3GCipher
from .snow_v import SnowVCipher
from .sosemanuk import SosemanukCipher
from .sparkle import Schwaemm128128Cipher, SparkleHash
from .spongent import SpongentHash
from .sparx import SparxCipher
from .speck import SpeckCipher, speck_from_variant
from .stream import ChaCha20Cipher, Salsa20Cipher
from .streebog import StreebogHash
from .subterranean import SubterraneanHash
from .tea import TeaCipher
from .threefish import ThreefishCipher
from .tiger import TigerHash
from .tinyjambu import TinyJambuCipher
from .triple_des import TripleDesCipher
from .trivium import TriviumCipher
from .turboshake import TurboShakeHash
from .twine import TwineCipher
from .twofish import TwofishCipher
from .warp import WarpCipher
from .whirlpool import WhirlpoolHash
from .xchacha20 import XChaCha20Cipher
from .xoodoo import XoodooPermutation
from .xoodyak import XoodyakCipher
from .xtea import XteaCipher
from .zuc import ZucCipher
from .aes_xts import AesXtsCipher
from .aes_kw import AesKwCipher
from .hkdf_sha256 import HkdfSha256Cipher
from .hmac_sha512 import HmacSha512Cipher
from .cshake import CshakeCipher
from .kmac import KmacCipher
from .aes_ocb2 import AesOcb2Cipher
from .anubis import AnubisCipher
from .safer import SaferCipher
from .pride import PrideCipher
from .snow_2 import Snow2Cipher
from .grain_v1 import GrainV1Cipher
from .spook import SpookCipher
from .speedy import SpeedyCipher
from .tip5 import Tip5Cipher
from .aes_eax import AesEaxCipher
from .aes_kwp import AesKwpCipher
from .aes_gmac import AesGmacCipher
from .hmac_sha1 import HmacSha1Cipher
from .pbkdf2_sha256 import Pbkdf2Sha256Cipher
from .shake256 import Shake256Cipher
from .tuplehash import TupleHashCipher
from .parallelhash import ParallelHashCipher
from .desx import DesxCipher
from .shacal1 import Shacal1Cipher
from .camellia_gcm import CamelliaGcmCipher
from .aria_gcm import AriaGcmCipher
from .ascon_xof import AsconXofCipher
from .mibs import MibsCipher
from .arion import ArionHashCipher
from .sm4_cmac import Sm4CmacCipher
from .sm4_ccm import Sm4CcmCipher
from .sm4_xts import Sm4XtsCipher
from .hmac_sm3 import HmacSm3Cipher
from .hmac_sha3 import HmacSha3Cipher
from .hkdf_sha512 import HkdfSha512Cipher
from .pbkdf2_sha512 import Pbkdf2Sha512Cipher
from .camellia_cmac import CamelliaCmacCipher
from .aria_cmac import AriaCmacCipher
from .chacha12 import ChaCha12Cipher
from .chacha8 import ChaCha8Cipher
from .salsa20_12 import Salsa20_12Cipher
from .siphash_1_3 import SipHash13Cipher
from .kuznyechik_mgm import KuznyechikMgmCipher
from .hydra import HydraCipher
from .zuc_256 import Zuc256Cipher
from .magma_mgm import MagmaMgmCipher
from .aes_ocb1 import AesOcb1Cipher
from .aes_cbc_mac import AesCbcMacCipher
from .blake2bp import Blake2bpHash
from .blake2sp import Blake2spHash
from .xoodyak_aead import XoodyakAeadCipher
from .roadrunner import RoadRunneRCipher
from .lilliput import LilliputCipher
from .rescue_xlix import RescueXlixCipher
from .scrypt import ScryptCipher
from .argon2 import Argon2Cipher
from .xaes_256_gcm import Xaes256GcmCipher
from .xchacha20_poly1305 import XChaCha20Poly1305Cipher
from .aegis_256 import Aegis256Cipher
from .xsalsa20 import XSalsa20Cipher
from .salsa20_8 import Salsa20_8Cipher
from .siphash_4_8 import SipHash48Cipher
from .snow_v_gcm import SnowVGcmCipher
from .ascon_mac import AsconMacCipher
from .hkdf_sm3 import HkdfSm3Cipher
from .sm4_gmac import Sm4GmacCipher
from .deoxys_i import DeoxysICipher
from .shake128 import Shake128Cipher
from .hmac_md5 import HmacMd5Cipher
from .ascon_aead128 import AsconAead128Sp800232Cipher
from .spritz import SpritzCipher
from .blake2x import Blake2xHash
from .kbkdf_ctr import KbkdfCtrCipher
from .kbkdf_cmac import KbkdfCmacCipher
from .hkdf_sha384 import HkdfSha384Cipher
from .hmac_sha384 import HmacSha384Cipher
from .pbkdf2_sha1 import Pbkdf2Sha1Cipher
from .sha384 import Sha384Hash
from .sha512_256 import Sha512_256Hash
from .aes_cfb import AesCfbCipher
from .aes_ofb import AesOfbCipher
from .camellia_ccm import CamelliaCcmCipher
from .aria_ccm import AriaCcmCipher
from .sm4_cfb import Sm4CfbCipher
from .polyval import PolyvalMac
from .siphash_128 import SipHash128Cipher
from .ascon_hash256 import AsconHash256Hash
from .ascon_xof128 import AsconXof128Hash
from .blake3_keyed import Blake3KeyedMac
from .blake3_kdf import Blake3KdfCipher
from .blake2b_mac import Blake2bMacCipher
from .blake2s_mac import Blake2sMacCipher
from .sha224 import Sha224Hash
from .sha512_224 import Sha512_224Hash
from .hmac_sha224 import HmacSha224Cipher
from .hkdf_sha1 import HkdfSha1Cipher
from .cmac_tdes import CmacTdesCipher
from .aes_cbc import AesCbcCipher
from .aes_ctr import AesCtrCipher
from .sm4_cbc import Sm4CbcCipher
from .sm4_ctr import Sm4CtrCipher
from .sm4_ofb import Sm4OfbCipher
from .camellia_xts import CamelliaXtsCipher
from .aria_xts import AriaXtsCipher
from .ascon_cxof128 import AsconCxof128Hash
from .aes_ff1 import AesFf1Cipher
from .aegis_128 import Aegis128Cipher
from .hchacha20 import HChaCha20Prf
from .hsalsa20 import HSalsa20Prf
from .kbkdf_fb import KbkdfFeedbackCipher
from .kbkdf_dpi import KbkdfDoublePipelineCipher
from .sha3_224 import Sha3_224Hash
from .hmac_ripemd160 import HmacRipemd160Cipher
from .camellia_cbc import CamelliaCbcCipher
from .camellia_ctr import CamelliaCtrCipher
from .aria_cbc import AriaCbcCipher
from .aria_ctr import AriaCtrCipher
from .seed_cbc import SeedCbcCipher
from .chaskey_8 import Chaskey8Mac
from .zuc_eia3 import ZucEia3Mac
from .aes_cbc_cts import AesCbcCtsCipher
from .aes_ige import AesIgeCipher
from .aes_pcbc import AesPcbcCipher
from .sha3_384 import Sha3_384Hash
from .sha3_512 import Sha3_512Hash
from .hmac_sha3_512 import HmacSha3_512Cipher
from .hkdf_sha224 import HkdfSha224Cipher
from .pbkdf2_sha384 import Pbkdf2Sha384Cipher
from .camellia_cfb import CamelliaCfbCipher
from .camellia_ofb import CamelliaOfbCipher
from .aria_cfb import AriaCfbCipher
from .aria_ofb import AriaOfbCipher
from .seed_ctr import SeedCtrCipher
from .seed_cmac import SeedCmacCipher
from .snow_3g_uia2 import Snow3gUia2Mac
from .kasumi_f9 import KasumiF9Mac
from .ascon_prf import AsconPrfCipher
from .ascon_prfshort import AsconPrfShortCipher
from .xxtea import XxteaCipher
from .halfsiphash import HalfSipHashCipher
from .rijndael_256 import Rijndael256Cipher
from .threefish_1024 import Threefish1024Cipher
from .aes_ff3_1 import AesFf3_1Cipher
from .sm4_cbc_cts import Sm4CbcCtsCipher
from .hmac_sha3_224 import HmacSha3_224Cipher
from .hmac_sha3_384 import HmacSha3_384Cipher
from .hkdf_sha3_256 import HkdfSha3_256Cipher
from .pbkdf2_sha224 import Pbkdf2Sha224Cipher
from .pbkdf2_sm3 import Pbkdf2Sm3Cipher
from .des_cbc import DesCbcCipher
from .tdes_cbc import TdesCbcCipher
from .blowfish_cbc import BlowfishCbcCipher
from .twofish_cbc import TwofishCbcCipher
from .serpent_cbc import SerpentCbcCipher
from .kuznyechik_cmac import KuznyechikCmacCipher
from .kuznyechik_ctr import KuznyechikCtrCipher
from .kuznyechik_cbc import KuznyechikCbcCipher
from .magma_cmac import MagmaCmacCipher
from .magma_ctr import MagmaCtrCipher
from .hmac_streebog import HmacStreebogCipher
from .sm4_siv import Sm4SivCipher
from .sm4_ocb import Sm4OcbCipher
from .seed_gcm import SeedGcmCipher
from .twofish_ctr import TwofishCtrCipher
from .serpent_ctr import SerpentCtrCipher
from .hkdf_sha3_512 import HkdfSha3_512Cipher
from .pbkdf2_sha3_256 import Pbkdf2Sha3_256Cipher
from .pbkdf2_sha3_512 import Pbkdf2Sha3_512Cipher
from .hmac_blake2b import HmacBlake2bCipher
from .aes_256_gcm import Aes256GcmCipher
from .aes_256_cbc import Aes256CbcCipher
from .aes_256_ctr import Aes256CtrCipher
from .kmac_xof128 import KmacXof128Cipher
from .kmac_xof256 import KmacXof256Cipher
from .camellia_ocb import CamelliaOcbCipher
from .aria_ocb import AriaOcbCipher
from .sm4_eax import Sm4EaxCipher
from .idea_cbc import IdeaCbcCipher
from .blowfish_ctr import BlowfishCtrCipher
from .hmac_blake2s import HmacBlake2sCipher
from .hkdf_blake2b import HkdfBlake2bCipher
from .hkdf_blake2s import HkdfBlake2sCipher
from .pbkdf2_blake2b import Pbkdf2Blake2bCipher
from .pbkdf2_blake2s import Pbkdf2Blake2sCipher
from .aes_192_gcm import Aes192GcmCipher
from .aes_192_cbc import Aes192CbcCipher
from .aes_192_ctr import Aes192CtrCipher
from .aes_256_ccm import Aes256CcmCipher
from .aes_256_eax import Aes256EaxCipher
from .aes_256_ocb import Aes256OcbCipher
from .aes_256_cmac import Aes256CmacCipher
from .aes_256_xts import Aes256XtsCipher
from .aes_256_siv import Aes256SivCipher
from .kuznyechik_ofb import KuznyechikOfbCipher
from .kuznyechik_cfb import KuznyechikCfbCipher
from .magma_cbc import MagmaCbcCipher
from .magma_ofb import MagmaOfbCipher
from .magma_cfb import MagmaCfbCipher
from .hmac_sha512_256 import HmacSha512_256Cipher
from .hkdf_sha512_256 import HkdfSha512_256Cipher
from .pbkdf2_sha512_256 import Pbkdf2Sha512_256Cipher
from .serpent_gcm import SerpentGcmCipher
from .twofish_gcm import TwofishGcmCipher
from .sm4_kw import Sm4KwCipher
from .hctr2 import Hctr2Cipher
from .aegis_128x2 import Aegis128X2Cipher
from .ciminion import CiminionCipher
from .neptune import NeptunePermutation
from .schwaemm import SchwaemmCipher
from .rocca import RoccaCipher
from .aegis_128x4 import Aegis128X4Cipher
from .snow_vi import SnowViCipher
from .hctr2_256 import Hctr2Aes256Cipher
from .sm4_gcm_siv import Sm4GcmSivCipher
from .aes_gcm_siv_256 import Aes256GcmSivCipher
from .ascon_80pq import Ascon80pqCipher
from .qarma128 import Qarma128Cipher
from .romulus_m import RomulusMCipher
from .esch256 import Esch256Hash
from .esch384 import Esch384Hash
from .turboshake256 import TurboShake256Hash
from .colm import ColmCipher
from .aez import AezCipher
from .grendel import GrendelPermutation
from .scarf import ScarfCipher
from .bipbip import BipBipCipher
from .vistrutah import VistrutahCipher
from .chilow import ChiLow32Cipher
from .chichi import ChiChiPrfCipher
from .qarmav2_128 import QarmaV2_128Cipher
from .poseidon2_babybear import Poseidon2BabyBearPermutation
from .isap_k_128a import IsapK128aCipher
from .tinyjambu_256 import TinyJambu256Cipher
from .romulus_h import RomulusHHash

IMPLEMENTATIONS = {
    "piccolo": PiccoloCipher,
    "present": PresentCipher,
    "prince": PrinceCipher,
    "princev2": PrinceV2Cipher,
    "printcipher": PrintCipher,
    "rectangle": RectangleCipher,
    "speck": SpeckCipher,
    "simon": SimonCipher,
    "sm4": Sm4Cipher,
    "aes": AesCipher,
    "alzette": AlzetteCipher,
    "aria": AriaCipher,
    "belt": BeltCipher,
    "blowfish": BlowfishCipher,
    "camellia": CamelliaCipher,
    "cast128": Cast128Cipher,
    "cham": ChamCipher,
    "clefia": ClefiaCipher,
    "craft": CraftCipher,
    "deoxys-bc": DeoxysBcCipher,
    "des": DesCipher,
    "3des": TripleDesCipher,
    "feal": FealCipher,
    "gift": GiftCipher,
    "hight": HightCipher,
    "idea": IdeaCipher,
    "kasumi": KasumiCipher,
    "katan": KatanCipher,
    "khazad": KhazadCipher,
    "klein": KleinCipher,
    "kuznyechik": KuznyechikCipher,
    "lblock": LblockCipher,
    "lea": LeaCipher,
    "led": LedCipher,
    "lowmc": LowMcCipher,
    "magma": MagmaCipher,
    "mantis": MantisCipher,
    "midori": Midori64Cipher,
    "misty1": Misty1Cipher,
    "noekeon": NoekeonCipher,
    "qarma64": Qarma64Cipher,
    "qarmav2": QarmaV2Cipher,
    "rc2": Rc2Cipher,
    "rc5": Rc5Cipher,
    "rc6": Rc6Cipher,
    "saturnin": SaturninCipher,
    "seed": SeedCipher,
    "serpent": SerpentCipher,
    "shacal2": Shacal2Cipher,
    "simeck": SimeckCipher,
    "skinny": SkinnyCipher,
    "skipjack": SkipjackCipher,
    "sparx": SparxCipher,
    "tea": TeaCipher,
    "twine": TwineCipher,
    "twofish": TwofishCipher,
    "warp": WarpCipher,
    "xtea": XteaCipher,
    "joltik": JoltikCipher,
    "kiasu-bc": KiasuBcCipher,
    "forkskinny": ForkSkinnyCipher,
    "pyjamask": PyjamaskCipher,
    "aes-kw": AesKwCipher,
    "anubis": AnubisCipher,
    "safer": SaferCipher,
    "pride": PrideCipher,
    "speedy": SpeedyCipher,
}

HASH_SLUGS = {"md5", "sha1", "sha256", "sha512", "sm3", "sha3", "gimli", "xoodoo", "photon"}
STREAM_IMPLEMENTATIONS = {
    "chacha20": ChaCha20Cipher,
    "salsa20": Salsa20Cipher,
    "trivium": TriviumCipher,
    "grain-128": Grain128Cipher,
    "zuc": ZucCipher,
}


def create_cipher(slug: str, key_hex: str, variant: Optional[str] = None,
                  nonce_hex: Optional[str] = None, counter: int = 0):
    slug = slug.lower()
    key = bytes.fromhex(key_hex)
    nonce = bytes.fromhex(nonce_hex or "")

    if slug == "snow-v":
        return SnowVCipher(key, nonce, variant, counter=counter)
    if slug == "rocca-s":
        return RoccaSCipher(key, nonce, variant, counter=counter)
    if slug == "rocca":
        return RoccaCipher(key, nonce or bytes(16), variant, counter=counter)
    if slug == "hctr2":
        return Hctr2Cipher(key, nonce or b"", variant, counter=counter)
    if slug == "aegis-128x2":
        return Aegis128X2Cipher(key, nonce or bytes(16), variant, counter=counter)
    if slug == "ciminion":
        return CiminionCipher(key, nonce, variant, counter=counter)
    if slug == "neptune":
        return NeptunePermutation(key, nonce, variant, counter=counter)
    if slug == "schwaemm":
        return SchwaemmCipher(key, nonce or bytes(32), variant, counter=counter)
    if slug == "lol":
        return LolCipher(key, nonce, variant, counter=counter)
    if slug == "acorn":
        return Acorn128Cipher(key, nonce, variant, counter=counter)
    if slug == "ripemd160":
        return Ripemd160Hash(key, nonce, variant, counter=counter)
    if slug == "groestl":
        return GroestlHash(key, nonce, variant, counter=counter)
    if slug == "jh":
        return JhHash(key, nonce, variant, counter=counter)
    if slug == "skein":
        return SkeinHash(key, nonce, variant, counter=counter)
    if slug == "whirlpool":
        return WhirlpoolHash(key, nonce, variant, counter=counter)
    if slug == "streebog":
        return StreebogHash(key, nonce, variant, counter=counter)
    if slug == "lsh":
        return LshHash(key, nonce, variant, counter=counter)
    if slug == "reinforced-concrete":
        return ReinforcedConcreteHash(key, nonce, variant, counter=counter)
    if slug == "haraka":
        return HarakaHash(key, nonce, variant, counter=counter)
    if slug == "aegis":
        return Aegis128LCipher(key, nonce, variant, counter=counter)
    if slug == "gift-cofb":
        return GiftCofbCipher(key, nonce, variant, counter=counter)
    if slug == "snow-3g":
        return Snow3GCipher(key, nonce, variant, counter=counter)
    if slug == "rc4":
        return Rc4Cipher(key, nonce, variant, counter=counter)
    if slug == "md4":
        return Md4Hash(key, nonce, variant, counter=counter)
    if slug == "mimc":
        return MimcCipher(key, nonce, variant, counter=counter)
    if slug == "spongent":
        return SpongentHash(key, nonce, variant, counter=counter)
    if slug == "elephant":
        return Elephant160Cipher(key, nonce, variant, counter=counter)
    if slug == "isap":
        return IsapA128aCipher(key, nonce, variant, counter=counter)
    if slug == "photon-beetle":
        return PhotonBeetleAeadCipher(key, nonce, variant, counter=counter)
    if slug == "romulus":
        return RomulusNCipher(key, nonce, variant, counter=counter)
    if slug == "ocb3":
        return AesOcb3Cipher(key, nonce, variant, counter=counter)
    if slug == "morus":
        return Morus1280Cipher(key, nonce, variant, counter=counter)
    if slug == "deoxys-ii":
        return DeoxysIICipher(key, nonce, variant, counter=counter)
    if slug == "rabbit":
        return RabbitCipher(key, nonce, variant, counter=counter)
    if slug == "hc128":
        return Hc128Cipher(key, nonce, variant, counter=counter)
    if slug == "sosemanuk":
        return SosemanukCipher(key, nonce, variant, counter=counter)
    if slug == "mickey":
        return MickeyCipher(key, nonce, variant, counter=counter)
    if slug == "tiger":
        return TigerHash(key, nonce, variant, counter=counter)
    if slug == "feal":
        return FealCipher(key, variant=variant)
    if slug == "3des":
        return TripleDesCipher(key, variant=variant)
    if slug == "cast128":
        return Cast128Cipher(key, variant=variant)
    if slug == "misty1":
        return Misty1Cipher(key, variant=variant)
    if slug == "skipjack":
        return SkipjackCipher(key, variant=variant)
    if slug == "klein":
        return KleinCipher(key, variant=variant)
    if slug == "printcipher":
        return PrintCipher(key, variant=variant)
    if slug == "princev2":
        return PrinceV2Cipher(key, variant=variant)
    if slug == "qarmav2":
        return QarmaV2Cipher(key, nonce or bytes(8), variant=variant)
    if slug == "orthros":
        return OrthrosPrf(key, nonce, variant, counter=counter)
    if slug == "khazad":
        return KhazadCipher(key, variant=variant)
    if slug == "threefish":
        return ThreefishCipher(key, nonce or bytes(16), variant=variant)
    if slug == "shacal2":
        return Shacal2Cipher(key, variant=variant)
    if slug == "poseidon":
        return PoseidonPermutation(key, nonce, variant, counter=counter)
    if slug == "gmimc":
        return GmimcCipher(key, nonce, variant, counter=counter)
    if slug == "monolith":
        return MonolithHash(key, nonce, variant, counter=counter)
    if slug == "kreyvium":
        return KreyviumCipher(key, nonce, variant, counter=counter)
    if slug == "aes-cmac":
        return AesCmacMac(key, nonce, variant, counter=counter)
    if slug == "hmac-sha256":
        return HmacSha256Mac(key, nonce, variant, counter=counter)
    if slug == "ghash":
        return GhashMac(key, nonce, variant, counter=counter)
    if slug == "aes-ccm":
        return AesCcmCipher(key, nonce, variant, counter=counter)
    if slug == "aes-siv":
        return AesSivCipher(key, nonce, variant, counter=counter)
    if slug == "sm4-gcm":
        return Sm4GcmCipher(key, nonce, variant, counter=counter)
    if slug == "rc2":
        return Rc2Cipher(key, variant=variant)
    if slug == "md2":
        return Md2Hash(key, nonce, variant, counter=counter)
    if slug == "kiasu-bc":
        return KiasuBcCipher(key, nonce or bytes(8), variant=variant)
    if slug == "joltik":
        return JoltikCipher(key, nonce or bytes(8), variant=variant)
    if slug == "forkskinny":
        return ForkSkinnyCipher(key, nonce or bytes(8), variant=variant)
    if slug == "saturnin":
        return SaturninCipher(key, variant=variant)
    if slug == "pyjamask":
        return PyjamaskCipher(key, variant=variant)
    if slug == "subterranean":
        return SubterraneanHash(key, nonce, variant, counter=counter)
    if slug == "pasta":
        return PastaCipher(key, nonce, variant, counter=counter)
    if slug == "aes-xts":
        return AesXtsCipher(key, nonce, variant, counter=counter)
    if slug == "aes-kw":
        return AesKwCipher(key)
    if slug == "hkdf-sha256":
        return HkdfSha256Cipher(key, nonce, variant, counter=counter)
    if slug == "hmac-sha512":
        return HmacSha512Cipher(key, nonce, variant, counter=counter)
    if slug == "cshake":
        return CshakeCipher(key, nonce, variant, counter=counter)
    if slug == "kmac":
        return KmacCipher(key, nonce, variant, counter=counter)
    if slug == "aes-ocb2":
        return AesOcb2Cipher(key, nonce, variant, counter=counter)
    if slug == "anubis":
        return AnubisCipher(key)
    if slug == "safer":
        return SaferCipher(key)
    if slug == "pride":
        return PrideCipher(key)
    if slug == "snow-2":
        return Snow2Cipher(key, nonce, variant, counter=counter)
    if slug == "grain-v1":
        return GrainV1Cipher(key, nonce, variant, counter=counter)
    if slug == "spook":
        return SpookCipher(key, nonce, variant, counter=counter)
    if slug == "speedy":
        return SpeedyCipher(key)
    if slug == "tip5":
        return Tip5Cipher(key, nonce, variant, counter=counter)
    if slug == "aes-eax":
        return AesEaxCipher(key, variant=variant or "AES-128-EAX")
    if slug == "aes-kwp":
        return AesKwpCipher(key, variant=variant or "AES-192-KWP")
    if slug == "aes-gmac":
        return AesGmacCipher(key, variant=variant or "AES-128-GMAC")
    if slug == "hmac-sha1":
        return HmacSha1Cipher(key, variant=variant or "HMAC-SHA-1")
    if slug == "pbkdf2-sha256":
        return Pbkdf2Sha256Cipher(key, variant=variant or "PBKDF2-SHA256-c1")
    if slug == "shake256":
        return Shake256Cipher(key, variant=variant or "SHAKE256-256")
    if slug == "tuplehash":
        return TupleHashCipher(key, variant=variant or "TupleHash128")
    if slug == "parallelhash":
        return ParallelHashCipher(key, variant=variant or "ParallelHash128")
    if slug == "desx":
        return DesxCipher(key, variant=variant or "DESX-184")
    if slug == "shacal1":
        return Shacal1Cipher(key, variant=variant or "SHACAL-1-160/512")
    if slug == "camellia-gcm":
        return CamelliaGcmCipher(key, variant=variant or "Camellia-128-GCM")
    if slug == "aria-gcm":
        return AriaGcmCipher(key, variant=variant or "ARIA-128-GCM")
    if slug == "ascon-xof":
        return AsconXofCipher(key, variant=variant or "Ascon-XOF128")
    if slug == "mibs":
        return MibsCipher(key, variant=variant or "MIBS-64/80")
    if slug == "arion":
        return ArionHashCipher(key, variant=variant or "ArionHash-Goldilocks-4")
    if slug == "sm4-cmac":
        return Sm4CmacCipher(key, variant=variant or "SM4-128-CMAC")
    if slug == "sm4-ccm":
        return Sm4CcmCipher(key, variant=variant or "SM4-128-CCM", nonce=nonce if nonce else None)
    if slug == "sm4-xts":
        return Sm4XtsCipher(key, variant=variant or "SM4-128-XTS", tweak=nonce if nonce else None)
    if slug == "hmac-sm3":
        return HmacSm3Cipher(key, variant=variant or "HMAC-SM3")
    if slug == "hmac-sha3":
        return HmacSha3Cipher(key, variant=variant or "HMAC-SHA3-256")
    if slug == "hkdf-sha512":
        return HkdfSha512Cipher(key, variant=variant or "HKDF-SHA-512")
    if slug == "pbkdf2-sha512":
        return Pbkdf2Sha512Cipher(key, variant=variant or "PBKDF2-SHA512-c1")
    if slug == "camellia-cmac":
        return CamelliaCmacCipher(key, variant=variant or "Camellia-128-CMAC")
    if slug == "aria-cmac":
        return AriaCmacCipher(key, variant=variant or "ARIA-128-CMAC")
    if slug == "chacha12":
        return ChaCha12Cipher(key, nonce, variant=variant or "ChaCha12", counter=counter)
    if slug == "chacha8":
        return ChaCha8Cipher(key, nonce, variant=variant or "ChaCha8", counter=counter)
    if slug == "salsa20-12":
        return Salsa20_12Cipher(key, nonce, variant=variant or "Salsa20/12", counter=counter)
    if slug == "siphash-1-3":
        return SipHash13Cipher(key, nonce, variant=variant or "SipHash-1-3", counter=counter)
    if slug == "kuznyechik-mgm":
        return KuznyechikMgmCipher(key, variant=variant or "Kuznyechik-MGM-128", nonce=nonce if nonce else None)
    if slug == "hydra":
        return HydraCipher(key, nonce, variant=variant or "Hydra-Goldilocks-128", counter=counter)
    if slug == "zuc-256":
        return Zuc256Cipher(key, nonce, variant=variant or "ZUC-256", counter=counter)
    if slug == "magma-mgm":
        return MagmaMgmCipher(key, variant=variant or "Magma-MGM-64", nonce=nonce if nonce else None)
    if slug == "aes-ocb1":
        return AesOcb1Cipher(key, variant=variant or "AES-128-OCB1", nonce=nonce if nonce else None)
    if slug == "aes-cbc-mac":
        return AesCbcMacCipher(key, variant=variant or "AES-128-ECBC-MAC")
    if slug == "blake2bp":
        return Blake2bpHash(key, nonce, variant=variant or "BLAKE2bp-512", counter=counter)
    if slug == "blake2sp":
        return Blake2spHash(key, nonce, variant=variant or "BLAKE2sp-256", counter=counter)
    if slug == "xoodyak-aead":
        return XoodyakAeadCipher(key, nonce, variant=variant or "Xoodyak-AEAD-128", counter=counter)
    if slug == "roadrunner":
        return RoadRunneRCipher(key, variant=variant or "RoadRunneR-64/80")
    if slug == "lilliput":
        return LilliputCipher(key, variant=variant or "Lilliput-64/80")
    if slug == "rescue-xlix":
        return RescueXlixCipher(key, nonce, variant=variant or "Rescue-XLIX-Goldilocks-7", counter=counter)
    if slug == "scrypt":
        return ScryptCipher(key, nonce, variant=variant or "scrypt-N16-r1-p1", counter=counter)
    if slug == "argon2":
        return Argon2Cipher(key, nonce, variant=variant or "Argon2id-RFC9106", counter=counter)
    if slug == "xaes-256-gcm":
        return Xaes256GcmCipher(key, nonce, variant=variant or "XAES-256-GCM", counter=counter)
    if slug == "xchacha20-poly1305":
        return XChaCha20Poly1305Cipher(key, nonce, variant=variant or "XChaCha20-Poly1305", counter=counter)
    if slug == "aegis-256":
        return Aegis256Cipher(key, nonce, variant=variant or "AEGIS-256-128", counter=counter)
    if slug == "xsalsa20":
        return XSalsa20Cipher(key, nonce, variant=variant or "XSalsa20", counter=counter)
    if slug == "salsa20-8":
        return Salsa20_8Cipher(key, nonce, variant=variant or "Salsa20/8", counter=counter)
    if slug == "siphash-4-8":
        return SipHash48Cipher(key, nonce, variant=variant or "SipHash-4-8", counter=counter)
    if slug == "snow-v-gcm":
        return SnowVGcmCipher(key, nonce, variant=variant or "SNOW-V-GCM", counter=counter)
    if slug == "ascon-mac":
        return AsconMacCipher(key, nonce, variant=variant or "Ascon-Mac", counter=counter)
    if slug == "hkdf-sm3":
        return HkdfSm3Cipher(key, nonce, variant=variant or "HKDF-SM3", counter=counter)
    if slug == "sm4-gmac":
        return Sm4GmacCipher(key, nonce, variant=variant or "SM4-GMAC", counter=counter)
    if slug == "deoxys-i":
        return DeoxysICipher(key, nonce, variant=variant or "Deoxys-I-128-128", counter=counter)
    if slug == "shake128":
        return Shake128Cipher(key, variant=variant or "SHAKE128-256")
    if slug == "hmac-md5":
        return HmacMd5Cipher(key, variant=variant or "HMAC-MD5")
    if slug == "ascon-aead128":
        return AsconAead128Sp800232Cipher(key, nonce, variant=variant or "Ascon-AEAD128-SP800-232", counter=counter)
    if slug == "spritz":
        return SpritzCipher(key, nonce, variant=variant or "Spritz", counter=counter)
    if slug == "blake2x":
        return Blake2xHash(key, nonce, variant=variant or "BLAKE2Xs-32", counter=counter)
    if slug == "kbkdf-ctr":
        return KbkdfCtrCipher(key, nonce, variant=variant or "SP800-108-CTR-HMAC-SHA256", counter=counter)
    if slug == "kbkdf-cmac":
        return KbkdfCmacCipher(key, nonce, variant=variant or "SP800-108-CTR-AES-CMAC", counter=counter)
    if slug == "hkdf-sha384":
        return HkdfSha384Cipher(key, nonce, variant=variant or "HKDF-SHA-384", counter=counter)
    if slug == "hmac-sha384":
        return HmacSha384Cipher(key, variant=variant or "HMAC-SHA-384")
    if slug == "pbkdf2-sha1":
        return Pbkdf2Sha1Cipher(key, variant=variant or "PBKDF2-SHA1-c1")
    if slug == "sha384":
        return Sha384Hash(key, nonce, variant=variant or "SHA-384", counter=counter)
    if slug == "sha512-256":
        return Sha512_256Hash(key, nonce, variant=variant or "SHA-512/256", counter=counter)
    if slug == "aes-cfb":
        return AesCfbCipher(key, nonce, variant=variant or "AES-128-CFB128", counter=counter)
    if slug == "aes-ofb":
        return AesOfbCipher(key, nonce, variant=variant or "AES-128-OFB", counter=counter)
    if slug == "camellia-ccm":
        return CamelliaCcmCipher(key, nonce, variant=variant or "Camellia-128-CCM", counter=counter)
    if slug == "aria-ccm":
        return AriaCcmCipher(key, nonce, variant=variant or "ARIA-128-CCM", counter=counter)
    if slug == "sm4-cfb":
        return Sm4CfbCipher(key, nonce, variant=variant or "SM4-128-CFB128", counter=counter)
    if slug == "polyval":
        return PolyvalMac(key, nonce, variant=variant or "POLYVAL-128", counter=counter)
    if slug == "siphash-128":
        return SipHash128Cipher(key, nonce, variant=variant or "SipHash-2-4-128", counter=counter)
    if slug == "ascon-hash256":
        return AsconHash256Hash(key, nonce, variant=variant or "Ascon-Hash256-SP800-232", counter=counter)
    if slug == "ascon-xof128":
        return AsconXof128Hash(key, nonce, variant=variant or "Ascon-XOF128-SP800-232", counter=counter)
    if slug == "blake3-keyed":
        return Blake3KeyedMac(key, nonce, variant=variant or "BLAKE3-Keyed-256", counter=counter)
    if slug == "blake3-kdf":
        return Blake3KdfCipher(key, nonce, variant=variant or "BLAKE3-KDF", counter=counter)
    if slug == "blake2b-mac":
        return Blake2bMacCipher(key, nonce, variant=variant or "BLAKE2b-MAC-512", counter=counter)
    if slug == "blake2s-mac":
        return Blake2sMacCipher(key, nonce, variant=variant or "BLAKE2s-MAC-256", counter=counter)
    if slug == "sha224":
        return Sha224Hash(key, nonce, variant=variant or "SHA-224", counter=counter)
    if slug == "sha512-224":
        return Sha512_224Hash(key, nonce, variant=variant or "SHA-512/224", counter=counter)
    if slug == "hmac-sha224":
        return HmacSha224Cipher(key, nonce, variant=variant or "HMAC-SHA-224", counter=counter)
    if slug == "hkdf-sha1":
        return HkdfSha1Cipher(key, nonce, variant=variant or "HKDF-SHA-1", counter=counter)
    if slug == "cmac-tdes":
        return CmacTdesCipher(key, nonce, variant=variant or "TDEA-CMAC-3Key", counter=counter)
    if slug == "aes-cbc":
        return AesCbcCipher(key, nonce, variant=variant or "AES-128-CBC", counter=counter)
    if slug == "aes-ctr":
        return AesCtrCipher(key, nonce, variant=variant or "AES-128-CTR", counter=counter)
    if slug == "sm4-cbc":
        return Sm4CbcCipher(key, nonce, variant=variant or "SM4-128-CBC", counter=counter)
    if slug == "sm4-ctr":
        return Sm4CtrCipher(key, nonce, variant=variant or "SM4-128-CTR", counter=counter)
    if slug == "sm4-ofb":
        return Sm4OfbCipher(key, nonce, variant=variant or "SM4-128-OFB", counter=counter)
    if slug == "camellia-xts":
        return CamelliaXtsCipher(key, nonce, variant=variant or "Camellia-128-XTS", counter=counter)
    if slug == "aria-xts":
        return AriaXtsCipher(key, nonce, variant=variant or "ARIA-128-XTS", counter=counter)
    if slug == "ascon-cxof128":
        return AsconCxof128Hash(key, nonce, variant=variant or "Ascon-CXOF128-SP800-232", counter=counter)
    if slug == "aes-ff1":
        return AesFf1Cipher(key, nonce, variant=variant or "AES-128-FF1-Radix10", counter=counter)
    if slug == "aegis-128":
        return Aegis128Cipher(key, nonce, variant=variant or "AEGIS-128", counter=counter)
    if slug == "hchacha20":
        return HChaCha20Prf(key, nonce, variant=variant or "HChaCha20", counter=counter)
    if slug == "hsalsa20":
        return HSalsa20Prf(key, nonce, variant=variant or "HSalsa20", counter=counter)
    if slug == "kbkdf-fb":
        return KbkdfFeedbackCipher(key, nonce, variant=variant or "SP800-108-FB-HMAC-SHA256", counter=counter)
    if slug == "kbkdf-dpi":
        return KbkdfDoublePipelineCipher(key, nonce, variant=variant or "SP800-108-DPI-HMAC-SHA256", counter=counter)
    if slug == "sha3-224":
        return Sha3_224Hash(key, nonce, variant=variant or "SHA3-224", counter=counter)
    if slug == "hmac-ripemd160":
        return HmacRipemd160Cipher(key, nonce, variant=variant or "HMAC-RIPEMD160", counter=counter)
    if slug == "camellia-cbc":
        return CamelliaCbcCipher(key, nonce, variant=variant or "Camellia-128-CBC", counter=counter)
    if slug == "camellia-ctr":
        return CamelliaCtrCipher(key, nonce, variant=variant or "Camellia-128-CTR", counter=counter)
    if slug == "aria-cbc":
        return AriaCbcCipher(key, nonce, variant=variant or "ARIA-128-CBC", counter=counter)
    if slug == "aria-ctr":
        return AriaCtrCipher(key, nonce, variant=variant or "ARIA-128-CTR", counter=counter)
    if slug == "seed-cbc":
        return SeedCbcCipher(key, nonce, variant=variant or "SEED-128-CBC", counter=counter)
    if slug == "chaskey-8":
        return Chaskey8Mac(key, nonce, variant=variant or "Chaskey-8", counter=counter)
    if slug == "zuc-eia3":
        return ZucEia3Mac(key, nonce, variant=variant or "128-EIA3", counter=counter)
    if slug == "aes-cbc-cts":
        return AesCbcCtsCipher(key, nonce, variant=variant or "AES-128-CBC-CS3", counter=counter)
    if slug == "aes-ige":
        return AesIgeCipher(key, nonce, variant=variant or "AES-128-IGE", counter=counter)
    if slug == "aes-pcbc":
        return AesPcbcCipher(key, nonce, variant=variant or "AES-128-PCBC", counter=counter)
    if slug == "sha3-384":
        return Sha3_384Hash(key, nonce, variant=variant or "SHA3-384", counter=counter)
    if slug == "sha3-512":
        return Sha3_512Hash(key, nonce, variant=variant or "SHA3-512", counter=counter)
    if slug == "hmac-sha3-512":
        return HmacSha3_512Cipher(key, nonce, variant=variant or "HMAC-SHA3-512", counter=counter)
    if slug == "hkdf-sha224":
        return HkdfSha224Cipher(key, nonce, variant=variant or "HKDF-SHA-224", counter=counter)
    if slug == "pbkdf2-sha384":
        return Pbkdf2Sha384Cipher(key, nonce, variant=variant or "PBKDF2-HMAC-SHA384", counter=counter)
    if slug == "camellia-cfb":
        return CamelliaCfbCipher(key, nonce, variant=variant or "Camellia-128-CFB128", counter=counter)
    if slug == "camellia-ofb":
        return CamelliaOfbCipher(key, nonce, variant=variant or "Camellia-128-OFB", counter=counter)
    if slug == "aria-cfb":
        return AriaCfbCipher(key, nonce, variant=variant or "ARIA-128-CFB128", counter=counter)
    if slug == "aria-ofb":
        return AriaOfbCipher(key, nonce, variant=variant or "ARIA-128-OFB", counter=counter)
    if slug == "seed-ctr":
        return SeedCtrCipher(key, nonce, variant=variant or "SEED-128-CTR", counter=counter)
    if slug == "seed-cmac":
        return SeedCmacCipher(key, nonce, variant=variant or "SEED-128-CMAC", counter=counter)
    if slug == "snow-3g-uia2":
        return Snow3gUia2Mac(key, nonce, variant=variant or "128-UIA2", counter=counter)
    if slug == "kasumi-f9":
        return KasumiF9Mac(key, nonce, variant=variant or "KASUMI-f9", counter=counter)
    if slug == "ascon-prf":
        return AsconPrfCipher(key, nonce, variant=variant or "Ascon-Prf", counter=counter)
    if slug == "ascon-prfshort":
        return AsconPrfShortCipher(key, nonce, variant=variant or "Ascon-PrfShort", counter=counter)
    if slug == "xxtea":
        return XxteaCipher(key, nonce, variant=variant or "XXTEA-128", counter=counter)
    if slug == "halfsiphash":
        return HalfSipHashCipher(key, nonce, variant=variant or "HalfSipHash-2-4", counter=counter)
    if slug == "rijndael-256":
        return Rijndael256Cipher(key, nonce, variant=variant or "Rijndael-256/256", counter=counter)
    if slug == "threefish-1024":
        return Threefish1024Cipher(key, nonce, variant=variant or "Threefish-1024", counter=counter)
    if slug == "aes-ff3-1":
        return AesFf3_1Cipher(key, nonce, variant=variant or "AES-128-FF3-1-Radix10", counter=counter)
    if slug == "sm4-cbc-cts":
        return Sm4CbcCtsCipher(key, nonce, variant=variant or "SM4-128-CBC-CS3", counter=counter)
    if slug == "hmac-sha3-224":
        return HmacSha3_224Cipher(key, nonce, variant=variant or "HMAC-SHA3-224", counter=counter)
    if slug == "hmac-sha3-384":
        return HmacSha3_384Cipher(key, nonce, variant=variant or "HMAC-SHA3-384", counter=counter)
    if slug == "hkdf-sha3-256":
        return HkdfSha3_256Cipher(key, nonce, variant=variant or "HKDF-SHA3-256", counter=counter)
    if slug == "pbkdf2-sha224":
        return Pbkdf2Sha224Cipher(key, nonce, variant=variant or "PBKDF2-HMAC-SHA224", counter=counter)
    if slug == "pbkdf2-sm3":
        return Pbkdf2Sm3Cipher(key, nonce, variant=variant or "PBKDF2-HMAC-SM3", counter=counter)
    if slug == "des-cbc":
        return DesCbcCipher(key, nonce, variant=variant or "DES-CBC", counter=counter)
    if slug == "3des-cbc":
        return TdesCbcCipher(key, nonce, variant=variant or "3DES-EDE3-CBC", counter=counter)
    if slug == "blowfish-cbc":
        return BlowfishCbcCipher(key, nonce, variant=variant or "Blowfish-CBC", counter=counter)
    if slug == "twofish-cbc":
        return TwofishCbcCipher(key, nonce, variant=variant or "Twofish-128-CBC", counter=counter)
    if slug == "serpent-cbc":
        return SerpentCbcCipher(key, nonce, variant=variant or "Serpent-128-CBC", counter=counter)
    if slug == "kuznyechik-cmac":
        return KuznyechikCmacCipher(key, nonce, variant=variant or "Kuznyechik-CMAC", counter=counter)
    if slug == "kuznyechik-ctr":
        return KuznyechikCtrCipher(key, nonce, variant=variant or "Kuznyechik-CTR", counter=counter)
    if slug == "kuznyechik-cbc":
        return KuznyechikCbcCipher(key, nonce, variant=variant or "Kuznyechik-CBC", counter=counter)
    if slug == "magma-cmac":
        return MagmaCmacCipher(key, nonce, variant=variant or "Magma-CMAC", counter=counter)
    if slug == "magma-ctr":
        return MagmaCtrCipher(key, nonce, variant=variant or "Magma-CTR", counter=counter)
    if slug == "hmac-streebog":
        return HmacStreebogCipher(key, nonce, variant=variant or "HMAC-Streebog-256", counter=counter)
    if slug == "sm4-siv":
        return Sm4SivCipher(key, nonce, variant=variant or "SM4-SIV-256", counter=counter)
    if slug == "sm4-ocb":
        return Sm4OcbCipher(key, nonce, variant=variant or "SM4-128-OCB3", counter=counter)
    if slug == "seed-gcm":
        return SeedGcmCipher(key, nonce, variant=variant or "SEED-128-GCM", counter=counter)
    if slug == "twofish-ctr":
        return TwofishCtrCipher(key, nonce, variant=variant or "Twofish-128-CTR", counter=counter)
    if slug == "serpent-ctr":
        return SerpentCtrCipher(key, nonce, variant=variant or "Serpent-128-CTR", counter=counter)
    if slug == "hkdf-sha3-512":
        return HkdfSha3_512Cipher(key, nonce, variant=variant or "HKDF-SHA3-512", counter=counter)
    if slug == "pbkdf2-sha3-256":
        return Pbkdf2Sha3_256Cipher(key, nonce, variant=variant or "PBKDF2-HMAC-SHA3-256", counter=counter)
    if slug == "pbkdf2-sha3-512":
        return Pbkdf2Sha3_512Cipher(key, nonce, variant=variant or "PBKDF2-HMAC-SHA3-512", counter=counter)
    if slug == "hmac-blake2b":
        return HmacBlake2bCipher(key, nonce, variant=variant or "HMAC-BLAKE2b", counter=counter)
    if slug == "aes-256-gcm":
        return Aes256GcmCipher(key, nonce, variant=variant or "AES-256-GCM", counter=counter)
    if slug == "aes-256-cbc":
        return Aes256CbcCipher(key, nonce, variant=variant or "AES-256-CBC", counter=counter)
    if slug == "aes-256-ctr":
        return Aes256CtrCipher(key, nonce, variant=variant or "AES-256-CTR", counter=counter)
    if slug == "kmac-xof128":
        return KmacXof128Cipher(key, nonce, variant=variant or "KMACXOF128", counter=counter)
    if slug == "kmac-xof256":
        return KmacXof256Cipher(key, nonce, variant=variant or "KMACXOF256", counter=counter)
    if slug == "camellia-ocb":
        return CamelliaOcbCipher(key, nonce, variant=variant or "Camellia-128-OCB3", counter=counter)
    if slug == "aria-ocb":
        return AriaOcbCipher(key, nonce, variant=variant or "ARIA-128-OCB3", counter=counter)
    if slug == "sm4-eax":
        return Sm4EaxCipher(key, nonce, variant=variant or "SM4-128-EAX", counter=counter)
    if slug == "idea-cbc":
        return IdeaCbcCipher(key, nonce, variant=variant or "IDEA-128-CBC", counter=counter)
    if slug == "blowfish-ctr":
        return BlowfishCtrCipher(key, nonce, variant=variant or "Blowfish-CTR", counter=counter)
    if slug == "hmac-blake2s":
        return HmacBlake2sCipher(key, nonce, variant=variant or "HMAC-BLAKE2s", counter=counter)
    if slug == "hkdf-blake2b":
        return HkdfBlake2bCipher(key, nonce, variant=variant or "HKDF-BLAKE2b", counter=counter)
    if slug == "hkdf-blake2s":
        return HkdfBlake2sCipher(key, nonce, variant=variant or "HKDF-BLAKE2s", counter=counter)
    if slug == "pbkdf2-blake2b":
        return Pbkdf2Blake2bCipher(key, nonce, variant=variant or "PBKDF2-HMAC-BLAKE2b", counter=counter)
    if slug == "pbkdf2-blake2s":
        return Pbkdf2Blake2sCipher(key, nonce, variant=variant or "PBKDF2-HMAC-BLAKE2s", counter=counter)
    if slug == "aes-192-gcm":
        return Aes192GcmCipher(key, nonce, variant=variant or "AES-192-GCM", counter=counter)
    if slug == "aes-192-cbc":
        return Aes192CbcCipher(key, nonce, variant=variant or "AES-192-CBC", counter=counter)
    if slug == "aes-192-ctr":
        return Aes192CtrCipher(key, nonce, variant=variant or "AES-192-CTR", counter=counter)
    if slug == "aes-256-ccm":
        return Aes256CcmCipher(key, nonce, variant=variant or "AES-256-CCM", counter=counter)
    if slug == "aes-256-eax":
        return Aes256EaxCipher(key, nonce, variant=variant or "AES-256-EAX", counter=counter)
    if slug == "aes-256-ocb":
        return Aes256OcbCipher(key, nonce, variant=variant or "AES-256-OCB3", counter=counter)
    if slug == "aes-256-cmac":
        return Aes256CmacCipher(key, nonce, variant=variant or "AES-256-CMAC", counter=counter)
    if slug == "aes-256-xts":
        return Aes256XtsCipher(key, nonce, variant=variant or "XTS-AES-256", counter=counter)
    if slug == "aes-256-siv":
        return Aes256SivCipher(key, nonce, variant=variant or "AES-SIV-512", counter=counter)
    if slug == "kuznyechik-ofb":
        return KuznyechikOfbCipher(key, nonce, variant=variant or "Kuznyechik-OFB", counter=counter)
    if slug == "kuznyechik-cfb":
        return KuznyechikCfbCipher(key, nonce, variant=variant or "Kuznyechik-CFB128", counter=counter)
    if slug == "magma-cbc":
        return MagmaCbcCipher(key, nonce, variant=variant or "Magma-CBC", counter=counter)
    if slug == "magma-ofb":
        return MagmaOfbCipher(key, nonce, variant=variant or "Magma-OFB", counter=counter)
    if slug == "magma-cfb":
        return MagmaCfbCipher(key, nonce, variant=variant or "Magma-CFB64", counter=counter)
    if slug == "hmac-sha512-256":
        return HmacSha512_256Cipher(key, nonce, variant=variant or "HMAC-SHA-512/256", counter=counter)
    if slug == "hkdf-sha512-256":
        return HkdfSha512_256Cipher(key, nonce, variant=variant or "HKDF-SHA-512/256", counter=counter)
    if slug == "pbkdf2-sha512-256":
        return Pbkdf2Sha512_256Cipher(key, nonce, variant=variant or "PBKDF2-HMAC-SHA-512/256", counter=counter)
    if slug == "serpent-gcm":
        return SerpentGcmCipher(key, nonce, variant=variant or "Serpent-128-GCM", counter=counter)
    if slug == "twofish-gcm":
        return TwofishGcmCipher(key, nonce, variant=variant or "Twofish-128-GCM", counter=counter)
    if slug == "sm4-kw":
        return Sm4KwCipher(key, nonce, variant=variant or "SM4-128-KW", counter=counter)
    if slug == "aegis-128x4":
        return Aegis128X4Cipher(key, nonce or bytes(16), variant=variant or "AEGIS-128X4", counter=counter)
    if slug == "snow-vi":
        return SnowViCipher(key, nonce or bytes(16), variant=variant or "SNOW-Vi", counter=counter)
    if slug == "hctr2-256":
        return Hctr2Aes256Cipher(key, nonce or b"", variant=variant or "HCTR2-AES-256", counter=counter)
    if slug == "sm4-gcm-siv":
        return Sm4GcmSivCipher(key, nonce or bytes(12), variant=variant or "SM4-128-GCM-SIV", counter=counter)
    if slug == "aes-gcm-siv-256":
        return Aes256GcmSivCipher(key, nonce or bytes(12), variant=variant or "AES-256-GCM-SIV", counter=counter)
    if slug == "ascon-80pq":
        return Ascon80pqCipher(key, nonce or bytes(16), variant=variant or "Ascon-80pq", counter=counter)
    if slug == "qarma128":
        return Qarma128Cipher(key, nonce or bytes(16), variant=variant or "QARMA-128-9")
    if slug == "romulus-m":
        return RomulusMCipher(key, nonce or bytes(16), variant=variant or "Romulus-M", counter=counter)
    if slug == "esch256":
        return Esch256Hash(key, nonce, variant=variant or "Esch256", counter=counter)
    if slug == "esch384":
        return Esch384Hash(key, nonce, variant=variant or "Esch384", counter=counter)
    if slug == "turboshake256":
        return TurboShake256Hash(key, nonce, variant=variant or "TurboSHAKE256", counter=counter)
    if slug == "colm":
        return ColmCipher(key, nonce or bytes(8), variant=variant or "COLM_0-128", counter=counter)
    if slug == "aez":
        return AezCipher(key, nonce or bytes(12), variant=variant or "AEZ-v5-128", counter=counter)
    if slug == "grendel":
        return GrendelPermutation(key, nonce, variant=variant or "Grendel-Goldilocks-t3", counter=counter)
    if slug == "scarf":
        return ScarfCipher(key, nonce or bytes(6), variant=variant or "SCARF-10", counter=counter)
    if slug == "bipbip":
        return BipBipCipher(key, nonce or bytes(5), variant=variant or "BipBip-24", counter=counter)
    if slug == "vistrutah":
        return VistrutahCipher(key, nonce or bytes(16), variant=variant or "Vistrutah-256", counter=counter)
    if slug == "chilow":
        return ChiLow32Cipher(key, nonce or bytes(16), variant=variant or "ChiLow-32", counter=counter)
    if slug == "chichi":
        return ChiChiPrfCipher(key, nonce or bytes(8), variant=variant or "ChiChi-64", counter=counter)
    if slug == "qarmav2-128":
        return QarmaV2_128Cipher(key, nonce or bytes(16), variant=variant or "QARMAv2-128", counter=counter)
    if slug == "poseidon2-babybear":
        return Poseidon2BabyBearPermutation(key, nonce, variant=variant or "Poseidon2-BabyBear-t16", counter=counter)
    if slug == "isap-k-128a":
        return IsapK128aCipher(key, nonce or bytes(16), variant=variant or "ISAP-K-128a", counter=counter)
    if slug == "tinyjambu-256":
        return TinyJambu256Cipher(key, nonce or bytes(12), variant=variant or "TinyJAMBU-256", counter=counter)
    if slug == "romulus-h":
        return RomulusHHash(key, nonce, variant=variant or "Romulus-H", counter=counter)
    if slug == "mantis":
        return MantisCipher(key, nonce or bytes(8), variant=variant)
    if slug == "katan":
        return KatanCipher(key, variant=variant)
    if slug == "poly1305":
        return Poly1305Mac(key, nonce, variant, counter=counter)
    if slug == "chacha20-poly1305":
        return ChaCha20Poly1305Cipher(key, nonce, variant, counter=counter)
    if slug == "aes-gcm":
        return AesGcmCipher(key, nonce, variant, counter=counter)
    if slug == "aes-gcm-siv":
        return AesGcmSivCipher(key, nonce, variant, counter=counter)
    if slug == "xchacha20":
        return XChaCha20Cipher(key, nonce, variant, counter=counter)
    if slug == "kangarootwelve":
        return KangarooTwelveHash(key, nonce, variant, counter=counter)
    if slug == "xoodyak":
        return XoodyakCipher(key, nonce, variant, counter=counter)
    if slug == "griffin":
        return GriffinPermutation(key, nonce, variant, counter=counter)
    if slug == "rescue-prime":
        return RescuePrimePermutation(key, nonce, variant, counter=counter)
    if slug == "turboshake":
        return TurboShakeHash(key, nonce, variant, counter=counter)
    if slug == "blake2b":
        return Blake2bHash(key, nonce, variant, counter=counter)
    if slug == "tinyjambu":
        return TinyJambuCipher(key, nonce, variant, counter=counter)
    if slug == "sparkle":
        if variant and "SCHWAEMM" in variant.upper():
            return Schwaemm128128Cipher(key, nonce, variant, counter=counter)
        return SparkleHash(key, nonce, variant, counter=counter)
    if slug == "anemoi":
        return AnemoiPermutation(key, nonce, variant, counter=counter)
    if slug == "chaskey":
        return ChaskeyMac(key, nonce, variant, counter=counter)
    if slug == "blake2s":
        return Blake2sHash(key, nonce, variant, counter=counter)
    if slug == "ripemd128":
        return Ripemd128Hash(key, nonce, variant, counter=counter)
    if slug == "qarma64":
        return Qarma64Cipher(key, nonce or bytes(8), variant=variant)
    if slug == "blake3":
        return Blake3Hash(key, nonce, variant, counter=counter)
    if slug == "siphash":
        return SipHashCipher(key, nonce, variant, counter=counter)
    if slug == "poseidon2":
        return Poseidon2Permutation(key, nonce, variant, counter=counter)
    if slug == "deoxys-bc":
        return DeoxysBcCipher(key, nonce or b"", variant=variant)
    if slug == "ascon":
        if variant and "HASH" in variant.upper():
            return AsconHash(key, nonce, variant, counter=counter)
        return AsconAeadCipher(key, nonce, variant or "Ascon-128", counter=counter)
    if slug == "grain-128aead":
        return Grain128AeadCipher(key, nonce, counter=counter)
    if slug == "photon":
        return PhotonCipher(key, nonce, variant or "PHOTON-128/16/16", counter=counter)
    if slug == "xoodoo":
        return XoodooPermutation(key, nonce, variant or "Xoodoo[12]", counter=counter)
    if slug == "gimli":
        if variant and "HASH" in variant.upper():
            return GimliHash(key, nonce, variant, counter=counter)
        return GimliPermutation(key, nonce, variant or "Gimli", counter=counter)
    if slug in HASH_SLUGS:
        return HashFunction(slug, variant)
    if slug in STREAM_IMPLEMENTATIONS:
        return STREAM_IMPLEMENTATIONS[slug](key, nonce, counter=counter)
    if slug == "speck":
        if not variant:
            raise ValueError("SPECK requires a variant such as SPECK64/128")
        return speck_from_variant(variant, key)
    if slug == "simon":
        if not variant:
            raise ValueError("SIMON requires a variant such as SIMON64/128")
        return simon_from_variant(variant, key)
    if slug == "craft":
        return CraftCipher(key, nonce or bytes(8))
    if slug in ("skinny", "sparx"):
        if not variant:
            raise ValueError(f"{slug.upper()} requires a variant")
        return IMPLEMENTATIONS[slug](key, variant)  # type: ignore[call-arg]
    if slug in ("rc5", "rc6", "noekeon", "simeck", "kuznyechik", "magma", "twofish", "seed"):
        return IMPLEMENTATIONS[slug](key, variant=variant)  # type: ignore[call-arg]
    if slug not in IMPLEMENTATIONS:
        raise KeyError(f"no reference implementation for cipher '{slug}'")
    if slug == "cham":
        return IMPLEMENTATIONS[slug](key, variant)  # type: ignore[call-arg]
    return IMPLEMENTATIONS[slug](key)  # type: ignore[call-arg]


def supported() -> list[str]:
    return sorted(set(IMPLEMENTATIONS) | HASH_SLUGS | set(STREAM_IMPLEMENTATIONS)
                  | {"ascon", "grain-128aead", "blake3", "blake2s", "blake2b", "ripemd128",
                     "siphash", "poseidon2", "anemoi", "griffin", "rescue-prime",
                     "poly1305", "chacha20-poly1305", "chaskey", "aes-gcm", "aes-gcm-siv",
                     "xchacha20", "kangarootwelve", "turboshake", "tinyjambu", "sparkle", "xoodyak",
                     "snow-v", "rocca-s", "lol", "acorn", "ripemd160", "groestl", "jh", "skein",
                     "whirlpool", "streebog", "lsh", "reinforced-concrete", "haraka",
                     "aegis", "gift-cofb", "snow-3g", "rc4", "md4", "mimc",
                     "spongent", "elephant", "isap", "photon-beetle", "romulus",
                     "ocb3", "morus", "deoxys-ii",
                     "misty1", "3des", "cast128", "skipjack", "feal",
                     "rabbit", "hc128", "sosemanuk", "mickey", "tiger",
                     "klein", "printcipher", "princev2", "qarmav2", "orthros",
                     "khazad", "threefish", "shacal2", "poseidon", "gmimc",
                     "monolith", "kreyvium",
                     "aes-cmac", "hmac-sha256", "ghash", "aes-ccm", "aes-siv",
                     "sm4-gcm", "rc2", "md2", "kiasu-bc", "joltik", "forkskinny",
                     "saturnin", "pyjamask", "subterranean", "pasta",
                     "aes-xts", "aes-kw", "hkdf-sha256", "hmac-sha512", "cshake",
                     "kmac", "aes-ocb2", "anubis", "safer", "pride",
                     "snow-2", "grain-v1", "spook", "speedy", "tip5",
                     "aes-eax", "aes-kwp", "aes-gmac", "hmac-sha1", "pbkdf2-sha256",
                     "shake256", "tuplehash", "parallelhash", "desx", "shacal1",
                     "camellia-gcm", "aria-gcm", "ascon-xof", "mibs", "arion",
                     "sm4-cmac", "sm4-ccm", "sm4-xts", "hmac-sm3", "hmac-sha3",
                     "hkdf-sha512", "pbkdf2-sha512", "camellia-cmac", "aria-cmac",
                     "chacha12", "chacha8", "salsa20-12", "siphash-1-3",
                     "kuznyechik-mgm", "hydra",
                     "zuc-256", "magma-mgm", "aes-ocb1", "aes-cbc-mac",
                     "blake2bp", "blake2sp", "xoodyak-aead", "roadrunner",
                     "lilliput", "rescue-xlix",
                     "scrypt", "argon2", "xaes-256-gcm", "xchacha20-poly1305",
                     "aegis-256", "xsalsa20", "salsa20-8", "siphash-4-8",
                     "snow-v-gcm", "ascon-mac", "hkdf-sm3", "sm4-gmac",
                     "deoxys-i", "shake128", "hmac-md5",
                     "ascon-aead128", "spritz", "blake2x", "kbkdf-ctr", "kbkdf-cmac",
                     "hkdf-sha384", "hmac-sha384", "pbkdf2-sha1", "sha384", "sha512-256",
                     "aes-cfb", "aes-ofb", "camellia-ccm", "aria-ccm", "sm4-cfb",
                     "polyval", "siphash-128", "ascon-hash256", "ascon-xof128",
                     "blake3-keyed", "blake3-kdf", "blake2b-mac", "blake2s-mac",
                     "sha224", "sha512-224", "hmac-sha224", "hkdf-sha1", "cmac-tdes",
                     "aes-cbc", "aes-ctr", "sm4-cbc", "sm4-ctr", "sm4-ofb",
                     "camellia-xts", "aria-xts",
                     "ascon-cxof128", "aes-ff1", "aegis-128", "hchacha20", "hsalsa20",
                     "kbkdf-fb", "kbkdf-dpi", "sha3-224", "hmac-ripemd160",
                     "camellia-cbc", "camellia-ctr", "aria-cbc", "aria-ctr",
                     "seed-cbc", "chaskey-8",
                     "zuc-eia3", "aes-cbc-cts", "aes-ige", "aes-pcbc",
                     "sha3-384", "sha3-512", "hmac-sha3-512", "hkdf-sha224",
                     "pbkdf2-sha384", "camellia-cfb", "camellia-ofb",
                     "aria-cfb", "aria-ofb", "seed-ctr", "seed-cmac",
                     "snow-3g-uia2", "kasumi-f9", "ascon-prf", "ascon-prfshort",
                     "xxtea", "halfsiphash", "rijndael-256", "threefish-1024",
                     "aes-ff3-1", "sm4-cbc-cts", "hmac-sha3-224", "hmac-sha3-384",
                     "hkdf-sha3-256", "pbkdf2-sha224", "pbkdf2-sm3",
                     "des-cbc", "3des-cbc", "blowfish-cbc", "twofish-cbc", "serpent-cbc",
                     "kuznyechik-cmac", "kuznyechik-ctr", "kuznyechik-cbc", "magma-cmac", "magma-ctr",
                     "hmac-streebog", "sm4-siv", "sm4-ocb", "seed-gcm", "twofish-ctr",
                     "serpent-ctr", "hkdf-sha3-512", "pbkdf2-sha3-256", "pbkdf2-sha3-512", "hmac-blake2b",
                     "aes-256-gcm", "aes-256-cbc", "aes-256-ctr", "kmac-xof128", "kmac-xof256",
                     "camellia-ocb", "aria-ocb", "sm4-eax", "idea-cbc", "blowfish-ctr",
                     "hmac-blake2s", "hkdf-blake2b", "hkdf-blake2s", "pbkdf2-blake2b", "pbkdf2-blake2s",
                     "aes-192-gcm", "aes-192-cbc", "aes-192-ctr", "aes-256-ccm", "aes-256-eax",
                     "aes-256-ocb", "aes-256-cmac", "aes-256-xts", "aes-256-siv", "kuznyechik-ofb",
                     "kuznyechik-cfb", "magma-cbc", "magma-ofb", "magma-cfb", "hmac-sha512-256",
                     "hkdf-sha512-256", "pbkdf2-sha512-256", "serpent-gcm", "twofish-gcm", "sm4-kw",
                     "hctr2", "aegis-128x2", "ciminion", "neptune", "schwaemm", "rocca",
                     "aegis-128x4", "snow-vi", "hctr2-256", "sm4-gcm-siv",
                     "aes-gcm-siv-256", "ascon-80pq", "qarma128", "romulus-m",
                     "esch256", "esch384", "turboshake256", "colm",
                     "aez", "grendel", "scarf", "bipbip",
                     "vistrutah", "chilow", "chichi", "qarmav2-128",
                     "poseidon2-babybear", "isap-k-128a", "tinyjambu-256", "romulus-h"})
