from symagent.ciphers import create_cipher


def test_aes_fips197():
    c = create_cipher("aes", "000102030405060708090a0b0c0d0e0f")
    assert c.encrypt_hex("00112233445566778899aabbccddeeff") == "69c4e0d86a7b0430d8cdb78070b4c55a"
    assert c.decrypt_hex("69c4e0d86a7b0430d8cdb78070b4c55a") == "00112233445566778899aabbccddeeff"


def test_aes_zero_vector():
    c = create_cipher("aes", "00" * 16)
    assert c.encrypt_hex("00" * 16) == "66e94bd4ef8a2c3b884cfa59ca342b2e"


def test_sm4_standard_vector():
    key = "0123456789abcdeffedcba9876543210"
    c = create_cipher("sm4", key)
    assert c.encrypt_hex(key) == "681edf34d206965e86b3e94f536e4246"
    assert c.decrypt_hex("681edf34d206965e86b3e94f536e4246") == key


def test_present_standard_vector():
    c = create_cipher("present", "00" * 10)
    assert c.encrypt_hex("00" * 8) == "5579c1387b228445"
    assert c.decrypt_hex("5579c1387b228445") == "00" * 8


def test_speck32_64_vector():
    c = create_cipher("speck", "1918111009080100", "SPECK32/64")
    assert c.encrypt_hex("6574694c") == "a86842f2"
    assert c.decrypt_hex("a86842f2") == "6574694c"


def test_speck64_128_vector():
    c = create_cipher("speck", "1b1a1918131211100b0a090803020100", "SPECK64/128")
    assert c.encrypt_hex("3b7265747475432d") == "8c6fa548454e028b"
    assert c.decrypt_hex("8c6fa548454e028b") == "3b7265747475432d"


def test_gift64_reference_vectors():
    c = create_cipher("gift", "00" * 16)
    assert c.encrypt_hex("00" * 8) == "f62bc3ef34f775ac"
    assert c.decrypt_hex("f62bc3ef34f775ac") == "00" * 8
    c2 = create_cipher("gift", "fedcba9876543210fedcba9876543210")
    assert c2.encrypt_hex("fedcba9876543210") == "c1b71f66160ff587"


def test_tea_reference_vectors():
    c = create_cipher("tea", "00" * 16)
    assert c.encrypt_hex("00" * 8) == "41ea3a0a94baa940"
    assert c.decrypt_hex("41ea3a0a94baa940") == "00" * 8
    c2 = create_cipher("tea", "0123456789abcdeffedcba9876543210")
    assert c2.encrypt_hex("0123456789abcdef") == "17b5ba5198581091"


def test_xtea_reference_vectors():
    c = create_cipher("xtea", "00" * 16)
    assert c.encrypt_hex("00" * 8) == "dee9d4d8f7131ed9"
    assert c.decrypt_hex("dee9d4d8f7131ed9") == "00" * 8
    c2 = create_cipher("xtea", "0123456789abcdef0123456789abcdef")
    assert c2.encrypt_hex("0123456789abcdef") == "27e795e076b2b537"
