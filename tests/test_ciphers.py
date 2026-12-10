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


def test_piccolo_official_vectors():
    cases = [
        ("00112233445566778899", "0123456789abcdef", "8d2bff9935f84056"),
        ("00112233445566778899aabbccddeeff", "0123456789abcdef", "5ec42cea657b89ff"),
    ]
    for key, plaintext, ciphertext in cases:
        c = create_cipher("piccolo", key)
        assert c.encrypt_hex(plaintext) == ciphertext
        assert c.decrypt_hex(ciphertext) == plaintext


def test_cham_official_vectors():
    cases = [
        ("000102030405060708090a0b0c0d0e0f", "CHAM-64/128",
         "0011223344556677", "3c45bc63fadc4ebf"),
        ("000102030405060708090a0b0c0d0e0f", "CHAM-128/128",
         "00112233445566778899aabbccddeeff", "346074c3c50057b532ec648df7329348"),
        ("000102030405060708090a0b0c0d0e0ff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", "CHAM-128/256",
         "00112233445566778899aabbccddeeff", "a0c899a85cd529c9380d67abc87a4f0c"),
    ]
    for key, variant, plaintext, ciphertext in cases:
        c = create_cipher("cham", key, variant)
        assert c.encrypt_hex(plaintext) == ciphertext
        assert c.decrypt_hex(ciphertext) == plaintext


def test_led_reference_vectors():
    cases = [
        ("0123456789abcdef", "0123456789abcdef", "fdd6fb9845f81456"),
        ("0123456789abcdef0123456789abcdef", "0123456789abcdef", "3131c231205c3664"),
    ]
    for key, plaintext, ciphertext in cases:
        c = create_cipher("led", key)
        assert c.encrypt_hex(plaintext) == ciphertext
        assert c.decrypt_hex(ciphertext) == plaintext


def test_rectangle_official_vectors():
    cases = [
        ("00" * 10, "00" * 8, "2d96e354e8b10874"),
        ("00" * 16, "00" * 8, "aee6361344a499ee"),
    ]
    for key, plaintext, ciphertext in cases:
        c = create_cipher("rectangle", key)
        assert c.encrypt_hex(plaintext) == ciphertext
        assert c.decrypt_hex(ciphertext) == plaintext


def test_prince_official_vectors():
    cases = [
        ("00" * 16, "00" * 8, "818665aa0d02dfda"),
        ("00" * 8 + "ff" * 8, "00" * 8, "78a54cbe737bb7ef"),
        ("00" * 8 + "fedcba9876543210", "0123456789abcdef", "ae25ad3ca8fa9ccf"),
    ]
    for key, plaintext, ciphertext in cases:
        c = create_cipher("prince", key)
        assert c.encrypt_hex(plaintext) == ciphertext
        assert c.decrypt_hex(ciphertext) == plaintext


def test_twine_official_vectors():
    cases = [
        ("00112233445566778899", "0123456789abcdef", "7c1f0f80b1df9c28"),
        ("00112233445566778899aabbccddeeff", "0123456789abcdef", "979ff9b379b5a9b8"),
    ]
    for key, plaintext, ciphertext in cases:
        c = create_cipher("twine", key)
        assert c.encrypt_hex(plaintext) == ciphertext
        assert c.decrypt_hex(ciphertext) == plaintext


def test_hight_official_vectors():
    cases = [
        ("00112233445566778899aabbccddeeff", "00" * 8, "00f418aed94f03f2"),
        ("ffeeddccbbaa99887766554433221100", "0011223344556677", "23ce9f72e543e6d8"),
    ]
    for key, plaintext, ciphertext in cases:
        c = create_cipher("hight", key)
        assert c.encrypt_hex(plaintext) == ciphertext
        assert c.decrypt_hex(ciphertext) == plaintext


def test_lea_official_vectors():
    cases = [
        (
            "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
            "101112131415161718191a1b1c1d1e1f",
            "9fc84e3528c6c6185532c7a704648bfd",
        ),
        (
            "0f1e2d3c4b5a69788796a5b4c3d2e1f0f0e1d2c3b4a59687",
            "202122232425262728292a2b2c2d2e2f",
            "6fb95e325aad1b878cdcf5357674c6f2",
        ),
        (
            "0f1e2d3c4b5a69788796a5b4c3d2e1f0f0e1d2c3b4a5968778695a4b3c2d1e0f",
            "303132333435363738393a3b3c3d3e3f",
            "d651aff647b189c13a8900ca27f9e197",
        ),
    ]
    for key, plaintext, ciphertext in cases:
        c = create_cipher("lea", key)
        assert c.encrypt_hex(plaintext) == ciphertext
        assert c.decrypt_hex(ciphertext) == plaintext


def test_camellia_rfc3713_vectors():
    block = "0123456789abcdeffedcba9876543210"
    cases = [
        ("0123456789abcdeffedcba9876543210", "67673138549669730857065648eabe43"),
        (
            "0123456789abcdeffedcba98765432100011223344556677",
            "b4993401b3e996f84ee5cee7d79b09b9",
        ),
        (
            "0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff",
            "9acc237dff16d76c20ef7c919e3a7509",
        ),
    ]
    for key, ciphertext in cases:
        c = create_cipher("camellia", key)
        assert c.encrypt_hex(block) == ciphertext
        assert c.decrypt_hex(ciphertext) == block


def test_chacha20_rfc8439_vector():
    key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    plaintext = (
        "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f662027"
        "39393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020"
        "666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e"
    )
    ciphertext = (
        "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
        "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
        "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
        "5af90bbf74a35be6b40b8eedf2785e42874d"
    )
    c = create_cipher(
        "chacha20", key,
        nonce_hex="000000000000004a00000000",
        counter=1,
    )
    assert c.encrypt_hex(plaintext) == ciphertext
    assert c.decrypt_hex(ciphertext) == plaintext


def test_salsa20_estream_vector():
    key = "80" + "00" * 15
    plaintext = "00" * 64
    ciphertext = (
        "4dfa5e481da23ea09a31022050859936da52fcee218005164f267cb65f5cfd7f"
        "2b4f97e0ff16924a52df269515110a07f9e460bc65ef95da58f740b7d1dbb0aa"
    )
    c = create_cipher("salsa20", key, nonce_hex="00" * 8)
    assert c.encrypt_hex(plaintext) == ciphertext
    assert c.decrypt_hex(ciphertext) == plaintext
