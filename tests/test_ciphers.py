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


def test_present_reduced_rounds_roundtrip():
    from symagent.ciphers.present import PresentCipher

    c = PresentCipher(bytes.fromhex("00" * 10), rounds=4)
    plaintext = "0123456789abcdef"
    ciphertext = c.encrypt_hex(plaintext)
    assert ciphertext != plaintext
    assert c.decrypt_hex(ciphertext) == plaintext
    # Full implementation remains unchanged.
    assert create_cipher("present", "00" * 10).encrypt_hex("00" * 8) == "5579c1387b228445"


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


def test_lblock_official_vectors():
    cases = [
        ("00000000000000000000", "0000000000000000", "c218185308e75bcd"),
        ("0123456789abcdeffedc", "0123456789abcdef", "4b7179d8ebee0c26"),
    ]
    for key, plaintext, ciphertext in cases:
        c = create_cipher("lblock", key)
        assert c.encrypt_hex(plaintext) == ciphertext
        assert c.decrypt_hex(ciphertext) == plaintext


def test_midori64_official_vectors():
    cases = [
        ("00000000000000000000000000000000", "0000000000000000", "3c9cceda2bbd449a"),
        ("687ded3b3c85b3f35b1009863e2a8cbf", "42c20fd3b586879e", "66bcdc6270d901cd"),
    ]
    for key, plaintext, ciphertext in cases:
        c = create_cipher("midori", key)
        assert c.encrypt_hex(plaintext) == ciphertext
        assert c.decrypt_hex(ciphertext) == plaintext


def test_skinny_official_vectors():
    cases = [
        ("SKINNY-64/64", "f5269826fc681238", "06034f957724d19d", "bb39dfb2429b8ac7"),
        ("SKINNY-64/128", "9eb93640d088da6376a39d1c8bea71e1", "cf16cfe8fd0f98aa", "6ceda1f43de92b9e"),
        ("SKINNY-64/192", "ed00c85b120d68618753e24bfd908f60b2dbb41b422dfcd0", "530c61d35e8663c3", "dd2cf1a8f330303c"),
        ("SKINNY-128/128", "4f55cfb0520cac52fd92c15f37073e93", "f20adb0eb08b648a3b2eeed1f0adda14", "22ff30d498ea62d7e45b476e33675b74"),
        ("SKINNY-128/256", "009cec81605d4ac1d2ae9e3085d7a1f31ac123ebfc00fddcf01046ceeddfcab3", "3a0c47767a26a68dd382a695e7022e25", "b731d98a4bde147a7ed4a6f16b9b587f"),
    ]
    for variant, key, plaintext, ciphertext in cases:
        c = create_cipher("skinny", key, variant)
        assert c.encrypt_hex(plaintext) == ciphertext
        assert c.decrypt_hex(ciphertext) == plaintext


def test_craft_official_vectors():
    c = create_cipher("craft", "27a6781a43f364bc916708d5fbb5aefe", nonce_hex="54cd94ffd0670a58")
    assert c.encrypt_hex("5734f006d8d88a3e") == "a17d6bd4beeb996f"
    assert c.decrypt_hex("a17d6bd4beeb996f") == "5734f006d8d88a3e"
    c = create_cipher("craft", "00" * 16, nonce_hex="00" * 8)
    assert c.encrypt_hex("00" * 8) == "f630538883063100"


def test_warp_official_vectors():
    cases = [
        ("0123456789abcdeffedcba9876543210", "00112233445566778899aabbccddeeff", "923c64f92827ee62b9667dd2548fb12c"),
        ("0acd022f680a547fee03c0867b09e3d7", "af6cdd90fc5a6eaa897bcd1208d391e1", "6123995f1924d31425641acdd058dd46"),
    ]
    for key, plaintext, ciphertext in cases:
        c = create_cipher("warp", key)
        assert c.encrypt_hex(plaintext) == ciphertext
        assert c.decrypt_hex(ciphertext) == plaintext


def test_sparx_official_vectors():
    cases = [
        ("SPARX-64/128", "00112233445566778899aabbccddeeff", "0123456789abcdef", "2bbef15201f55f98"),
        ("SPARX-128/128", "00112233445566778899aabbccddeeff", "0123456789abcdeffedcba9876543210", "1cee75407dbf23d8e0ee1597f42852d8"),
        ("SPARX-128/256", "00112233445566778899aabbccddeeffffeeddccbbaa99887766554433221100", "0123456789abcdeffedcba9876543210", "3328e63714c76ce632d15a54e4b0c820"),
    ]
    for variant, key, plaintext, ciphertext in cases:
        c = create_cipher("sparx", key, variant)
        assert c.encrypt_hex(plaintext) == ciphertext
        assert c.decrypt_hex(ciphertext) == plaintext


def test_clefia_rfc6114_vectors():
    cases = [
        ("ffeeddccbbaa99887766554433221100", "de2bf2fd9b74aacdf1298555459494fd"),
        ("ffeeddccbbaa99887766554433221100f0e0d0c0b0a09080", "e2482f649f028dc480dda184fde181ad"),
        ("ffeeddccbbaa99887766554433221100f0e0d0c0b0a090807060504030201000", "a1397814289de80c10da46d1fa48b38a"),
    ]
    for key, ciphertext in cases:
        c = create_cipher("clefia", key)
        assert c.encrypt_hex("000102030405060708090a0b0c0d0e0f") == ciphertext
        assert c.decrypt_hex(ciphertext) == "000102030405060708090a0b0c0d0e0f"


def test_trivium_estream_vectors():
    c = create_cipher("trivium", "80000000000000000000", nonce_hex="00" * 10)
    assert c.encrypt_hex("00" * 16) == "38eb86ff730d7a9caf8df13a4420540d"
    c = create_cipher("trivium", "0f62b5085bae0154a7fa", nonce_hex="288ff65dc42b92f960c7")
    assert c.encrypt_hex("00" * 16) == "a4386c6d7624983fea8dbe7314e5fe1f"


def test_grain128_reference_vectors():
    c = create_cipher("grain-128", "0123456789abcdef123456789abcdef0",
                      nonce_hex="0123456789abcdef12345678")
    assert c.encrypt_hex("00" * 16) == "afb5babfa8de896b4b9c6acaf7c4fbfd"
    c = create_cipher("grain-128", "80" + "00" * 15, nonce_hex="00" * 12)
    assert c.encrypt_hex("00" * 16) == "c9e02c746a64b948e103677385ca0f96"


def test_zuc_standard_vectors():
    cases = [
        ("00" * 16, "00" * 16, "27bede74018082da"),
        ("ff" * 16, "ff" * 16, "0657cfa07096398b"),
        ("3d4c4be96a82fdaeb58f641db17b455b", "84319aa8de6915ca1f6bda6bfbd8c766", "14f1c2723279c419"),
    ]
    for key, iv, ciphertext in cases:
        c = create_cipher("zuc", key, nonce_hex=iv)
        assert c.encrypt_hex("00" * 8) == ciphertext


def test_ascon_kat_vectors():
    key = "000102030405060708090a0b0c0d0e0f"
    nonce = key
    c = create_cipher("ascon", key, "Ascon-128", nonce_hex=nonce)
    assert c.encrypt_hex("") == "e355159f292911f794cb1432a0103a8a"
    assert c.decrypt_hex("e355159f292911f794cb1432a0103a8a") == ""
    c = create_cipher("ascon", key, "Ascon-128", nonce_hex=nonce)
    assert c.encrypt_hex("00") == "bc18c3f4e39eca7222490d967c79bffc92"
    c = create_cipher("ascon", key, "Ascon-128a", nonce_hex=nonce)
    assert c.encrypt_hex("") == "7a834e6f09210957067b10fd831f0078"
    c = create_cipher("ascon", key, "Ascon-128a", nonce_hex=nonce)
    assert c.encrypt_hex("00") == "6e652b55bfdc8cad2ec43815b1666b1a3a"
    h = create_cipher("ascon", "", "Ascon-Hash")
    assert h.digest_hex("") == "7346bc14f036e87ae03d0997913088f5f68411434b3cf8b54fa796a80d251f91"


def test_grain128aead_kat_vectors():
    c = create_cipher("grain-128aead", "00" * 16, "Grain-128AEADv2", nonce_hex="00" * 12)
    assert c.encrypt_hex("") == "7137d5998c2de4a5"
    assert c.decrypt_hex("7137d5998c2de4a5") == ""
    c = create_cipher(
        "grain-128aead", "000102030405060708090a0b0c0d0e0f",
        "Grain-128AEADv2", nonce_hex="000102030405060708090a0b",
    )
    assert c.encrypt_hex("00") == "21aaa5a068ea941db3"


def test_gimli_hash_vectors():
    h = create_cipher("gimli", "", "Gimli-Hash")
    assert h.digest_hex("") == "b0634b2c0b082aedc5c0a2fe4ee3adcfc989ec05de6f00addb04b3aaac271f67"
    message = "5468657265277320706c656e747920666f722074686520626f7468206f662075732c206d61792074686520626573742044776172662077696e2e"
    assert h.digest_hex(message) == "4afb3ff784c7ad6943d49cf5da79facfa7c4434e1ce44f5dd4b28f91a84d22c8"


def test_xoodoo_permutation_vector():
    x = create_cipher("xoodoo", "", "Xoodoo[12]")
    assert x.digest_hex("00" * 48) == (
        "8dd8d589bffc63a9192d231b14a0a5ff0681b136fec1c7afbe7ce5aebd4075a7"
        "70e8862ec9b7f5fef2ad4f8b62404f5e"
    )


def test_photon_reference_vectors():
    p = create_cipher("photon", "", "PHOTON-128/16/16")
    assert p.digest_hex("") == "ab68c00e242d3d14cae579d803ea3c83"
    assert p.digest_hex("6161616161616161") == "e536acb41d225ec52365e858b569cb3d"


def test_alzette_reference_vectors():
    c = create_cipher("alzette", "b7e15162")
    assert c.encrypt_hex("00" * 8) == "44dd4de9e5581f2d"
    assert c.decrypt_hex("44dd4de9e5581f2d") == "00" * 8
    assert c.encrypt_hex("0123456789abcdef") == "a5b649c9334b82a5"
