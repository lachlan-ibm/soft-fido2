import hashlib, hmac
from cryptography.hazmat.primitives.asymmetric import ec
from soft_fido2.ctap import pinprotocols as pp

seed = b"WebAuthn PRF test vectors"
sk = lambda n: int.from_bytes(hashlib.sha256(seed + bytes([n])).digest(), "big")
plat = ec.derive_private_key(sk(4), ec.SECP256R1())          # platform_key_agreement_private_key
auth = ec.derive_private_key(sk(5), ec.SECP256R1())          # authenticator key agreement key
cred_random = hashlib.sha256(seed + b"\x06").digest()        # authenticator_cred_random
iv = lambda n: hashlib.sha256(seed + bytes([n])).digest()[:16]   # 07/08 salt_enc, 09/0a output_enc (protocol 2)
salt = lambda v: hashlib.sha256(b"WebAuthn PRF\x00" + v).digest()
first, second = seed + b"\x02", seed + b"\x03"


def test_vectors():
    assert pp.cose_public_key(auth.public_key())[-2].hex() == "a30522c2de402b561965c3cf949a1cab020c6f6ea36fcf7e911ac1a0f1515300"
    assert pp.cose_public_key(auth.public_key())[-3].hex() == "9961a929abdb2f42e6566771887d41484d889e735e3248518a53112d2b915f00"

    # protocol 2, one salt
    s2 = pp.ecdh(plat, pp.cose_public_key(auth.public_key()), 2)
    assert s2.hex() == "0c63083de8170101d38bcf8bd72309568ddb4550867e23404b35d85712f7c20d8bc911ee23c06034cbc14290b9669bec07739053c5a416e313ef905c79955876"
    assert pp.ecdh(auth, pp.cose_public_key(plat.public_key()), 2) == s2          # both sides agree
    enc = pp.encrypt(s2, salt(first), 2, iv=iv(7))
    assert enc.hex() == "23dde5e3462daf36559b85c4ac5f9656aa9bfd81c1dc2bf8533c8b9f3882854786b4f500e25b4e3d81f7fc7c74236229"
    assert pp.verify(s2, enc, pp.authenticate(s2, enc, 2), 2)
    o1 = hmac.new(cred_random, salt(first), hashlib.sha256).digest()
    assert o1.hex() == "3c33e07d202c3b029cc21f1722767021bf27d595933b3d2b6a1b9d5dddc77fae"
    oenc = pp.encrypt(s2, o1, 2, iv=iv(9))
    assert oenc.hex() == "3bfaa48f7952330d63e35ff8cd5bca48d2a12823828915749287256ab146272f9fb437bf65691243c3f504bd7ea6d5e6"
    assert pp.decrypt(s2, oenc, 2) == o1

    # protocol 2, two salts
    enc2 = pp.encrypt(s2, salt(first) + salt(second), 2, iv=iv(8))
    assert enc2.hex() == "d9f4236403e0fe843a8e4e5be764d120904c198ad6e77b089876a3391961f183b0008b4ca66b91cd72aa35b6151ff981f6e5649f3c040e6615ad7dd8ae96ef23b229a5c97c3f0dcd8605eee166ce163a"
    o2 = hmac.new(cred_random, salt(second), hashlib.sha256).digest()
    assert o2.hex() == "a62a8773b19cda90d7ed4ef72a80a804320dbd3997e2f663805ad1fd3293d50b"
    oenc2 = pp.encrypt(s2, o1 + o2, 2, iv=iv(10))
    assert oenc2.hex() == "90ee52f739043bc17b3488a74306d7801debb5b61f18662c648a25b5b5678ede482cdaff99a537a44f064fcb10ce6e04dfd27619dc96a0daff8507e499296b1eecf0981f7c8518b277a7a3018f5ec6fb"

    # protocol 1 (zero IV, so deterministic)
    s1 = pp.ecdh(plat, pp.cose_public_key(auth.public_key()), 1)
    assert s1.hex() == "23e5ed7157c25892b77732fb9c8a107e3518800db2af4142f9f4adfacb771d39"
    assert pp.encrypt(s1, salt(first), 1).hex() == "ab8c878bb05d04700f077ed91845ec9c503c925cb12b327ddbeb4243c397f913"
    assert pp.encrypt(s1, o1, 1).hex() == "15d4e4f3f04109b492b575c1b38c28585b6719cf8d61304215108d939f37ccfb"
    assert pp.decrypt(s1, pp.encrypt(s1, o1, 1), 1) == o1
    assert len(pp.authenticate(s1, b"x", 1)) == 16 and len(pp.authenticate(s2, b"x", 2)) == 32


import pytest
from soft_fido2.ctap.error import CtapError


def test_parse_protocol():
    assert pp.parse_protocol(None) == 1
    assert pp.parse_protocol(1) == 1 and pp.parse_protocol(2) == 2
    for bad in (0, 3, "1"):
        with pytest.raises(CtapError) as e:
            pp.parse_protocol(bad)
        assert e.value.status == 0x02


def test_new_pin_token_is_32_bytes_and_random():
    assert len(pp.new_pin_token()) == 32 and pp.new_pin_token() != pp.new_pin_token()


@pytest.mark.parametrize("protocol", [1, 2])
def test_decrypt_pin_hash(protocol):
    shared = pp.ecdh(plat, pp.cose_public_key(auth.public_key()), protocol)
    h = hashlib.sha256(b"1234").digest()[:16]
    enc = pp.encrypt(shared, h, protocol)
    assert len(enc) == (16 if protocol == 1 else 32)
    assert pp.decrypt_pin_hash(shared, enc, protocol) == h
    with pytest.raises(CtapError) as e:
        pp.decrypt_pin_hash(shared, pp.encrypt(shared, h * 2, protocol), protocol)   # 32 byte hash
    assert e.value.status == 0x02


@pytest.mark.parametrize("protocol, size", [(1, 16), (2, 32)])
def test_token_verify_lengths(protocol, size):
    token = pp.new_pin_token()
    param = pp.authenticate(token, b"h" * 32, protocol)
    assert len(param) == size and pp.verify(token, b"h" * 32, param, protocol)
    other = 2 if protocol == 1 else 1
    assert not pp.verify(token, b"h" * 32, pp.authenticate(token, b"h" * 32, other), protocol)
