import hashlib, hmac, base64, cbor2, pytest
from soft_fido2 import Fido2Authenticator, KeyPair
from soft_fido2.authenticator.fido2 import ClientError
from soft_fido2.symmetric_key import SymmetricKey
from soft_fido2.ctap import AuthenticatorAPI
from soft_fido2.ctap.error import CtapError
from soft_fido2.ctap import pinprotocols

b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def mk():
    return Fido2Authenticator(keyPair=KeyPair._generate_ecdsa256(), sKey=SymmetricKey(SymmetricKey.generate_key()))


CREATE = lambda ext: {"rp": {"id": "example.com", "name": "x"}, "user": {"id": b64(b"u"), "name": "u"},
          "challenge": b64(b"c"*32), "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
          "authenticatorSelection": {"residentKey": "required"}, "extensions": ext}


def authdata(rsp, key):
    return base64.urlsafe_b64decode(rsp["response"][key] + "==")


def att_authdata(rsp):
    return cbor2.loads(base64.urlsafe_b64decode(rsp["response"]["attestationObject"] + "=="))["authData"]


def prf_out(a, uv, inp):
    return hmac.new(a._get_cred_random(uv), hashlib.sha256(b"WebAuthn PRF\x00" + inp).digest(), hashlib.sha256).digest()


def test_create_prf_and_credprops():
    a = mk()
    r = a.credential_create(CREATE({"prf": {}, "credProps": True}))
    ad = att_authdata(r)
    assert ad[32] & 0x80 and ad[32] & 0x40                       # ED + AT
    assert cbor2.loads(ad[-14:]) == {"hmac-secret": True}        # ED map is the last item; credProps is NOT in authData
    assert r["getClientExtensionResults"] == {"prf": {"enabled": True}, "credProps": {"rk": True}}
    with pytest.raises(ClientError, match="NotSupportedError"):
        a.credential_create(CREATE({"prf": {"evalByCredential": {"AA": {"first": "AA"}}}}))


def test_create_credprops_only_no_ed():
    r = mk().credential_create(CREATE({"credProps": True}))
    assert att_authdata(r)[32] & 0x80 == 0
    assert r["getClientExtensionResults"] == {"credProps": {"rk": True}}


def test_no_extensions_no_ed():
    r = mk().credential_create(CREATE({}))
    assert att_authdata(r)[32] & 0x80 == 0 and r["getClientExtensionResults"] == {}


def test_cred_random():
    a, b = mk(), mk()
    assert a._get_cred_random(True) == a._get_cred_random(True)
    assert a._get_cred_random(True) != a._get_cred_random(False)
    assert a._get_cred_random(True) != b._get_cred_random(True)


def req(a, ext, allow=True):
    a.get_credential_id()
    o = {"challenge": b64(b"c"*32), "rpId": "example.com", "extensions": ext}
    if allow:
        o["allowCredentials"] = [{"type": "public-key", "id": a.get_credential_id()}]
    return a.credential_request(o, uv=False)


def test_request_prf_one_two_and_evalbycred():
    a = mk(); a.credential_create(CREATE({}))
    first, second = b"in-one", b"in-two"
    r = req(a, {"prf": {"eval": {"first": b64(first)}}})
    assert r["getClientExtensionResults"]["prf"]["results"] == {"first": b64(prf_out(a, True, first))}
    ad = authdata(r, "authenticatorData")
    assert ad[32] & 0x04                                         # UV forced although uv=False
    r2 = req(a, {"prf": {"eval": {"first": b64(first), "second": b64(second)}}})
    assert r2["getClientExtensionResults"]["prf"]["results"] == {"first": b64(prf_out(a, True, first)), "second": b64(prf_out(a, True, second))}
    cid = a.get_credential_id()
    r3 = req(a, {"prf": {"eval": {"first": b64(b"wrong")}, "evalByCredential": {cid: {"first": b64(first)}}}})
    assert r3["getClientExtensionResults"]["prf"]["results"]["first"] == b64(prf_out(a, True, first))   # evalByCredential beats eval


def test_request_prf_errors():
    a = mk(); a.credential_create(CREATE({}))
    with pytest.raises(ClientError, match="NotSupportedError"):
        req(a, {"prf": {"evalByCredential": {"AAAA": {"first": "AA"}}}}, allow=False)
    for bad in ["", "!!!", b64(b"not-an-allowed-id")]:
        with pytest.raises(ClientError, match="SyntaxError"):
            req(a, {"prf": {"evalByCredential": {bad: {"first": "AA"}}}})


def hs_input(auth, protocol, salts=b"\x01"*32, tamper=False, plat=None):
    plat = plat or pinprotocols.generate_key_agreement_key()
    shared = pinprotocols.ecdh(plat, pinprotocols.cose_public_key(auth.public_key()), protocol)
    enc = pinprotocols.encrypt(shared, salts, protocol)
    sa = pinprotocols.authenticate(shared, enc, protocol)
    if tamper:
        sa = bytes(len(sa))
    d = {1: pinprotocols.cose_public_key(plat.public_key()), 2: enc, 3: sa}
    if protocol != 1:
        d[4] = protocol                                          # protocol 1 => pinUvAuthProtocol absent
    return d, shared


@pytest.mark.parametrize("protocol", [1, 2])
def test_authenticator_errors_and_roundtrip(protocol):
    a = mk(); auth = pinprotocols.generate_key_agreement_key()
    f = AuthenticatorAPI._process_hmac_secret
    d, shared = hs_input(auth, protocol)
    out = f(a, d, False, True, auth)
    assert pinprotocols.decrypt(shared, out["hmac-secret"], protocol) == hmac.new(a._get_cred_random(False), b"\x01"*32, hashlib.sha256).digest()
    d, _ = hs_input(auth, protocol, tamper=True)
    with pytest.raises(CtapError) as e:
        f(a, d, True, True, auth)
    assert e.value.status == 0x33                                # bad saltAuth
    d, _ = hs_input(auth, protocol, salts=b"\x01"*48)
    with pytest.raises(CtapError) as e:
        f(a, d, True, True, auth)
    assert e.value.status == 0x02                                # salt length not 32/64
    d, _ = hs_input(auth, protocol)
    with pytest.raises(CtapError) as e:
        f(a, d, True, False, auth)
    assert e.value.status == 0x2B                                # up=False


def test_unsupported_protocol_rejected():
    a = mk(); auth = pinprotocols.generate_key_agreement_key()
    d, _ = hs_input(auth, 1)
    d[4] = 3
    with pytest.raises(CtapError) as e:
        AuthenticatorAPI._process_hmac_secret(a, d, True, True, auth)
    assert e.value.status == 0x02


def test_mc():
    a = mk(); auth = pinprotocols.generate_key_agreement_key()
    d, shared = hs_input(auth, 2, salts=b"\x02"*64)
    out = AuthenticatorAPI._hmac_secret_mc_outputs(a, {"hmac-secret": True, "hmac-secret-mc": d}, True, auth)
    assert out["hmac-secret"] is True and len(pinprotocols.decrypt(shared, out["hmac-secret-mc"], 2)) == 64
    with pytest.raises(CtapError) as e:
        AuthenticatorAPI._hmac_secret_mc_outputs(a, {"hmac-secret-mc": d}, True, auth)
    assert e.value.status == 0x14                                # hmac-secret-mc without hmac-secret


def test_strict_b64():
    f = Fido2Authenticator._strict_urlb64_decode
    assert f("AQID") == b"\x01\x02\x03" and f("AQI") == b"\x01\x02"
    for bad in ["", "A", "AQ=D", "A*Q", "AQ+/"]:
        with pytest.raises(ValueError):
            f(bad)


# ---- full CTAP path (CBORCommand -> AuthenticatorAPI) -------------------------------------------------------------
import time
from unittest.mock import patch
from soft_fido2.key_pair import KeyPair as _KP, KeyUtils
from soft_fido2.ctap import CBORCommand

CID = bytes([1, 2, 3, 4])
RP = "example.com"


@pytest.fixture
def ctap_env():
    plat = _KP.generate_ecdsa()
    AuthenticatorAPI._open_keys.clear()
    AuthenticatorAPI._open_keys[CID] = {"upv": "present", "tStart": time.time()}
    with patch("soft_fido2.ctap.api.KeyUtils._get_platform_kp", return_value=plat):
        yield plat
    AuthenticatorAPI._open_keys.clear()


def run(cmd_byte, req):
    body = cbor2.dumps(req)
    cmd = CBORCommand(CID, (len(body) + 2).to_bytes(2, "big") + bytes([cmd_byte]) + body)
    cmd.unpack()
    assert cmd.response_ready
    return bytes(cmd.response)


def ctap_make_credential(exts):
    rsp = run(0x01, {1: b"h" * 32, 2: {"id": RP, "name": "x"}, 3: {"id": b"u", "name": "u"},
                     4: [{"type": "public-key", "alg": -7}], 6: exts})
    assert rsp[0] == 0
    return cbor2.loads(rsp[1:])[2]


def cred_id_of(auth_data):
    n = int.from_bytes(auth_data[53:55], "big")
    return auth_data[55:55 + n]


def ctap_get_assertion(cred_id, exts):
    return run(0x02, {1: RP, 2: b"h" * 32, 3: [{"type": "public-key", "id": cred_id}], 4: exts})


def platform_hs_input(protocol=1, **kw):
    kp = AuthenticatorAPI._get_or_create_pin_token_kp(CID)
    return hs_input(kp.get_private(), protocol, **kw)


def expected_cred_random(plat, cred_id, uv):
    skey = SymmetricKey(KeyUtils.get_passkey_seed(RP.encode(), plat.get_private(),
                                                  info=AuthenticatorAPI._get_hkdf_info()).decode())
    return Fido2Authenticator(credId=cred_id, aaguid=[0] * 16, caKeyPair=plat, caCert=None, sKey=skey)._get_cred_random(uv)


def test_ctap_make_credential_hmac_secret(ctap_env):
    ad = ctap_make_credential({"hmac-secret": True})
    assert ad[32] & 0x80 and ad[32] & 0x40
    assert cbor2.loads(ad[-14:]) == {"hmac-secret": True}


def test_ctap_get_assertion_hmac_secret(ctap_env):
    cred_id = cred_id_of(ctap_make_credential({}))
    d, shared = platform_hs_input(salts=b"\x01" * 32)
    rsp = ctap_get_assertion(cred_id, {"hmac-secret": d})
    assert rsp[0] == 0
    ad = cbor2.loads(rsp[1:])[2]
    assert ad[32] & 0x80
    out = pinprotocols.decrypt(shared, cbor2.loads(ad[37:])["hmac-secret"], 1)
    assert out == hmac.new(expected_cred_random(ctap_env, cred_id, False), b"\x01" * 32, hashlib.sha256).digest()


def test_ctap_get_assertion_two_salts(ctap_env):
    cred_id = cred_id_of(ctap_make_credential({}))
    d, shared = platform_hs_input(salts=b"\x01" * 32 + b"\x02" * 32)
    rsp = ctap_get_assertion(cred_id, {"hmac-secret": d})
    assert rsp[0] == 0
    assert len(pinprotocols.decrypt(shared, cbor2.loads(cbor2.loads(rsp[1:])[2][37:])["hmac-secret"], 1)) == 64


def test_ctap_get_assertion_bad_salt_auth(ctap_env):
    cred_id = cred_id_of(ctap_make_credential({}))
    d, _ = platform_hs_input(tamper=True)
    assert ctap_get_assertion(cred_id, {"hmac-secret": d})[0] == 0x33


def test_ctap_get_assertion_hmac_secret_protocol_2(ctap_env):
    cred_id = cred_id_of(ctap_make_credential({}))
    d, shared = platform_hs_input(2, salts=b"\x01" * 32)
    rsp = ctap_get_assertion(cred_id, {"hmac-secret": d})
    assert rsp[0] == 0
    ad = cbor2.loads(rsp[1:])[2]
    out = pinprotocols.decrypt(shared, cbor2.loads(ad[37:])["hmac-secret"], 2)
    assert out == hmac.new(expected_cred_random(ctap_env, cred_id, False), b"\x01" * 32, hashlib.sha256).digest()


def test_ctap_get_assertion_unsupported_protocol(ctap_env):
    cred_id = cred_id_of(ctap_make_credential({}))
    d, _ = platform_hs_input()
    d[4] = 3
    assert ctap_get_assertion(cred_id, {"hmac-secret": d})[0] == 0x02


def test_ctap_get_assertion_no_key_agreement(ctap_env):
    cred_id = cred_id_of(ctap_make_credential({}))
    d, _ = hs_input(pinprotocols.generate_key_agreement_key(), 1)
    assert ctap_get_assertion(cred_id, {"hmac-secret": d})[0] == 0x33     # no key agreement key fetched on this CID


def test_ctap_make_credential_hmac_secret_mc(ctap_env):
    import io
    d, shared = platform_hs_input(salts=b"\x02" * 64)
    ad = ctap_make_credential({"hmac-secret": True, "hmac-secret-mc": d})
    assert ad[32] & 0x80
    n = int.from_bytes(ad[53:55], "big")
    buf = io.BytesIO(ad[55 + n:])
    cbor2.load(buf)                                              # credentialPublicKey
    ext = cbor2.load(buf)
    assert ext["hmac-secret"] is True and len(pinprotocols.decrypt(shared, ext["hmac-secret-mc"], 1)) == 64


def test_ctap_make_credential_hmac_secret_mc_without_hmac_secret(ctap_env):
    d, _ = platform_hs_input()
    rsp = run(0x01, {1: b"h" * 32, 2: {"id": RP, "name": "x"}, 3: {"id": b"u", "name": "u"},
                     4: [{"type": "public-key", "alg": -7}], 6: {"hmac-secret-mc": d}})
    assert rsp[0] == 0x14


def test_get_info_advertises_hmac_secret_mc():
    with patch("soft_fido2.ctap.cborcmd.CBORCommand.gather_user_presence", return_value=True):
        rsp = run(0x04, {})
    assert rsp[0] == 0
    info = cbor2.loads(rsp[1:])
    assert info[2] == ["hmac-secret", "hmac-secret-mc"] and info[6] == [2, 1]


# ---- pinUvAuthParam per protocol --------------------------------------------------------------------------------
def _set_token(protocol):
    token = pinprotocols.new_pin_token()
    AuthenticatorAPI._open_keys[CID].update({"pinAuth": token, "pin_protocol": protocol})
    return token


def _mc_with_param(param, protocol=None):
    req = {1: b"h" * 32, 2: {"id": RP, "name": "x"}, 3: {"id": b"u", "name": "u"},
           4: [{"type": "public-key", "alg": -7}], 8: param}
    if protocol is not None:
        req[9] = protocol
    return run(0x01, req)[0]


@pytest.mark.parametrize("protocol", [1, 2])
def test_ctap_make_credential_pin_uv_auth_param(ctap_env, protocol):
    token = _set_token(protocol)
    assert _mc_with_param(pinprotocols.authenticate(token, b"h" * 32, protocol), protocol) == 0


def test_ctap_make_credential_param_length_mismatch(ctap_env):
    token = _set_token(2)
    assert _mc_with_param(pinprotocols.authenticate(token, b"h" * 32, 1), 2) == 0x33          # 16 byte param, protocol 2


def test_ctap_make_credential_protocol_mismatch(ctap_env):
    token = _set_token(1)                                                            # token issued under protocol 1
    assert _mc_with_param(pinprotocols.authenticate(token, b"h" * 32, 2), 2) == 0x33


def test_ctap_make_credential_unsupported_protocol(ctap_env):
    token = _set_token(1)
    assert _mc_with_param(pinprotocols.authenticate(token, b"h" * 32, 1), 3) == 0x02


@pytest.mark.parametrize("protocol", [1, 2])
def test_ctap_get_assertion_pin_uv_auth_param(ctap_env, protocol):
    cred_id = cred_id_of(ctap_make_credential({}))
    token = _set_token(protocol)
    req = {1: RP, 2: b"h" * 32, 3: [{"type": "public-key", "id": cred_id}],
           6: pinprotocols.authenticate(token, b"h" * 32, protocol)}
    if protocol != 1:
        req[7] = protocol
    assert run(0x02, req)[0] == 0
    req[6] = pinprotocols.authenticate(token, b"x" * 32, protocol)
    assert run(0x02, req)[0] == 0x33
