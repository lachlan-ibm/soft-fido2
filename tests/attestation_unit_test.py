#!/bin/python3

from cryptography.hazmat.primitives.asymmetric import utils, ec
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from soft_fido2 import Fido2Authenticator, KeyPair, CertUtils
from fido2.webauthn import CollectedClientData, AttestationObject
import base64
import hashlib
import json
import cbor2 as cbor
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes


def test_E2E(fido2_server, fido2_user):
    attestation_options, state = fido2_server.register_begin(fido2_user)
    attestation_options = dict(attestation_options)['publicKey']
    #attestation_options['challenge'] = base64.urlsafe_b64encode(attestation_options['challenge']).decode('utf-8')
    #attestation_options['user']['id'] = base64.urlsafe_b64encode(attestation_options['user']['id']).decode('utf-8')
    authenticator = Fido2Authenticator()
    attestation = authenticator.credential_create(attestation_options)
    
    # Create a response dictionary that matches what the server expects
    response = {
        'id': attestation['id'],
        'rawId': attestation['rawId'],
        'response': {
            'clientDataJSON': attestation['response']['clientDataJSON'],
            'attestationObject': attestation['response']['attestationObject']
        },
        'type': 'public-key'
    }
    
    fido2_server.register_complete(state, response)


def test_Authenticator_Data(fido2_server, fido2_user):
    attestation_options, _ = fido2_server.register_begin(fido2_user)
    attestation_options = dict(attestation_options)['publicKey']
    #attestation_options['challenge'] = base64.urlsafe_b64encode(attestation_options['challenge']).decode('utf-8')
    #attestation_options['user']['id'] = base64.urlsafe_b64encode(attestation_options['user']['id']).decode('utf-8')
    authenticator = Fido2Authenticator(keyPair=KeyPair._generate_ecdsa256())
    attestation = authenticator.credential_create(attestation_options)
    from fido2.attestation.packed import PackedAttestation
    verifier = PackedAttestation()
    serverAttestationObject = AttestationObject(authenticator._urlb64_decode(attestation.get('response', {}).get('attestationObject')))
    serverClientData = CollectedClientData(base64.urlsafe_b64decode(attestation["response"]["clientDataJSON"]))
    verifier.verify(serverAttestationObject.att_stmt,
            serverAttestationObject.auth_data, serverClientData.hash)


def test_Client_Data_JSON(fido2_server, fido2_user):
    attestation_options, state = fido2_server.register_begin(fido2_user)
    attestation_options = dict(attestation_options)['publicKey']
    #attestation_options['challenge'] = base64.urlsafe_b64encode(attestation_options['challenge']).decode('utf-8')
    #attestation_options['user']['id'] = base64.urlsafe_b64encode(attestation_options['user']['id']).decode('utf-8')
    authenticator = Fido2Authenticator()
    attestation = authenticator.credential_create(attestation_options)
    serverClientData = CollectedClientData(authenticator._urlb64_decode(attestation["response"]["clientDataJSON"]))


def test_RSA_Signing(fido2_server, fido2_user):
    attestation_options, _ = fido2_server.register_begin(fido2_user)
    attestation_options = dict(attestation_options)['publicKey']
    #attestation_options['challenge'] = base64.urlsafe_b64encode(attestation_options['challenge']).decode('utf-8')
    #attestation_options['user']['id'] = base64.urlsafe_b64encode(attestation_options['user']['id']).decode('utf-8')
    caKp = KeyPair.generate_rsa()
    subject = x509.Name([
        x509.NameAttribute(x509.NameOID.COMMON_NAME, u'root'),
        x509.NameAttribute(x509.NameOID.ORGANIZATIONAL_UNIT_NAME, u'Github Actions')
    ])
    caCert = CertUtils.gen_ca_cert(subject=subject, keyPair=caKp)
    authenticator = Fido2Authenticator(keyPair=KeyPair.generate_rsa(), caKeyPair=caKp, caCert=caCert)
    attestation = authenticator.credential_create(attestation_options, atteStmtFmt='packed')
    cdj = base64.urlsafe_b64decode(attestation.get("response", {}).get("clientDataJSON"))
    clientDataHash = hashlib.sha256( cdj ).digest()
    attestationObject = cbor.loads(base64.urlsafe_b64decode(attestation.get("response", {}).get("attestationObject")))
    authData = attestationObject.get("authData")
    attStmt = attestationObject.get("attStmt")
    cert = x509.load_der_x509_certificate(attStmt.get('x5c')[0], default_backend())
    pubKey = cert.public_key()
    if not isinstance(pubKey, RSAPublicKey):
        assert False, "Wrong key type"
    #RSA key
    pubKey.verify(attStmt.get('sig'), authData + clientDataHash, padding.PKCS1v15(), hashes.SHA256())
    #EC Key
    #hasher = hashes.Hash(hashes.SHA256())
    #hasher.update(authData + clientDataHash)
    #pubKey.verify(attStmt.get('sig'), hasher.finalize(), ec.ECDSA(hashes.SHA256()))


def test_EC_Signing(fido2_server, fido2_user):
    attestation_options, _ = fido2_server.register_begin(fido2_user)
    attestation_options = dict(attestation_options)['publicKey']
    #attestation_options['challenge'] = base64.urlsafe_b64encode(attestation_options['challenge']).decode('utf-8')
    #attestation_options['user']['id'] = base64.urlsafe_b64encode(attestation_options['user']['id']).decode('utf-8')
    caKp = KeyPair._generate_ecdsa256()
    subject = x509.Name([
        x509.NameAttribute(x509.NameOID.COMMON_NAME, u'root'),
        x509.NameAttribute(x509.NameOID.ORGANIZATIONAL_UNIT_NAME, u'Github Actions')
    ])
    caCert = CertUtils.gen_ca_cert(subject=subject, keyPair=caKp)
    authenticator = Fido2Authenticator(keyPair=KeyPair._generate_ecdsa256(), caKeyPair=caKp, caCert=caCert)
    attestation = authenticator.credential_create(attestation_options, atteStmtFmt='packed')
    cdj = base64.urlsafe_b64decode(attestation.get("response", {}).get("clientDataJSON"))
    clientDataHash = hashlib.sha256( cdj ).digest()
    attestationObject = cbor.loads(base64.urlsafe_b64decode(attestation.get("response", {}).get("attestationObject")))
    authData = attestationObject.get("authData")
    attStmt = attestationObject.get("attStmt")
    cert = x509.load_der_x509_certificate(attStmt.get('x5c')[0], default_backend())
    pubKey = cert.public_key()
    if not isinstance(pubKey, ec.EllipticCurvePublicKey):
        assert False, "Wrong key type"
    hasher = hashes.Hash(hashes.SHA256())
    hasher.update(authData + clientDataHash)
    pubKey.verify(attStmt.get('sig'), 
                  hasher.finalize(), 
                  ec.ECDSA(utils.Prehashed(hashes.SHA256())))

def test_Attestation_Object(fido2_server, fido2_user):
    attestation_options, _ = fido2_server.register_begin(fido2_user)
    attestation_options = dict(attestation_options)['publicKey']
    #attestation_options['challenge'] = base64.urlsafe_b64encode(attestation_options['challenge']).decode('utf-8')
    #attestation_options['user']['id'] = base64.urlsafe_b64encode(attestation_options['user']['id']).decode('utf-8')
    authenticator = Fido2Authenticator()
    attestation = authenticator.credential_create(attestation_options)
    AttestationObject(base64.urlsafe_b64decode(attestation.get("response", {}).get("attestationObject")))


#### Attestation format tests ####

def test_Packed_RSA_Attestation(fido2_server, fido2_user):
    from fido2.attestation.packed import PackedAttestation
    verifier = PackedAttestation()
    attestation_options, _ = fido2_server.register_begin(fido2_user)
    attestation_options = dict(attestation_options)['publicKey']
    #attestation_options['challenge'] = base64.urlsafe_b64encode(attestation_options['challenge']).decode('utf-8')
    #attestation_options['user']['id'] = base64.urlsafe_b64encode(attestation_options['user']['id']).decode('utf-8')
    authenticator = Fido2Authenticator(keyPair=KeyPair.generate_rsa())
    attestation = authenticator.credential_create(attestation_options)
    serverAttestationObject = AttestationObject(authenticator._urlb64_decode(attestation.get('response', {}).get('attestationObject')))
    serverClientData = CollectedClientData(base64.urlsafe_b64decode(attestation["response"]["clientDataJSON"]))
    verifier.verify(serverAttestationObject.att_stmt,
            serverAttestationObject.auth_data, serverClientData.hash)



def test_Packed_EC_Attestation(fido2_server, fido2_user):
    from fido2.attestation.packed import PackedAttestation
    verifier = PackedAttestation()
    attestation_options, _ = fido2_server.register_begin(fido2_user)
    attestation_options = dict(attestation_options)['publicKey']
    #attestation_options['challenge'] = base64.urlsafe_b64encode(attestation_options['challenge']).decode('utf-8')
    #attestation_options['user']['id'] = base64.urlsafe_b64encode(attestation_options['user']['id']).decode('utf-8')
    authenticator = Fido2Authenticator(keyPair=KeyPair._generate_ecdsa256())
    attestation = authenticator.credential_create(attestation_options)
    serverAttestationObject = AttestationObject(authenticator._urlb64_decode(attestation.get('response', {}).get('attestationObject')))
    serverClientData = CollectedClientData(base64.urlsafe_b64decode(attestation["response"]["clientDataJSON"]))
    verifier.verify(serverAttestationObject.att_stmt,
            serverAttestationObject.auth_data, serverClientData.hash)

#def test_EC_TPM_Attestation(fido2_server, fido2_user):
#    from fido2.attestation.tpm import TpmAttestation
#    verifier = TpmAttestation()
#    attestation_options, _ = fido2_server.register_begin(fido2_user)
#    attestation_options = dict(attestation_options)['publicKey']
#    #attestation_options['challenge'] = base64.urlsafe_b64encode(attestation_options['challenge']).decode('utf-8')
#    #attestation_options['user']['id'] = base64.urlsafe_b64encode(attestation_options['user']['id']).decode('utf-8')
#    caKeyPair = KeyPair.generate_ecdsa()
#    caCert = CertUtils.gen_ca_cert(
#        subject=x509.Name([ x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "aye.be.key.tpm.ca") ]),
#        lifetime=999, keyPair=caKeyPair)
#    authenticator = Fido2Authenticator(
#        keyPair=KeyPair._generate_ecdsa256(), caKeyPair=caKeyPair, caCert=caCert)
#    attestation = authenticator.credential_create(attestation_options, atteStmtFmt="tpm")
#    serverAttestationObject = AttestationObject(authenticator._urlb64_decode(attestation.get('response', {}).get('attestationObject')))
#    serverClientData = CollectedClientData(base64.urlsafe_b64decode(attestation["response"]["clientDataJSON"]))
#    verifier.verify(serverAttestationObject.att_stmt,
#            serverAttestationObject.auth_data, serverClientData.hash)


def _verify_ec_tpm_attestation(fido2_server, fido2_user, key_pair, hash_alg):
    from fido2.attestation.tpm import TpmAttestation
    verifier = TpmAttestation()
    attestation_options, _ = fido2_server.register_begin(fido2_user)
    attestation_options = dict(attestation_options)['publicKey']
    caKeyPair = KeyPair.generate_ecdsa()
    caCert = CertUtils.gen_ca_cert(
        subject=x509.Name([ x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "aye.be.key.tpm.ca") ]),
        lifetime=999, keyPair=caKeyPair)
    authenticator = Fido2Authenticator(
        keyPair=key_pair, caKeyPair=caKeyPair, caCert=caCert, hashingAlg=hash_alg)
    attestation = authenticator.credential_create(attestation_options, atteStmtFmt="tpm")
    serverAttestationObject = AttestationObject(authenticator._urlb64_decode(attestation.get('response', {}).get('attestationObject')))
    serverClientData = CollectedClientData(base64.urlsafe_b64decode(attestation["response"]["clientDataJSON"]))
    verifier.verify(serverAttestationObject.att_stmt,
            serverAttestationObject.auth_data, serverClientData.hash)
    return serverAttestationObject.att_stmt


def test_EC_TPM_Attestation_P256_SHA256(fido2_server, fido2_user):
    att_stmt = _verify_ec_tpm_attestation(
        fido2_server, fido2_user, KeyPair._generate_ecdsa256(), hashes.SHA256())
    assert att_stmt["alg"] == -7
    assert len(att_stmt["pubArea"]) == 86
    assert len(att_stmt["certInfo"]) == 105


def test_EC_TPM_Attestation_P384_SHA384(fido2_server, fido2_user):
    att_stmt = _verify_ec_tpm_attestation(
        fido2_server, fido2_user, KeyPair._generate_ecdsa384(), hashes.SHA384())
    assert att_stmt["alg"] == -35
    assert len(att_stmt["pubArea"]) == 118
    assert len(att_stmt["certInfo"]) == 137


def test_EC_TPM_Attestation_P521_SHA512(fido2_server, fido2_user):
    att_stmt = _verify_ec_tpm_attestation(
        fido2_server, fido2_user, KeyPair.generate_ecdsa(), hashes.SHA512())
    assert att_stmt["alg"] == -36
    assert len(att_stmt["pubArea"]) == 154
    assert len(att_stmt["certInfo"]) == 169



def test_RSA_TPM_Attestation(fido2_server, fido2_user):
    from fido2.attestation.tpm import TpmAttestation
    verifier = TpmAttestation()
    attestation_options, _ = fido2_server.register_begin(fido2_user)
    attestation_options = dict(attestation_options)['publicKey']
    #attestation_options['challenge'] = base64.urlsafe_b64encode(attestation_options['challenge']).decode('utf-8')
    #attestation_options['user']['id'] = base64.urlsafe_b64encode(attestation_options['user']['id']).decode('utf-8')
    caKeyPair = KeyPair.generate_rsa()
    caCert = CertUtils.gen_ca_cert(
        subject=x509.Name([ x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "aye.be.key.tpm.ca") ]),
        lifetime=999, keyPair=caKeyPair)
    authenticator = Fido2Authenticator(
                keyPair=KeyPair.generate_rsa(), caKeyPair=caKeyPair, caCert=caCert)
    attestation = authenticator.credential_create(attestation_options, atteStmtFmt="tpm")
    serverAttestationObject = AttestationObject(authenticator._urlb64_decode(attestation.get('response', {}).get('attestationObject')))
    serverClientData = CollectedClientData(base64.urlsafe_b64decode(attestation["response"]["clientDataJSON"]))
    verifier.verify(serverAttestationObject.att_stmt,
            serverAttestationObject.auth_data, serverClientData.hash)


def test_Android_Keystore_Attestation(fido2_server, fido2_user):
    #TODO not really verified
    attestation_options, _ = fido2_server.register_begin(fido2_user)
    attestation_options = dict(attestation_options)['publicKey']
    caKeyPair = KeyPair.generate_rsa()
    caCert = CertUtils.gen_ca_cert(
        subject=x509.Name([ x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "aye.be.key.test.ca") ]),
        lifetime=999, keyPair=caKeyPair)
    authenticator = Fido2Authenticator(
            keyPair=KeyPair.generate_rsa(), caKeyPair=caKeyPair, caCert=caCert)
    attestation = authenticator.credential_create(attestation_options, atteStmtFmt="android-key")
    assert isinstance(attestation, dict), attestation
    id = attestation['id']
    rawid = attestation['rawId']
    assert id == rawid, attestation
    rsp = attestation['response']
    assert isinstance(rsp, dict), rsp
    b64attobj = rsp['attestationObject']
    b64cdj = rsp['clientDataJSON']
    import cbor2
    attobj = cbor2.loads(base64.urlsafe_b64decode(b64attobj))
    assert isinstance(attobj, dict)
    stmt = attobj['attStmt']
    fmt = attobj['fmt']
    authdata = attobj['authData']
    assert fmt == 'android-key', fmt
    assert isinstance(stmt, dict)
    assert stmt['alg'] == -257 # RSASHA256 only
    x5clist = stmt['x5c']
    assert len(x5clist) == 2, x5clist # authenticator + ca certs
    assert x5clist[1] == CertUtils.get_encoded( caCert ), "unexpected cert as ca"
    hasher = hashes.Hash(hashes.SHA256())
    hasher.update(base64.urlsafe_b64decode(b64cdj))
    cdh = hasher.finalize()
    toSign = authdata + cdh
    assert isinstance(authenticator.kp, KeyPair)
    pubkey = authenticator.kp.get_public()
    assert isinstance(pubkey, RSAPublicKey)
    pubkey.verify(stmt['sig'], toSign, padding.PKCS1v15(), hashes.SHA256())

def test_Android_Safetynet_Attestation(fido2_server, fido2_user):
    from fido2.attestation.android import AndroidSafetynetAttestation
    verifier = AndroidSafetynetAttestation()
    attestation_options, _ = fido2_server.register_begin(fido2_user)
    attestation_options = dict(attestation_options)['publicKey']
    #attestation_options['challenge'] = base64.urlsafe_b64encode(attestation_options['challenge']).decode('utf-8')
    #attestation_options['user']['id'] = base64.urlsafe_b64encode(attestation_options['user']['id']).decode('utf-8')
    caKeyPair = KeyPair.generate_rsa()
    caCert = CertUtils.gen_ca_cert(
        subject=x509.Name([ x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "aye.be.key.test.ca") ]),
        lifetime=999, keyPair=caKeyPair)
    authenticator = Fido2Authenticator(
            keyPair=KeyPair.generate_rsa(), caKeyPair=caKeyPair, caCert=caCert)
    attestation = authenticator.credential_create(attestation_options, atteStmtFmt="android-safetynet")
    serverAttestationObject = AttestationObject(authenticator._urlb64_decode(attestation.get('response', {}).get('attestationObject')))
    serverClientData = CollectedClientData(base64.urlsafe_b64decode(attestation["response"]["clientDataJSON"]))
    verifier.verify(serverAttestationObject.att_stmt,
            serverAttestationObject.auth_data, serverClientData.hash)


def test_Apple_AnonCA_Attestation(fido2_server, fido2_user):
    from fido2.attestation.apple import AppleAttestation
    verifier = AppleAttestation()
    attestation_options, _ = fido2_server.register_begin(fido2_user)
    attestation_options = dict(attestation_options)['publicKey']
    #attestation_options['challenge'] = base64.urlsafe_b64encode(attestation_options['challenge']).decode('utf-8')
    #attestation_options['user']['id'] = base64.urlsafe_b64encode(attestation_options['user']['id']).decode('utf-8')
    caKeyPair = KeyPair.generate_rsa()
    caCert = CertUtils.gen_ca_cert(
        subject=x509.Name([ x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "aye.be.key.test.ca") ]),
        lifetime=999, keyPair=caKeyPair)
    authenticator = Fido2Authenticator(
            keyPair=KeyPair.generate_rsa(), caKeyPair=caKeyPair, caCert=caCert)
    attestation = authenticator.credential_create(attestation_options, atteStmtFmt="apple")
    serverAttestationObject = AttestationObject(authenticator._urlb64_decode(attestation.get('response', {}).get('attestationObject')))
    serverClientData = CollectedClientData(base64.urlsafe_b64decode(attestation["response"]["clientDataJSON"]))
    verifier.verify(serverAttestationObject.att_stmt,
            serverAttestationObject.auth_data, serverClientData.hash)


def test_None_EC256_Attestation(fido2_server, fido2_user):
    from fido2.attestation import NoneAttestation
    verifier = NoneAttestation()
    attestation_options, _ = fido2_server.register_begin(fido2_user)
    attestation_options = dict(attestation_options)['publicKey']
    #attestation_options['challenge'] = base64.urlsafe_b64encode(attestation_options['challenge']).decode('utf-8')
    #attestation_options['user']['id'] = base64.urlsafe_b64encode(attestation_options['user']['id']).decode('utf-8')
    authenticator = Fido2Authenticator(keyPair=KeyPair.generate_rsa())
    attestation = authenticator.credential_create(attestation_options, atteStmtFmt="none")
    serverAttestationObject = AttestationObject(authenticator._urlb64_decode(attestation.get('response', {}).get('attestationObject')))
    serverClientData = CollectedClientData(base64.urlsafe_b64decode(attestation["response"]["clientDataJSON"]))
    verifier.verify(serverAttestationObject.att_stmt,
            serverAttestationObject.auth_data, serverClientData.hash)


def test_None_ML44_Attestation(fido2_server, fido2_user):
    pass #TODO fido2 does not support MLDSA-44
    from fido2.attestation import NoneAttestation
    verifier = NoneAttestation()
    attestation_options, _ = fido2_server.register_begin(fido2_user)
    attestation_options = dict(attestation_options)['publicKey']
    #attestation_options['challenge'] = base64.urlsafe_b64encode(attestation_options['challenge']).decode('utf-8')
    #attestation_options['user']['id'] = base64.urlsafe_b64encode(attestation_options['user']['id']).decode('utf-8')
    authenticator = Fido2Authenticator(keyPair=KeyPair.generate_mldsa(alg="ML-DSA-44"))
    attestation = authenticator.credential_create(attestation_options, atteStmtFmt="none")
    serverAttestationObject = AttestationObject(authenticator._urlb64_decode(attestation.get('response', {}).get('attestationObject')))
    serverClientData = CollectedClientData(base64.urlsafe_b64decode(attestation["response"]["clientDataJSON"]))
    verifier.verify(serverAttestationObject.att_stmt,
            serverAttestationObject.auth_data, serverClientData.hash)


def test_U2F_Attestation(fido2_server, fido2_user):
    from fido2.attestation import FidoU2FAttestation
    verifier = FidoU2FAttestation()
    attestation_options, _ = fido2_server.register_begin(fido2_user)
    attestation_options = dict(attestation_options)['publicKey']
    #attestation_options['challenge'] = base64.urlsafe_b64encode(attestation_options['challenge']).decode('utf-8')
    #attestation_options['user']['id'] = base64.urlsafe_b64encode(attestation_options['user']['id']).decode('utf-8')
    authenticator = Fido2Authenticator(keyPair=KeyPair._generate_ecdsa256())
    attestation = authenticator.credential_create(attestation_options, atteStmtFmt="fido-u2f")
    serverAttestationObject = AttestationObject(authenticator._urlb64_decode(attestation.get('response', {}).get('attestationObject')))
    serverClientData = CollectedClientData(base64.urlsafe_b64decode(attestation["response"]["clientDataJSON"]))
    verifier.verify(serverAttestationObject.att_stmt,
            serverAttestationObject.auth_data, serverClientData.hash)


def test_MLDSA44_Packed_Attestation(fido2_server, fido2_user):
    from fido2.attestation.packed import PackedAttestation
    verifier = PackedAttestation()
    attestation_options, _ = fido2_server.register_begin(fido2_user)
    attestation_options = dict(attestation_options)['publicKey']
    if 'pubKeyCredParams' not in attestation_options or not any(p['alg'] == -48 for p in attestation_options['pubKeyCredParams']):
        print("SKIPPING") # maybe support eventually?
        return
    #attestation_options['challenge'] = base64.urlsafe_b64encode(attestation_options['challenge']).decode('utf-8')
    #attestation_options['user']['id'] = base64.urlsafe_b64encode(attestation_options['user']['id']).decode('utf-8')
    authenticator = Fido2Authenticator(keyPair=KeyPair.generate_mldsa(alg="ML-DSA-44"))
    attestation = authenticator.credential_create(attestation_options, atteStmtFmt="packed-self")
    serverAttestationObject = AttestationObject(
            authenticator._urlb64_decode(attestation.get('response', {}).get('attestationObject')))
    serverClientData = CollectedClientData(
            base64.urlsafe_b64decode(attestation["response"]["clientDataJSON"]))
    verifier.verify(serverAttestationObject.att_stmt,
            serverAttestationObject.auth_data, serverClientData.hash)


def test_ECDSA384_Packed_Attestation(fido2_server, fido2_user):
    from fido2.attestation.packed import PackedAttestation
    verifier = PackedAttestation()
    attestation_options, _ = fido2_server.register_begin(fido2_user)
    attestation_options = dict(attestation_options)['publicKey']
    #if 'pubKeyCredParams' not in attestation_options or not any(p['alg'] == -35 for p in attestation_options['pubKeyCredParams']):
    #        print("SKIPPING") # maybe support eventually?
    #        return
    #attestation_options['challenge'] = base64.urlsafe_b64encode(attestation_options['challenge']).decode('utf-8')
    #attestation_options['user']['id'] = base64.urlsafe_b64encode(attestation_options['user']['id']).decode('utf-8')
    authenticator = Fido2Authenticator(keyPair=KeyPair._generate_ecdsa384(), hashingAlg=hashes.SHA384())
    attestation = authenticator.credential_create(attestation_options)
    serverAttestationObject = AttestationObject(authenticator._urlb64_decode(attestation.get('response', {}).get('attestationObject')))
    serverClientData = CollectedClientData(base64.urlsafe_b64decode(attestation["response"]["clientDataJSON"]))
    verifier.verify(serverAttestationObject.att_stmt,
            serverAttestationObject.auth_data, serverClientData.hash)


def test_ECDSA521_Packed_Attestation(fido2_server, fido2_user):
    from fido2.attestation.packed import PackedAttestation
    verifier = PackedAttestation()
    attestation_options, _ = fido2_server.register_begin(fido2_user)
    attestation_options = dict(attestation_options)['publicKey']
    print(attestation_options)
    #if 'pubKeyCredParams' not in attestation_options or not any(p['alg'] == -36 for p in attestation_options['pubKeyCredParams']):
    #        print("SKIPPING") # maybe support eventually?
    #        return
    #attestation_options['challenge'] = base64.urlsafe_b64encode(attestation_options['challenge']).decode('utf-8')
    #attestation_options['user']['id'] = base64.urlsafe_b64encode(attestation_options['user']['id']).decode('utf-8')
    authenticator = Fido2Authenticator(keyPair=KeyPair.generate_ecdsa(), hashingAlg=hashes.SHA512())
    attestation = authenticator.credential_create(attestation_options)
    serverAttestationObject = AttestationObject(authenticator._urlb64_decode(attestation.get('response', {}).get('attestationObject')))
    serverClientData = CollectedClientData(base64.urlsafe_b64decode(attestation["response"]["clientDataJSON"]))
    verifier.verify(serverAttestationObject.att_stmt,
            serverAttestationObject.auth_data, serverClientData.hash)