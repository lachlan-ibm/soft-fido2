import struct

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from ..cert_utils import CertUtils
from ..key_pair import KeyUtils

_TPM_HASH_ID = {"sha256": 0x000B, "sha384": 0x000C, "sha512": 0x000D}
_TPM_CURVE_ID = {"secp256r1": 0x0003, "secp384r1": 0x0004, "secp521r1": 0x0005}


def _build_rsa_public_area(keyPair):
    pubArea = []
    pubArea += [0, 1]    # TPM_ALG_ID = TPM_ALG_RSA
    pubArea += [0, 11]   # name_alg = TPM_ALG_SHA256
    pubArea += [0] * 4   # TPMA_OBJECT
    pubArea += [0] * 2   # authPolicy
    pubArea += [0, 0x10] # symmetric = TPM_ALG_NULL
    pubArea += [1, 4]    # scheme = TPM_ALG_RSASSA (PKCS1-v1.5)
    pubArea += list(struct.pack("!H", keyPair.get_public().key_size )) # keySize; eg 1024 = [4, 0]    
    pubArea += [0] * 4   # exponent
    unique = KeyUtils._long_to_bytes(keyPair.get_public().public_numbers().n)
    uniqueLength = struct.pack("!H", len(unique))
    pubArea += [uniqueLength[0], uniqueLength[1]]
    pubArea += unique
    return bytes(pubArea)


def _build_ec_public_area(keypair, name_alg):
    pub = keypair.get_public()
    coord_len = (pub.curve.key_size + 7) // 8
    nums = pub.public_numbers()
    return b"".join([
        struct.pack("!HH", 0x0023, _TPM_HASH_ID[name_alg.name]),  # TPM_ALG_ECC, nameAlg
        bytes(4),                                                 # TPMA_OBJECT
        bytes(2),                                                 # authPolicy
        struct.pack("!HH", 0x0010, 0x0010),                       # symmetric, scheme = TPM_ALG_NULL
        struct.pack("!HH", _TPM_CURVE_ID[pub.curve.name], 0x0010),  # curveID, kdf = TPM_ALG_NULL
        struct.pack("!H", coord_len), nums.x.to_bytes(coord_len, "big"),
        struct.pack("!H", coord_len), nums.y.to_bytes(coord_len, "big"),
    ])


def _build_cert_info(attsToSign, pubInfo, hash_alg):
    certInfo = [0xFF, 0x54, 0x43, 0x47] # TPM_GENERATED
    certInfo += [0x80, 0x17]             # TPM_ST_ATTEST_CERTIFY
    certInfo += [0] * 2                  # qualified signer length
    digest = hashes.Hash(hash_alg)
    digest.update(attsToSign)
    sigHash = digest.finalize()
    sigHashLength = struct.pack("!H", len(sigHash))
    certInfo += [sigHashLength[0], sigHashLength[1]]
    certInfo += sigHash
    certInfo += [0] * 17  # clock info
    vendorId = struct.pack("!L", CertUtils.TPM_VENDOR_ID)
    certInfo += [0] * (8 - len(vendorId))
    certInfo += vendorId
    attestedName = list(struct.pack("!H", _TPM_HASH_ID[hash_alg.name]))  # name_alg
    digest = hashes.Hash(hash_alg)
    digest.update(pubInfo)
    attestedName += digest.finalize()
    attestedNameLength = struct.pack("!H", len(attestedName))
    certInfo += [attestedNameLength[0], attestedNameLength[1]]
    certInfo += attestedName
    certInfo += [0] * 2  # attested qualified name length
    return bytes(certInfo)


def build_tpm_attestation_statement(atteStmtFmt, clientDataHash, authData, credIdBytes, keyPair,
                                    *, ca_certificate, ca_key_pair, aaguid, hash_alg, **_):
    """Create an attestation statement with the TPM format.

    Args:
        atteStmtFmt (str): statement format ('tpm')
        clientDataHash (bytes): hash of the serialized client data
        authData (bytes): authenticator data
        credIdBytes (bytes): credential ID bytes
        keyPair (KeyPair): public/private key pair to sign with
        ca_certificate: CA certificate for the x5c chain
        ca_key_pair (KeyPair): CA key pair used to sign the TPM cert
        aaguid (bytes): raw AAGUID bytes
        hash_alg (hashes.HashAlgorithm): hash for EC keys (nameAlg, extraData, ECDSA); RSA stays SHA-256

    Returns:
        dict: TPM attestation statement
              https://www.w3.org/TR/webauthn/#tpm-attestation
    """
    if not ca_certificate:
        raise RuntimeError("TPM Attestation requires a CA certificate to be "
                           "present when the authenticator is created")
    # Generate TPM certificates
    vendorId = CertUtils._long_to_bytes(CertUtils.TPM_VENDOR_ID).hex()
    tpmSan = x509.Name([
        x509.NameAttribute(x509.ObjectIdentifier(CertUtils.TPM_MANUFACTURER), u"id:{}".format(vendorId)),
        x509.NameAttribute(x509.ObjectIdentifier(CertUtils.TPM_VENDOR), u"IBMTPM"),
        x509.NameAttribute(x509.ObjectIdentifier(CertUtils.TPM_FW_VERSION), u"id:1")
    ])
    tpmCert = CertUtils.gen_aik_cert(subject=x509.Name([]),
                                     issuer=ca_certificate.subject,
                                     keyPair=keyPair,
                                     signKeyPair=ca_key_pair,
                                     aaguid=aaguid,
                                     san=tpmSan)
    x5c = [CertUtils.get_encoded(tpmCert), CertUtils.get_encoded(ca_certificate)]

    # Build sign data
    toSign = bytes([*authData, *clientDataHash])
    isRsa = isinstance(keyPair.get_public(), rsa.RSAPublicKey)
    theHash = hashes.SHA256() if isRsa else hash_alg
    pubArea = _build_rsa_public_area(keyPair) if isRsa else _build_ec_public_area(keyPair, theHash)
    certInfo = _build_cert_info(toSign, pubArea, theHash)
    if isRsa:
        sig = keyPair.get_private().sign(certInfo, padding.PKCS1v15(), theHash)
    else:
        sig = keyPair.get_private().sign(certInfo, ec.ECDSA(theHash))

    return {
        u"pubArea": pubArea,
        u"certInfo": certInfo,
        u"sig": sig,
        u"ver": u"2.0",
        u"alg": KeyUtils.get_alg_id_from_pubkey_and_hash(keyPair.get_public(), theHash),
        u"x5c": x5c
    }
