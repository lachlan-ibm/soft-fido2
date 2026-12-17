"""PIN/UV auth protocol 1 and 2 primitives (CTAP 2.3 section 6.5.6 / 6.5.7).

Only what hmac-secret needs: key agreement, kdf, encrypt/decrypt, authenticate/verify.
"""
import hmac as _hmac
import hashlib
import os
import secrets
from typing import Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .constants import CBORStatusCode
from .error import CtapError

PROTOCOLS = (1, 2)


def _check(protocol: int) -> None:
    if protocol not in PROTOCOLS:
        raise CtapError(CBORStatusCode.CTAP1_ERR_INVALID_PARAMETER)


def parse_protocol(value) -> int:
    """pinUvAuthProtocol request parameter: absent means 1; anything unsupported is INVALID_PARAMETER."""
    if value is None:
        return 1
    _check(value)
    return value


def new_pin_token() -> bytes:
    """Fresh pinUvAuthToken. 32 bytes is valid for both protocols (protocol 2 requires exactly 32)."""
    return secrets.token_bytes(32)


# --- key agreement (always P-256, both protocols) -------------------------------------------

def generate_key_agreement_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def cose_public_key(pub: ec.EllipticCurvePublicKey):
    """getPublicKey(): kty 2 (EC2), alg -25 (not the algorithm actually used), crv 1 (P-256)."""
    nums = pub.public_numbers()
    return {1: 2, 3: -25, -1: 1,
            -2: nums.x.to_bytes(32, "big"),
            -3: nums.y.to_bytes(32, "big")}


def _parse_cose_public_key(cose) -> ec.EllipticCurvePublicKey:
    try:
        if cose.get(1, -1) != 2 or cose.get(-1, -1) != 1:
            raise ValueError("not a P-256 EC2 key")
        x, y = cose[-2], cose[-3]
        if len(x) != 32 or len(y) != 32:
            raise ValueError("bad coordinate length")
        # public_key() raises ValueError when the point is not on the curve
        return ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
    except (KeyError, TypeError, ValueError, AttributeError):
        raise CtapError(CBORStatusCode.CTAP1_ERR_INVALID_PARAMETER)


def ecdh(own_private: ec.EllipticCurvePrivateKey, peer_cose_key, protocol: int) -> bytes:
    """ecdh(peerCoseKey): Z = 32-byte big-endian x of the shared point, then kdf(Z)."""
    _check(protocol)
    z = own_private.exchange(ec.ECDH(), _parse_cose_public_key(peer_cose_key))
    return kdf(z, protocol)


def kdf(z: bytes, protocol: int) -> bytes:
    _check(protocol)
    if protocol == 1:
        return hashlib.sha256(z).digest()                                   # 32 B

    def _hkdf(info: bytes) -> bytes:   # two separate calls; NOT one call with L=64
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"\x00" * 32, info=info).derive(z)
    return _hkdf(b"CTAP2 HMAC key") + _hkdf(b"CTAP2 AES key")               # 64 B


# --- symmetric ------------------------------------------------------------------------------

def encrypt(key: bytes, plaintext: bytes, protocol: int, iv: Optional[bytes] = None) -> bytes:
    """No padding: plaintext MUST be a multiple of 16. ``iv`` is only honoured for protocol 2 (tests)."""
    _check(protocol)
    if len(plaintext) % 16:
        raise CtapError(CBORStatusCode.CTAP1_ERR_INVALID_PARAMETER)
    if protocol == 1:
        enc = Cipher(algorithms.AES(key), modes.CBC(b"\x00" * 16)).encryptor()
        return enc.update(plaintext) + enc.finalize()
    iv = os.urandom(16) if iv is None else iv
    enc = Cipher(algorithms.AES(key[32:]), modes.CBC(iv)).encryptor()
    return iv + enc.update(plaintext) + enc.finalize()


def decrypt(key: bytes, ciphertext: bytes, protocol: int) -> bytes:
    _check(protocol)
    if protocol == 1:
        if len(ciphertext) % 16:
            raise CtapError(CBORStatusCode.CTAP1_ERR_INVALID_PARAMETER)
        iv, ct, aes_key = b"\x00" * 16, ciphertext, key
    else:
        if len(ciphertext) < 16:
            raise CtapError(CBORStatusCode.CTAP1_ERR_INVALID_PARAMETER)
        iv, ct, aes_key = ciphertext[:16], ciphertext[16:], key[32:]
    if len(ct) % 16:
        raise CtapError(CBORStatusCode.CTAP1_ERR_INVALID_PARAMETER)
    dec = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).decryptor()
    return dec.update(ct) + dec.finalize()


def decrypt_pin_hash(shared: bytes, pin_hash_enc: bytes, protocol: int) -> bytes:
    """pinHashEnc -> LEFT(SHA-256(PIN), 16). Protocol 1 input is 16 bytes, protocol 2 is iv || 16 bytes."""
    pin_hash = decrypt(shared, pin_hash_enc, protocol)
    if len(pin_hash) != 16:
        raise CtapError(CBORStatusCode.CTAP1_ERR_INVALID_PARAMETER)
    return pin_hash


def authenticate(key: bytes, message: bytes, protocol: int) -> bytes:
    _check(protocol)
    if protocol == 1:
        return _hmac.new(key, message, hashlib.sha256).digest()[:16]
    return _hmac.new(key[:32], message, hashlib.sha256).digest()


def verify(key: bytes, message: bytes, signature: bytes, protocol: int) -> bool:
    """Constant-time. A wrong-length signature is simply False."""
    return _hmac.compare_digest(authenticate(key, message, protocol), bytes(signature))
