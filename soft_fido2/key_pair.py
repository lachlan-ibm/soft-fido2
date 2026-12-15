# Copyrite IBM 2022, 2025
# IBM Confidential

import struct
import os
from dataclasses import dataclass
from typing import Any, Callable, ClassVar
import cbor2 as cbor
import secrets
import base64
import logging
import uuid, time
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, mldsa
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .cert_utils import CertUtils



@dataclass(frozen=True)
class _KeyConfig:
    alg_id: int
    key_len: int
    extract_key: Callable[[Any], bytes]
    recover_key: Callable[[bytes], Any]
    requires_hash: bool


# ---------------------------------------------------------------------------
# Tell me your secrets
# ---------------------------------------------------------------------------

def _extract_ec_key(pk: ec.EllipticCurvePrivateKey) -> bytes:
    return pk.private_numbers().private_value.to_bytes(
        (pk.curve.key_size + 7) // 8, byteorder='big'
    )


def _recover_ec_p256(key_material: bytes) -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(int.from_bytes(key_material, 'big'), ec.SECP256R1(), default_backend())


def _recover_ec_p384(key_material: bytes) -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(int.from_bytes(key_material, 'big'), ec.SECP384R1(), default_backend())


def _recover_ec_p521(key_material: bytes) -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(int.from_bytes(key_material, 'big'), ec.SECP521R1(), default_backend())


def _extract_raw_key(pk: Any) -> bytes:
    return pk.private_bytes_raw()


def _recover_ed25519(key_material: bytes) -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.from_private_bytes(key_material)


def _recover_mldsa44(key_material: bytes) -> mldsa.MLDSA44PrivateKey:
    return mldsa.MLDSA44PrivateKey.from_seed_bytes(key_material)


def _recover_mldsa65(key_material: bytes) -> mldsa.MLDSA65PrivateKey:
    return mldsa.MLDSA65PrivateKey.from_seed_bytes(key_material)


def _recover_mldsa87(key_material: bytes) -> mldsa.MLDSA87PrivateKey:
    return mldsa.MLDSA87PrivateKey.from_seed_bytes(key_material)


class KeyUtils(object):

    # Default info for key derivation
    DEFAULT_PASSKEY_SEED_INFO = "FIDO2-PASSKEY-SEED"

    # Key type configuration for credential ID generation
    # Maps private key types to their COSE algorithm IDs and key extraction methods
    _KEY_TYPE_CONFIG: ClassVar[dict[Any, _KeyConfig]] = {
        (ec.EllipticCurvePrivateKey, hashes.SHA256): _KeyConfig(
            alg_id=-7, key_len=32, # ES256 (ECDSA with SHA-256)
            extract_key=_extract_ec_key,
            recover_key=_recover_ec_p256,
            requires_hash=True,
        ),
        (ec.EllipticCurvePrivateKey, hashes.SHA384): _KeyConfig(
            alg_id=-35, key_len=48, # ES384 (ECDSA with SHA-384)
            extract_key=_extract_ec_key,
            recover_key=_recover_ec_p384,
            requires_hash=True,
        ),
        (ec.EllipticCurvePrivateKey, hashes.SHA512): _KeyConfig(
            alg_id=-36, key_len=66, # ES512 (ECDSA with SHA-512)
            extract_key=_extract_ec_key,
            recover_key=_recover_ec_p521,
            requires_hash=True,
        ),
        ed25519.Ed25519PrivateKey: _KeyConfig(
            alg_id=-8, key_len=32, # EdDSA / Ed25519
            extract_key=_extract_raw_key,
            recover_key=_recover_ed25519,
            requires_hash=False,
        ),
        mldsa.MLDSA44PrivateKey: _KeyConfig(
            alg_id=-48, key_len=32, # ML-DSA-44
            extract_key=_extract_raw_key,
            recover_key=_recover_mldsa44,
            requires_hash=False,
        ),
        mldsa.MLDSA65PrivateKey: _KeyConfig(
            alg_id=-49, key_len=32, # ML-DSA-65
            extract_key=_extract_raw_key,
            recover_key=_recover_mldsa65,
            requires_hash=False,
        ),
        mldsa.MLDSA87PrivateKey: _KeyConfig(
            alg_id=-50, key_len=32, # ML-DSA-87
            extract_key=_extract_raw_key,
            recover_key=_recover_mldsa87,
            requires_hash=False,
        ),
    }

    @classmethod
    def get_key_len_from_alg_id(cls, alg_id):
        for config in cls._KEY_TYPE_CONFIG.values():
            if config.alg_id == alg_id:
                return config.key_len
        raise ValueError(f"Unsupported algorithm ID: {alg_id}")

    @classmethod
    def _normalize_passkey_seed_info(cls, info=None):
        """Normalize info string to bytes."""
        if info is None:
            info = cls.DEFAULT_PASSKEY_SEED_INFO
        if isinstance(info, str):
            info = info.encode('utf-8')
        if not isinstance(info, bytes) or len(info) == 0:
            raise ValueError("Info must be non-empty bytes or string")
        return info

    @classmethod
    def get_passkey_seed(cls, entropy, key, info=None):
        """
        Generate a 32 byte seed using HKDF from entropy and a private key.
        
        Supports both file EC keys and TPM-backed keys.
        
        Args:
            entropy: Bytes (typically RP ID bytes) for domain separation
            key: Either an EllipticCurvePrivateKey or TPM KeyPair wrapper
            info: Info string (optional, uses default if not provided)
            
        Returns:
            Base64-url encoded 32-byte seed
            
        Raises:
            ValueError: If entropy is not bytes or key type is unsupported
        """
        if not isinstance(entropy, bytes):
            raise ValueError(f"Entropy must be bytes: {entropy}")
        
        # Check if this is a TPM-backed key
        if hasattr(key, 'is_tpm') and key.is_tpm:
            return cls._tpm_derive_seed(entropy, key, info)
        else:
            return cls._file_derive_seed(entropy, key, info)
    
    @classmethod
    def _file_derive_seed(cls, entropy, key, info=None):
        """
        Derive seed using file-backed HKDF with EC private key.
        
        Args:
            entropy: Salt bytes (typically RP ID bytes)
            key: EllipticCurvePrivateKey object
            info: Info string (optional, uses default if not provided)
            
        Returns:
            Base64-url encoded 32-byte seed
            
        Raises:
            ValueError: If key is not an EllipticCurvePrivateKey
        """
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise ValueError(f"Key must be an EllipticCurvePrivateKey: {key}")
        
        info = cls._normalize_passkey_seed_info(info)

        # Extract private key bytes as Input Key Material
        key_material = key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=entropy,
            info=info,
            backend=default_backend()
        )
        seed_bytes = hkdf.derive(key_material)
        return base64.urlsafe_b64encode(seed_bytes)
    
    @classmethod
    def _tpm_derive_seed(cls, entropy, tpm_key, info=None):
        """
        Derive seed using the TPM ECC key as IKM for HKDF.

        Uses ECDH_ZGen(priv, own_pub) via tpm_ecc_private_key.exchange() as the IKM.

        HKDF(salt=entropy, IKM=ecdh_ikm, info=info, length=32)

        Args:
            entropy: Salt bytes (typically RP ID bytes)
            tpm_key: TPM KeyPair wrapper with is_tpm=True
            info: Info string (optional, uses default if not provided)

        Returns:
            Base64-url encoded 32-byte seed
        """
        info = cls._normalize_passkey_seed_info(info)

        ikm = tpm_key.tpm_device.ecdh_derive_ikm(
            persistent_handle=tpm_key.handle,
            password=tpm_key.tpm_password
        )
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=entropy,
            info=info,
            backend=default_backend()
        )
        seed_bytes = hkdf.derive(ikm)
        return base64.urlsafe_b64encode(seed_bytes)

    @classmethod
    def _get_key_config(cls, private_key, hash_alg=None) -> "_KeyConfig":
        """Get configuration for a given private key type and hash algorithm.
        
        Args:
            private_key: Private key object
            hash_alg: Hash algorithm type (required for EC keys, optional for others)
            
        Returns:
            dict: Configuration with 'alg_id' and 'extract_key' function
            
        Raises:
            ValueError: If key type is unsupported or hash_alg is missing for EC keys
        """
        if private_key is None:
            raise ValueError("Private key cannot be None")
        
        # For EC keys, we need the hash algorithm
        if isinstance(private_key, ec.EllipticCurvePrivateKey):
            if hash_alg is None:
                raise ValueError("Hash algorithm is required for EllipticCurvePrivateKey")
            
            # Try to find config with the specific hash algorithm
            key = (ec.EllipticCurvePrivateKey, type(hash_alg))
            if key in cls._KEY_TYPE_CONFIG:
                return cls._KEY_TYPE_CONFIG[key]
            
            raise ValueError(
                f"Unsupported EC key with hash algorithm: {type(hash_alg).__name__}. "
                f"Supported: SHA256, SHA384, SHA512"
            )
        
        # For non-EC keys, check direct key type match
        for key_type, config in cls._KEY_TYPE_CONFIG.items():
            # Skip tuple keys (EC keys with hash)
            if isinstance(key_type, tuple):
                continue
            if isinstance(private_key, key_type):
                return config
        
        supported_types = []
        for kt in cls._KEY_TYPE_CONFIG.keys():
            if isinstance(kt, tuple):
                supported_types.append(f"{kt[0].__name__} with {kt[1].__name__}")
            else:
                supported_types.append(kt.__name__)
        
        raise ValueError(
            f"Unsupported key type: {type(private_key).__name__}. "
            f"Supported types: {', '.join(supported_types)}"
        )

    @classmethod
    def reconstruct_key_from_alg_id(cls, alg_id, key_material):
        """Reconstruct a private key from algorithm ID and key material.
        
        Args:
            alg_id: COSE algorithm identifier
            key_material: Raw key material bytes
            
        Returns:
            Private key object
            
        Raises:
            ValueError: If algorithm ID is unsupported
        """
        # Find the config entry with matching alg_id
        for config in cls._KEY_TYPE_CONFIG.values():
            if config.alg_id == alg_id:
                return config.recover_key(key_material)

        # If we get here, the algorithm is not supported
        supported_algs = [config.alg_id for config in cls._KEY_TYPE_CONFIG.values()]
        raise ValueError(
            f"Unsupported algorithm ID: {alg_id}. "
            f"Supported: {supported_algs}"
        )

    @classmethod
    def _extract_key_material(cls, private_key, hash_alg=None) -> bytes:
        """Extract raw key material from private key.
        
        Args:
            private_key: Private key object
            hash_alg: Hash algorithm type (required for EC keys, optional for others)
            
        Returns:
            bytes: Raw key material
            
        Raises:
            ValueError: If key type is unsupported
        """
        config = cls._get_key_config(private_key, hash_alg)
        result = config.extract_key(private_key)
        assert isinstance(result, bytes)
        return result

    @classmethod
    def _long_to_bytes(cls, l):
        limit = 256**4 - 1  #max value we can fit into a struct.pack
        parts = []
        while l:
            parts.append(l & limit)
            l >>= 32
        parts = parts[::-1]
        return struct.pack(">" + 'L' * len(parts), *parts)


    @classmethod
    def _bytes_to_long(cls, b):
        l = int(len(b) / 4)
        parts = struct.unpack(">" + 'L' * l, b)[::-1]
        result = 0
        for i in range(len(parts)):
            temp = parts[i] << (32 * i)
            result += temp

        return result

    @classmethod
    def load_der_key(cls, key, secret=None):
        '''
        load DER encoded key, returns KeyPair
        '''
        pk = serialization.load_der_private_key(key, 
                password=None,
                backend=default_backend())
        return KeyPair(pk, pk.public_key())

    @classmethod
    def der_enc_key(cls, pk):
        return pk.private_bytes(encoding=serialization.Encoding.DER,
                                format=serialization.PrivateFormat.PKCS8,
                                encryption_algorithm=serialization.NoEncryption())

    @classmethod
    def get_alg_id_from_pubkey_and_hash(cls, publicKey, alg, eckx=False, pss=False):
        if isinstance(publicKey, rsa.RSAPublicKey):
            algName = alg.name if alg and hasattr(alg, 'name') else 'unknown'
            if pss:
                return {
                    'sha256': -37,
                    'sha384': -38,
                    'sha512': -39,
                }.get(alg, 0)
            return {
                'sha1': -65535,
                'sha256': -257,
                'sha384': -258,
                'sha512': -259,
            }.get(algName, 0)
        elif isinstance(publicKey, ec.EllipticCurvePublicKey):
            if isinstance(alg, hashes.SHA256):
                return -7 if eckx == False else -25
            if isinstance(alg, hashes.SHA384):
                return -35
            elif isinstance(alg, hashes.SHA512):
                return -36 if eckx == False else -26
        elif isinstance(publicKey, ed25519.Ed25519PublicKey):
            return -8
        elif isinstance(publicKey, mldsa.MLDSA44PublicKey):
            return -48  # ML-DSA-44
        elif isinstance(publicKey, mldsa.MLDSA65PublicKey):
            return -49  # ML-DSA-65
        elif isinstance(publicKey, mldsa.MLDSA87PublicKey):
            return -50  # ML-DSA-87
        return 0

    @classmethod
    def get_cose_key(cls, publicKey, alg, eckx=False):
        '''
        COSE key representation of the public key
        :param publicKey: public key interface
        :param alg: hashing algorithm used
        :param eckx: True if key is used for Elliptic Curve Key Exchange (modifies key type|kty)
        :return:
        '''
        if isinstance(publicKey, rsa.RSAPublicKey):
            pn = publicKey.public_numbers()
            key_size_bytes = (publicKey.key_size + 7) // 8
            return {1: 3,
                    3: cls.get_alg_id_from_pubkey_and_hash(publicKey, alg),
                   -1: pn.n.to_bytes(key_size_bytes, byteorder='big'),
                   -2: pn.e.to_bytes((pn.e.bit_length() + 7) // 8, byteorder='big')
                 }
        elif isinstance(publicKey, ec.EllipticCurvePublicKey):
            coord_len = (publicKey.curve.key_size + 7) // 8
            return {1: 2,
                    3: cls.get_alg_id_from_pubkey_and_hash(publicKey, alg, eckx),
                    # COSE crv (RFC 9053): 1=P-256, 2=P-384, 3=P-521
                    -1: {'secp256r1': 1, 'secp384r1': 2, 'secp521r1': 3}.get(publicKey.curve.name, -1),
                    -2: publicKey.public_numbers().x.to_bytes(coord_len, 'big'),
                    -3: publicKey.public_numbers().y.to_bytes(coord_len, 'big')
                }
        elif isinstance(publicKey, ed25519.Ed25519PublicKey):
            return {1: 6,
                    3: cls.get_alg_id_from_pubkey_and_hash(publicKey, alg),
                   -1: 6,
                   -2: publicKey.public_bytes(encoding=serialization.Encoding.Raw,
                                                  format=serialization.PublicFormat.Raw)
                 }
        elif isinstance(publicKey, (mldsa.MLDSA44PublicKey, mldsa.MLDSA65PublicKey, mldsa.MLDSA87PublicKey)):
            # ML-DSA public keys - COSE key type 7 (experimental/draft)
            return {1: 7,
                    3: cls.get_alg_id_from_pubkey_and_hash(publicKey, alg),
                   -1: publicKey.public_bytes(encoding=serialization.Encoding.Raw,
                                              format=serialization.PublicFormat.Raw)
            }
        elif isinstance(publicKey, bytes): #guess poorly supported PQC pubkey
            return {1: 7,
                    3: cls.get_alg_id_from_pubkey_and_hash(publicKey, alg),
                   -1: publicKey,
            }
        else:
            raise Exception("Unsupported public key algorithm")

    @classmethod
    def generate_passkey(cls):
        '''
        Generate the data required for a passkey capable of
        packed attestation with a claimed aaguid.

        '''       
        # Generate key pair
        kp = KeyPair.generate_ecdsa()
        
        # Generate certificate
        subj = x509.Name([
            x509.NameAttribute(x509.NameOID.COMMON_NAME, u'Pirate Passkey'),
            x509.NameAttribute(x509.NameOID.ORGANIZATIONAL_UNIT_NAME, u'EyeBeeKey')
        ])
        pem = CertUtils.gen_ca_cert(subject=subj, lifetime=9999, keyPair=kp)
        
        # Create passkey data
        passkey_data = {
            'x5c': pem,
            'key': kp.get_private(),
            #seed === sha256 of rp.id signed by key
        }
        return passkey_data

    @classmethod
    def update_passkey(cls, resCred, pinHash, passkeyFilename):
        '''
        Add a resident cred to a .passkey file
        '''
        passkey = cls._load_passkey(pinHash, passkeyFilename)
        passkey_res_creds = passkey.get('res.creds', [])
        if not isinstance(passkey_res_creds, list):
            raise RuntimeError("Panic!")
        for cred in passkey_res_creds:
            if not isinstance(cred, dict):
                raise RuntimeError("Panic!")
        res_creds = [ *passkey_res_creds, resCred]
        cls._save_passkey(
            passkey['key'],
            passkey['x5c'],
            res_creds,
            passkey['pin.hash'],
            passkeyFilename
        )

    '''
    Passkey File:
        key: EC key
        x5c: X509 certificate issued to key
        res.creds: list of resident credentials (dictionary of "rp.id", "user.id", "cred.id")
        pin.hash: SHA256 of user provided secret, only the lower half (16 bytes) of this value
                  is provided during pin auth protocol 1

        File: Header | Body
        Header: enc.upper.hash: bytes(230)
        Body: pkcs12.len: bytes(4) | pkcs12.file: bytes(pcks12.len) | enc.res.creds: bytes(remaining)

    Write file process:
        upper.hash: bytes 16-32 of the full 32-byte hash of pin (pin.hash)
        enc.upper.hash: ec_encrypt upper.hash with ${FIDO_HOME}/platform.key
        header: enc.upper.hash
        pkcs12.bytes: use pin.hash as secret to generate encrypted pkcs12 bytes of key + x5c
        pkcs12.bytes.len: len(pcks12.bytes)
        enc.res.creds : encrypt cbor.encode(res_creds) with key
        body: concatenate pcks12.bytes.len | pkcs12.bytes | enc.res.creds
        file: concatenate header | body
        write file to disk

    Read file process:
        collect pin (lower pin hash for pin auth protocol, ect,)
        read file, split header from body
        upper.hash: ec_decrypt enc.upper.hash with ${FIDO_HOME}/platform.key
        pin.hash: concatenate lower.hash | upper.hash
        read pkcs12.bytes.len
        read pkcs12.bytes 
        key | x5c: use pin hash to decrypt pcks12 file
        enc.res.creds: read remaining
        cbor.res.creds: decrypt enc.res.creds with key
        res.creds: cbor.decode(cbor.res.creds)

    '''

    @classmethod
    def __read_passkey(cls, passkeyFilename):
        """
        Read passkey wallet and stash files.

        """
        if not passkeyFilename.endswith('.passkey'):
            passkeyFilename += '.passkey'
        
        fido_home = os.environ.get('FIDO_HOME', os.path.expanduser('~/.fido'))
        passkey_path = os.path.join(fido_home, passkeyFilename)
        stash_path = cls.__get_stash_path(passkeyFilename)
        
        # Verify both files exist
        if not os.path.exists(passkey_path):
            raise FileNotFoundError(f"Passkey file not found: {passkey_path}")
        
        if not os.path.exists(stash_path):
            raise FileNotFoundError(
                f"Stash file not found: {stash_path}\n"
                f"This passkey uses the old format. Please regenerate your passkey files."
            )
        
        # Read .passkey file (body only)
        with open(passkey_path, 'rb') as f:
            body = f.read()
        
        # Read .stash file (header only)
        with open(stash_path, 'rb') as f:
            header = f.read()
        
        # Verify stash file is correct size
        if len(header) != 230:
            raise ValueError(
                f"Invalid stash file size: {len(header)} bytes (expected 230)\n"
                f"File may be corrupted: {stash_path}"
            )
        
        return header, body
    @classmethod
    def __get_stash_path(cls, passkeyFilename):
        """Get the path to the .stash file for a given passkey filename"""
        if passkeyFilename.endswith('.passkey'):
            base_name = passkeyFilename[:-8]  # Remove .passkey extension
        else:
            base_name = passkeyFilename
        
        stash_filename = base_name + '.stash'
        fido_home = os.environ.get('FIDO_HOME', os.path.expanduser('~/.fido'))
        return os.path.join(fido_home, stash_filename)


    @classmethod
    def __get_upper_hash(cls, ciphertext, secret=None):
        # Get platform key via message queue to decrypt the header
        platform_key = cls.__request_platform_kp()
        # Decrypt the upper hash using the platform key
        # For TPM keys, pass the full KeyPair wrapper; for file keys, pass the private key
        key_for_decrypt = platform_key if hasattr(platform_key, 'tpm_decrypt') else platform_key.get_private()
        return cls.ec_decrypt(ciphertext, key_for_decrypt)

    @classmethod
    def _load_passkey(cls, pinHash, passkeyFilename, secret=None):
        """
        Read passkey file according to the process described in the comments.
        
        Args:
            pinHash: SHA256 hash of the user's PIN (lower half for pin auth protocol)
            passkeyFilename: Path to the passkey file
            secret [optional]: Secret used to open platform key.
            
        Returns:
            Dictionary containing key, x5c, and res.creds
        """
        # We expect pinHash to be the lower half (16 bytes) used for pin auth protocol
        header, body = cls.__read_passkey(passkeyFilename)
        passkey = {}
        pin_hash = pinHash
        if len(pinHash) == 16:
            # Reconstruct the full pin hash
            pin_hash = pinHash + cls.__get_upper_hash(header, secret)

        # Read PKCS12
        pkcs12_len = int.from_bytes(body[:4], 'little')
        pkcs12_bytes = body[4:4+pkcs12_len]
        key, certificate = cls.load_key_and_cert(pkcs12_bytes,
                                                      base64.b64encode(pin_hash))

        res_creds = []
        if len(body) > (pkcs12_len + 4):
            cbor_res_creds = cls.ec_decrypt(body[4+pkcs12_len:], key.get_private())
            res_creds = cbor.loads(cbor_res_creds)
            if not isinstance(res_creds, list):
                raise ValueError('res_creds is not a list')
            elif len(res_creds) > 0 and not isinstance(res_creds[0], dict):
                raise ValueError('res_creds is not a list of credentials')
        else: 
            raise ValueError("No resident credentials found")
        # Construct the passkey dictionary
        passkey = {
            'key': key.get_private(),
            'x5c': certificate,
            'res.creds': res_creds,
            'pin.hash': pin_hash  # Store the full pin hash for future use
        }
        
        return passkey

    @classmethod
    def _save_passkey(cls, key, x5c, resCreds, pinHash, passkeyFilename, secret=None):
        """
        Write passkey file according to the process described in the comments.
        
        Args:
            key: EC Private Key
            x5c: X509 Certificate (CA)
            resCreds: list of resident credentials ({rp.id:<>,user.id:<>,cred.id:<>})
            pinHash: SHA256 hash of the user's PIN
            passkeyFilename: Path to the passkey file
            secret: Secret for platform key (optional)
        """
        # Cache upper hash for loading during pin auth protocol
        if len(pinHash) != 32:
            raise ValueError("pinHash must be 32 bytes long")
        #TODO else if upper hash does not match current file, sync error
        upper_hash = pinHash[16:]
        
        platform_key_pair = cls.__request_platform_kp()

        if hasattr(platform_key_pair, 'tpm_encrypt'):
            platform_public = platform_key_pair.get_public()
            if hasattr(platform_public, 'to_pem'):
                platform_public = serialization.load_pem_public_key(
                    platform_public.to_pem()
                )
            header = platform_key_pair.tpm_encrypt(upper_hash, platform_public)
        else:
            platform_key = platform_key_pair.get_private()
            if not isinstance(platform_key, ec.EllipticCurvePrivateKey):
                raise ValueError(f"{platform_key} must be an EllipticCurvePrivateKey")
            header = cls.ec_encrypt(upper_hash, platform_key)
        pkcs12_bytes = cls.create_pcks12_bytes(
            key,
            x5c,
            b"Pirate Passkey Secret Stash",
            base64.b64encode(pinHash),  # Use full pin hash as secret
        )
        
        # Get PKCS12 bytes length
        pkcs12_len = len(pkcs12_bytes)
        pkcs12_len_bytes = pkcs12_len.to_bytes(4, 'little')
        # Encrypt resident credentials with key
        cbor_res_creds = cbor.dumps(resCreds)
        enc_res_creds = cls.ec_encrypt(cbor_res_creds, key)

        # Write .passkey file
        body = pkcs12_len_bytes + pkcs12_bytes + enc_res_creds

        if not passkeyFilename.endswith('.passkey'):
            passkeyFilename += '.passkey'
            
        fido_home = os.environ.get('FIDO_HOME', os.path.expanduser('~/.fido'))
        passkey_path = os.path.join(fido_home, passkeyFilename)

        with open(passkey_path, 'wb') as f:
            f.write(body)

        # Write .stash file
        stash_path = cls.__get_stash_path(passkeyFilename)
        with open(stash_path, 'wb') as f:
            f.write(header)

    @classmethod
    def delete_passkey(cls, passkeyFilename):
        """
        Delete both .passkey and .stash files for a given passkey.
        Ensures both files are removed together.
        
        Args:
            passkeyFilename: Name of the passkey file (with or without .passkey extension)
            
        Raises:
            Exception: If deletion of either file fails
        """
        if not passkeyFilename.endswith('.passkey'):
            passkeyFilename += '.passkey'
        
        fido_home = os.environ.get('FIDO_HOME', os.path.expanduser('~/.fido'))
        passkey_path = os.path.join(fido_home, passkeyFilename)
        stash_path = cls.__get_stash_path(passkeyFilename)
        
        errors = []
        
        # Delete .passkey file
        try:
            if os.path.exists(passkey_path):
                os.remove(passkey_path)
        except Exception as e:
            errors.append(f"Failed to delete {passkey_path}: {e}")
        
        # Delete .stash file
        try:
            if os.path.exists(stash_path):
                os.remove(stash_path)
        except Exception as e:
            errors.append(f"Failed to delete {stash_path}: {e}")
        
        if errors:
            raise Exception("; ".join(errors))
        
        logging.info(f"Deleted passkey and stash files for {passkeyFilename}")

    @classmethod
    def __request_platform_kp(cls, timeout: float = 0.1):
        """Request platform key from qt_app via message queue
        
        Note: Short timeout (50ms) is intentional - if Qt app is running,
        it responds immediately. If not running (e.g., in tests), we want
        to fail fast and fall back to file-based key loading.
        """
        request_id = str(uuid.uuid4())
        # Hide this import from circular dependency import error with tpm_device.py
        from .platform.message_queues import MessageQueue, PlatformKeyRequest
        request = PlatformKeyRequest(request_id)
        MessageQueue.platform_key_requests.put(request)
        
        # Wait for response
        start_time = time.time()
        while time.time() - start_time < timeout:
            if MessageQueue.platform_key_responses.qsize() > 0:
                response = MessageQueue.platform_key_responses.get()
                if response.request_id == request_id:
                    if response.error:
                        raise Exception(f"Platform key error: {response.error}")
                    return response.key_pair
            time.sleep(0.01)
        
        raise TimeoutError("Platform key request timed out")

    @classmethod
    def _get_platform_kp(cls, secret=None, filename='platform.key'):
        # Prefer the active platform-key provider if one is registered (TPM-aware path)
        try:
            return cls.__request_platform_kp()
        except Exception:
            pass

        # Fallback to legacy filesystem key loading
        platform_key_path = os.path.join(
            os.environ.get('FIDO_HOME', os.path.expanduser('~/.fido')), filename
        )
        with open(platform_key_path, 'rb') as key_file:
            platform_key_pem = key_file.read()
            return KeyPair.load_key_pair(platform_key_pem, secret)

    @classmethod
    def create_platform_key(cls, secret=None, filename='platform.key'):
        plat_key = KeyPair.generate_ecdsa()
        if isinstance(secret, str):
            secret = secret.encode('utf-8')
        private_bytes = plat_key.get_private_bytes(secret=secret)
        platform_key_path = os.path.join(os.environ.get('FIDO_HOME', os.path.expanduser('~/.fido')), filename)
        with open(platform_key_path, 'wb') as key_file:
            key_file.write(private_bytes)
        return KeyPair(plat_key, plat_key.get_public())

    @classmethod
    def get_pin_hash(cls, pin, alg=hashes.SHA256()):
        digest = hashes.Hash(alg)
        if not isinstance(pin, bytes):
             pin = pin.encode()
        digest.update(pin)
        return digest.finalize()


    @classmethod
    def create_pcks12_bytes(cls, key, cert, name, secret):
        """
        return pcks12 file bytes for given key, certificate with provided secret.

        Args:
            key: The private key to be serialized.
            cert: The certificate to be serialized.
            name: The name (alias) of the certificate.
            secret: The secret to be used for encryption.

        Returns: The bytes of the serialized pcks12 file.
        """
        return pkcs12.serialize_key_and_certificates(
                name, key, cert, None, serialization.BestAvailableEncryption(secret))


    @classmethod
    def load_key_and_cert(cls, source, password=None):
        """
        Load a private key and X.509 certificate from a file or bytes.
        
        Args:
            source: bytes containing the key and certificate.
            password: Optional password for encrypted keys

        Returns:
            Tuple(KeyPair, x509.Certificate): The loaded key pair and certificate
        """
        
        # Load as PKCS12 first, no additional certs
        private_key, certificate, additional = pkcs12.load_key_and_certificates(source, password)
        if not private_key:
            raise ValueError("Failed to load PKCS12 key")
        if not certificate:
            raise ValueError("Failed to load PKCS12 certificate")
        key_pair = KeyPair(private_key, private_key.public_key())
        return key_pair, certificate
            

    @classmethod
    def ec_encrypt(cls, plaintext, key):
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise ValueError(f"{key} must be an EllipticCurvePrivateKey")
        iv = secrets.token_bytes(16)
        anon_kp = KeyPair.generate_ecdsa(key.curve)
        shared_raw = anon_kp.get_private().exchange(ec.ECDH(), key.public_key())
        
        # Hash the shared secret with SHA-256 to match Java's implementation
        digest = hashes.Hash(hashes.SHA256())
        digest.update(shared_raw)
        shared = digest.finalize()
        
        encryptor = Cipher(algorithms.AES256(shared),
                                                  modes.GCM(iv)).encryptor()
        ciphertext = encryptor.update(plaintext) + encryptor.finalize()
        anon_pub = anon_kp.get_public_bytes()
        annon_pub_bytes = len(anon_pub).to_bytes(4, 'big') + anon_pub
        return annon_pub_bytes + iv + encryptor.tag + ciphertext
    
    @classmethod
    def ec_decrypt(cls, encrypted, key):
        # Handle TPM-backed keys
        if hasattr(key, 'tpm_decrypt'):
            return key.tpm_decrypt(encrypted)
        
        # Now verify we have an EllipticCurvePrivateKey
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise ValueError(f"{key} must be an EllipticCurvePrivateKey")
        pub_bytes_len = int.from_bytes(encrypted[:4], 'big')
        pub_bytes = encrypted[4:pub_bytes_len + 4]
        pubkey = serialization.load_pem_public_key(pub_bytes)
        if not isinstance(pubkey, ec.EllipticCurvePublicKey):
            raise ValueError("Public key must be an EllipticCurvePublicKey")
        ciphertext = encrypted[pub_bytes_len + 4:]
        iv = ciphertext[:16]
        tag = ciphertext[16:32]
        shared_raw = key.exchange(ec.ECDH(), pubkey)
        
        # Hash the shared secret with SHA-256 to match Java's implementation
        digest = hashes.Hash(hashes.SHA256())
        digest.update(shared_raw)
        shared = digest.finalize()
        
        decryptor = Cipher(algorithms.AES256(shared),
                                     modes.GCM(iv, tag=tag)).decryptor()
        return decryptor.update(ciphertext[32:]) + decryptor.finalize()


class KeyPair(object):

    def __init__(self, privateKey, publicKey):
        object.__init__(self)
        self.private = privateKey
        self.public = publicKey

    @classmethod
    def generate_rsa(cls, e=65537, key_size=2048, backend=default_backend()):
        privateKey = rsa.generate_private_key(e, key_size, backend)
        publicKey = privateKey.public_key()
        return cls(privateKey, publicKey)

    @classmethod
    def _generate_ecdsa256(cls, backend=default_backend()):
        return cls.generate_ecdsa(ec.SECP256R1(), backend)

    @classmethod
    def _generate_ecdsa384(cls, backend=default_backend()):
        return cls.generate_ecdsa(ec.SECP384R1(), backend)
        

    @classmethod
    def generate_ecdsa(cls, curve: ec.EllipticCurve = ec.SECP521R1(), backend=default_backend()):
        privateKey = ec.generate_private_key(curve, backend)
        publicKey = privateKey.public_key()
        return cls(privateKey, publicKey)

    @classmethod
    def generate_ed25519(cls):
        privateKey = ed25519.Ed25519PrivateKey.generate()
        publicKey = privateKey.public_key()
        return cls(privateKey, publicKey)

    @classmethod
    def _generate_mldsa67(cls, seed=None):
        return cls.generate_mldsa("ML-DSA-67", seed)

    @classmethod
    def _generate_mldsa44(cls, seed=None):
        return cls.generate_mldsa("ML-DSA-85", seed)

    @classmethod
    def generate_mldsa(cls, alg="ML-DSA-44", seed=None):
        """
        Generate ML-DSA keypair.
        
        Args:
            alg: ML-DSA algorithm name (default: "ML-DSA-44")
            seed: Optional 32-byte seed for rebuilding a key
            
        Returns:
            KeyPair with ML-DSA private key and public key
        """
        from cryptography.hazmat.primitives.asymmetric.mldsa import (
            MLDSA44PrivateKey,
            MLDSA65PrivateKey,
            MLDSA87PrivateKey
        )
        
        alg_map = {
            "ML-DSA-44": MLDSA44PrivateKey,
            "ML-DSA-65": MLDSA65PrivateKey,
            "ML-DSA-87": MLDSA87PrivateKey,
        }
        
        key_class = alg_map.get(alg)
        if key_class is None:
            raise ValueError(f"Unsupported ML-DSA algorithm: {alg}")
        
        if seed is not None:
            private_key = key_class.from_seed_bytes(seed)
        else:
            private_key = key_class.generate()
        
        public_key = private_key.public_key()
        return cls(private_key, public_key)

    @classmethod
    def load_key_pair(cls, pk, password=None):
        if isinstance(password, str):
            password = password.encode('utf-8')
        privateKey = serialization.load_pem_private_key(pk, password=password, backend=default_backend())
        publicKey = privateKey.public_key()
        return cls(privateKey, publicKey)

    def set_key(self, privateKey):
        self.private = privateKey
        self.public = privateKey.get_public()

    def get_public(self):
        return self.public

    def get_private(self):
        return self.private

    def get_public_bytes(self):
        return self.public.public_bytes(encoding=serialization.Encoding.PEM,
                                        format=serialization.PublicFormat.SubjectPublicKeyInfo)

    def get_private_bytes(self, secret=None):
        if isinstance(secret, str):
            secret = secret.encode('utf-8')
        return self.private.private_bytes(encoding=serialization.Encoding.PEM,
                                          format=serialization.PrivateFormat.PKCS8,
                                          encryption_algorithm=serialization.BestAvailableEncryption(secret) if secret
                                                                else serialization.NoEncryption())
