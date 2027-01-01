"""Readable JSON Web Encryption (JWE, RFC 7516) & Encrypted JWT (RFC 7519) in pure Python.

RFC 7516 (JWE), RFC 7518 (JWA), RFC 7519 (JWT), RFC 3394 (AES Key Wrap), and
RFC 8037 (X25519/X448 ECDH-ES) are authoritative:
  Compact JWE = BASE64URL(UTF8(JWE Protected Header))
                || '.' || BASE64URL(JWE Encrypted Key)
                || '.' || BASE64URL(JWE Initialization Vector)
                || '.' || BASE64URL(JWE Ciphertext)
                || '.' || BASE64URL(JWE Authentication Tag)
  AAD = ASCII(BASE64URL(UTF8(JWE Protected Header)))

Implemented RFC 7518 / modern JOSE recommended algorithms (all backed by local pure-Python modules):
  Key Management ('alg'):
    - RSA-OAEP-256   : RSAES OAEP with SHA-256 / MGF1-SHA-256 (rsa_oaep_demo.py)
    - A128KW, A256KW : AES-128 / AES-256 Key Wrap, RFC 3394 (aes_demo.py)
    - dir            : Direct use of a shared symmetric CEK (empty Encrypted Key)
    - ECDH-ES        : Ephemeral-Static ECDH + Concat KDF SHA-256 directly deriving CEK
    - ECDH-ES+A128KW : ECDH-ES deriving 128-bit KEK + AES-128 Key Wrap
    - ECDH-ES+A256KW : ECDH-ES deriving 256-bit KEK + AES-256 Key Wrap
      (ECDH supports NIST P-256/P-384/P-521 via ecdh_demo.py/ecdsa_demo.py and
       X25519/X448 via x25519_x448_demo.py)

  Content Encryption ('enc'):
    - A128CBC-HS256  : AES-128-CBC + PKCS#7 + HMAC-SHA-256 (128-bit tag, Required)
    - A256CBC-HS512  : AES-256-CBC + PKCS#7 + HMAC-SHA-512 (256-bit tag, Required)
    - A128GCM        : AES-128-GCM (96-bit IV, 128-bit tag, Recommended; via gcm_demo.py)
    - A256GCM        : AES-256-GCM (96-bit IV, 128-bit tag, Recommended; via gcm_demo.py)

No JWT/JWE library is used. All JWE encryption/decryption uses local modules in this
repository (gcm_demo.py uses cryptography for single-block AES; optional cryptography is
also used as an independent test oracle in self_test).
Teaching demo: Python arithmetic is not constant-time, and verbose output exposes keys and
plaintext. Use vetted libraries in production.

python3 jwe_demo.py --alg ECDH-ES+A256KW --enc A256GCM --curve P-256
python3 jwe_demo.py --alg all --enc A256GCM --quiet
python3 jwe_demo.py --nested
python3 jwe_demo.py --self-test

References:
https://www.rfc-editor.org/rfc/rfc7516.html
https://www.rfc-editor.org/rfc/rfc7518.html
https://www.rfc-editor.org/rfc/rfc7519.html
https://www.rfc-editor.org/rfc/rfc3394.html
https://www.rfc-editor.org/rfc/rfc8037.html
"""

import argparse
import json
import secrets
import time
from hmac import compare_digest
from typing import Any, Collection, Dict, Mapping, Optional, Tuple, Union

from aes_demo import (
    BLOCK_BYTES as AES_BLOCK_BYTES,
    AES_128_KEY_BYTES,
    AES_256_KEY_BYTES,
    aes_process_block,
)
from ecdh_demo import (
    Point,
    ecdh as nist_ecdh,
    generate_key as generate_nist_ecdh_key,
    scalar_multiply,
    validate_public_key as validate_nist_public_key,
)
from ecdsa_demo import CURVE_PROFILES as ECDSA_CURVE_PROFILES
from gcm_demo import (
    DEFAULT_NONCE_BYTES as GCM_IV_BYTES,
    TAG_BYTES as GCM_TAG_BYTES,
    gcm_decrypt,
    gcm_encrypt,
)
from hmac_demo import HASH_FUNCTIONS, hmac as local_hmac, xor_bytes
from jws_demo import (
    DEFAULT_EXPIRES_IN_SECONDS,
    DEFAULT_JTI_BYTES,
    JWE_COMPACT_SEGMENTS,
    JWS_COMPACT_SEGMENTS,
    JwtError,
    JwtFormatError,
    base64url_decode,
    base64url_encode,
    create_jwt,
    decode_json_segment,
    encode_json_segment,
    generate_keypair as generate_jws_keypair,
    normalize_media_type,
    require_rsa_key,
    validate_claim_types,
    validate_registered_claims,
    verify_jwt,
)
from rsa_oaep_demo import (
    PUBLIC_EXPONENT as RSA_PUBLIC_EXPONENT,
    generate_key as generate_rsa_key,
    rsa_decrypt,
    rsa_encrypt,
)
from x25519_x448_demo import (
    X25519_BYTES,
    X448_BYTES,
    generate_key as generate_okp_key,
    x25519,
    x448,
)

# AES Key Wrap (RFC 3394) constants.
AES_KW_SEMIBLOCK_BYTES = 8
AES_KW_DEFAULT_IV = b"\xa6" * AES_KW_SEMIBLOCK_BYTES
AES_KW_ROUNDS = 6

# Key Management Algorithms ('alg', RFC 7518 Section 4.1 Recommended / Recommended+).
RSA_OAEP_ALGORITHMS: Tuple[str, ...] = (
    "RSA-OAEP-256",  # RSAES OAEP using SHA-256 and MGF1 with SHA-256
)

# Each entry: (KEK size in bytes,).
KEY_WRAP_ALGORITHMS: Dict[str, Tuple[int,]] = {
    "A128KW": (AES_128_KEY_BYTES,),  # AES-128 Key Wrap (RFC 3394)
    "A256KW": (AES_256_KEY_BYTES,),  # AES-256 Key Wrap (RFC 3394)
}

DIRECT_ALGORITHM = "dir"  # Direct use of a shared symmetric key as the CEK

# Each entry: (wrapped key-wrap alg or None for direct CEK, KEK bytes or None).
ECDH_ALGORITHMS: Dict[str, Tuple[Optional[str], Optional[int]]] = {
    "ECDH-ES": (None, None),  # ECDH-ES directly deriving the CEK via Concat KDF
    "ECDH-ES+A128KW": ("A128KW", KEY_WRAP_ALGORITHMS["A128KW"][0]),  # ECDH-ES + AES-128 Key Wrap
    "ECDH-ES+A256KW": ("A256KW", KEY_WRAP_ALGORITHMS["A256KW"][0]),  # ECDH-ES + AES-256 Key Wrap
}

SUPPORTED_KEY_ALGORITHMS: Tuple[str, ...] = (
    *RSA_OAEP_ALGORITHMS,
    *KEY_WRAP_ALGORITHMS,
    DIRECT_ALGORITHM,
    *ECDH_ALGORITHMS,
)

# Content Encryption Algorithms ('enc', RFC 7518 Section 5.1 Required & Recommended).
# CBC-HMAC entry: (hmac hash name, enc_key_bytes, mac_key_bytes, iv_bytes, tag_bytes).
CBC_HMAC_ALGORITHMS: Dict[str, Tuple[str, int, int, int, int]] = {
    "A128CBC-HS256": (
        "sha256",
        AES_128_KEY_BYTES,
        HASH_FUNCTIONS["sha256"][2] // 2,
        AES_BLOCK_BYTES,
        HASH_FUNCTIONS["sha256"][2] // 2,
    ),
    "A256CBC-HS512": (
        "sha512",
        AES_256_KEY_BYTES,
        HASH_FUNCTIONS["sha512"][2] // 2,
        AES_BLOCK_BYTES,
        HASH_FUNCTIONS["sha512"][2] // 2,
    ),
}

# GCM entry: (cek_bytes, iv_bytes, tag_bytes).
GCM_ALGORITHMS: Dict[str, Tuple[int, int, int]] = {
    "A128GCM": (AES_128_KEY_BYTES, GCM_IV_BYTES, GCM_TAG_BYTES),  # AES-128-GCM
    "A256GCM": (AES_256_KEY_BYTES, GCM_IV_BYTES, GCM_TAG_BYTES),  # AES-256-GCM
}

SUPPORTED_ENC_ALGORITHMS: Tuple[str, ...] = (
    *CBC_HMAC_ALGORITHMS,
    *GCM_ALGORITHMS,
)

# Supported ECDH curves: JOSE crv name -> (local module curve name, coordinate/key bytes).
NIST_ECDH_CURVES: Dict[str, Tuple[str, int]] = {
    "P-256": ("p256", ECDSA_CURVE_PROFILES["p256"][3]),
    "P-384": ("p384", ECDSA_CURVE_PROFILES["p384"][3]),
    "P-521": ("p521", ECDSA_CURVE_PROFILES["p521"][3]),
}
OKP_ECDH_CURVES: Dict[str, Tuple[str, int]] = {
    "X25519": ("x25519", X25519_BYTES),
    "X448": ("x448", X448_BYTES),
}
SUPPORTED_ECDH_CURVES: Tuple[str, ...] = (*NIST_ECDH_CURVES, *OKP_ECDH_CURVES)

SHA256_HASH, _, SHA256_DIGEST_BYTES = HASH_FUNCTIONS["sha256"]


class JweDecryptionError(JwtError):
    """Uniform error raised when JWE key unwrapping, algorithm check, or AEAD auth fails."""


# ==============================================================================
# Pure-Python JWE Cryptographic Building Blocks
# ==============================================================================

def get_cek_bytes(encryption: str) -> int:
    """Return the required Content Encryption Key (CEK) length in bytes for 'enc'."""
    if encryption in CBC_HMAC_ALGORITHMS:
        _, enc_key_bytes, mac_key_bytes, _, _ = CBC_HMAC_ALGORITHMS[encryption]
        return mac_key_bytes + enc_key_bytes
    if encryption in GCM_ALGORITHMS:
        cek_bytes, _, _ = GCM_ALGORITHMS[encryption]
        return cek_bytes
    raise JweDecryptionError(f"Unsupported JWE encryption algorithm: {encryption!r}")


def aes_key_wrap(kek: bytes, plaintext_key: bytes) -> bytes:
    """RFC 3394 Section 2.2.1: Wrap key data (multiple of 8 bytes, >= 16 bytes) with AES."""
    if not isinstance(kek, (bytes, bytearray)) or not isinstance(plaintext_key, (bytes, bytearray)):
        raise TypeError("kek and plaintext_key must be bytes or bytearray")
    kek_bytes = bytes(kek)
    key_data = bytes(plaintext_key)
    if len(key_data) < 2 * AES_KW_SEMIBLOCK_BYTES or len(key_data) % AES_KW_SEMIBLOCK_BYTES != 0:
        raise ValueError("AES Key Wrap input must be a multiple of 8 bytes and at least 16 bytes")

    semiblock_count = len(key_data) // AES_KW_SEMIBLOCK_BYTES
    register_a = AES_KW_DEFAULT_IV
    registers = [
        key_data[index * AES_KW_SEMIBLOCK_BYTES: (index + 1) * AES_KW_SEMIBLOCK_BYTES]
        for index in range(semiblock_count)
    ]

    for round_index in range(AES_KW_ROUNDS):
        for block_index in range(semiblock_count):
            aes_output = aes_process_block(register_a + registers[block_index], kek_bytes)
            step_counter = (semiblock_count * round_index) + block_index + 1
            high_half = int.from_bytes(aes_output[:AES_KW_SEMIBLOCK_BYTES], "big") ^ step_counter
            register_a = high_half.to_bytes(AES_KW_SEMIBLOCK_BYTES, "big")
            registers[block_index] = aes_output[AES_KW_SEMIBLOCK_BYTES:]

    return register_a + b"".join(registers)


def aes_key_unwrap(kek: bytes, wrapped_key: bytes) -> bytes:
    """RFC 3394 Section 2.2.2: Unwrap AES Key Wrap ciphertext and verify the 64-bit IV."""
    if not isinstance(kek, (bytes, bytearray)) or not isinstance(wrapped_key, (bytes, bytearray)):
        raise TypeError("kek and wrapped_key must be bytes or bytearray")
    kek_bytes = bytes(kek)
    wrapped_bytes = bytes(wrapped_key)
    if (
            len(wrapped_bytes) < 3 * AES_KW_SEMIBLOCK_BYTES
            or len(wrapped_bytes) % AES_KW_SEMIBLOCK_BYTES != 0
    ):
        raise JweDecryptionError("AES Key Unwrap failed")

    semiblock_count = (len(wrapped_bytes) // AES_KW_SEMIBLOCK_BYTES) - 1
    register_a = wrapped_bytes[:AES_KW_SEMIBLOCK_BYTES]
    registers = [
        wrapped_bytes[(index + 1) * AES_KW_SEMIBLOCK_BYTES: (index + 2) * AES_KW_SEMIBLOCK_BYTES]
        for index in range(semiblock_count)
    ]

    for round_index in range(AES_KW_ROUNDS - 1, -1, -1):
        for block_index in range(semiblock_count - 1, -1, -1):
            step_counter = (semiblock_count * round_index) + block_index + 1
            unmasked_a = (int.from_bytes(register_a, "big") ^ step_counter).to_bytes(
                AES_KW_SEMIBLOCK_BYTES, "big"
            )
            aes_output = aes_process_block(unmasked_a + registers[block_index], kek_bytes, decrypt=True)
            register_a = aes_output[:AES_KW_SEMIBLOCK_BYTES]
            registers[block_index] = aes_output[AES_KW_SEMIBLOCK_BYTES:]

    if not compare_digest(register_a, AES_KW_DEFAULT_IV):
        raise JweDecryptionError("AES Key Unwrap integrity check failed")
    return b"".join(registers)


def length_prefixed(data: bytes) -> bytes:
    """RFC 7518 Section 4.6.2: 32-bit big-endian byte length followed by data."""
    return len(data).to_bytes(4, "big") + data


def concat_kdf_sha256(
        shared_secret: bytes,
        key_bit_length: int,
        algorithm_id: bytes,
        party_u_info: bytes = b"",
        party_v_info: bytes = b"",
) -> bytes:
    """RFC 7518 Section 4.6.2: NIST SP 800-56A Concat KDF using local SHA-256."""
    if key_bit_length <= 0 or key_bit_length % 8 != 0:
        raise ValueError("key_bit_length must be a positive multiple of 8")
    key_byte_length = key_bit_length // 8
    other_info = (
        length_prefixed(algorithm_id)
        + length_prefixed(party_u_info)
        + length_prefixed(party_v_info)
        + key_bit_length.to_bytes(4, "big")
    )
    rounds = (key_byte_length + SHA256_DIGEST_BYTES - 1) // SHA256_DIGEST_BYTES
    derived = bytearray()
    for counter in range(1, rounds + 1):
        derived.extend(SHA256_HASH(counter.to_bytes(4, "big") + shared_secret + other_info))
    return bytes(derived[:key_byte_length])


def pkcs7_pad(data: bytes) -> bytes:
    """PKCS#7 pad data to a positive multiple of the 16-byte AES block size."""
    pad_length = AES_BLOCK_BYTES - (len(data) % AES_BLOCK_BYTES)
    return data + bytes([pad_length]) * pad_length


def pkcs7_unpad(padded: bytes) -> bytes:
    """Strictly validate and remove PKCS#7 padding."""
    if not padded or len(padded) % AES_BLOCK_BYTES != 0:
        raise JweDecryptionError("Invalid PKCS#7 padded length")
    pad_length = padded[-1]
    if not 1 <= pad_length <= AES_BLOCK_BYTES:
        raise JweDecryptionError("Invalid PKCS#7 padding")
    if not compare_digest(padded[-pad_length:], bytes([pad_length]) * pad_length):
        raise JweDecryptionError("Invalid PKCS#7 padding")
    return padded[:-pad_length]


def aes_cbc_encrypt_blocks(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """Pure-Python AES-CBC encryption with PKCS#7 padding using aes_demo."""
    padded = pkcs7_pad(plaintext)
    previous_block = iv
    ciphertext = bytearray()
    for offset in range(0, len(padded), AES_BLOCK_BYTES):
        plain_block = padded[offset: offset + AES_BLOCK_BYTES]
        cipher_block = aes_process_block(xor_bytes(plain_block, previous_block), key)
        ciphertext.extend(cipher_block)
        previous_block = cipher_block
    return bytes(ciphertext)


def aes_cbc_decrypt_blocks(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Pure-Python AES-CBC decryption with PKCS#7 unpadding using aes_demo."""
    if not ciphertext or len(ciphertext) % AES_BLOCK_BYTES != 0:
        raise JweDecryptionError("Invalid AES-CBC ciphertext length")
    previous_block = iv
    padded = bytearray()
    for offset in range(0, len(ciphertext), AES_BLOCK_BYTES):
        cipher_block = ciphertext[offset: offset + AES_BLOCK_BYTES]
        decrypted_block = aes_process_block(cipher_block, key, decrypt=True)
        padded.extend(xor_bytes(decrypted_block, previous_block))
        previous_block = cipher_block
    return pkcs7_unpad(bytes(padded))


def aes_cbc_hmac_encrypt(
        cek: bytes, iv: bytes, plaintext: bytes, aad: bytes, encryption: str
) -> Tuple[bytes, bytes]:
    """RFC 7518 Section 5.2: Encrypt-then-MAC AES-CBC + truncated HMAC-SHA-2."""
    hash_algorithm, enc_key_bytes, mac_key_bytes, iv_bytes, tag_bytes = CBC_HMAC_ALGORITHMS[encryption]
    if len(cek) != mac_key_bytes + enc_key_bytes:
        raise ValueError(f"{encryption} requires a {mac_key_bytes + enc_key_bytes}-byte CEK")
    if len(iv) != iv_bytes:
        raise ValueError(f"{encryption} requires a {iv_bytes}-byte IV")

    # RFC 7518 Section 5.2.2.1: First half of CEK is MAC_KEY; second half is ENC_KEY.
    mac_key = cek[:mac_key_bytes]
    enc_key = cek[mac_key_bytes:]
    ciphertext = aes_cbc_encrypt_blocks(enc_key, iv, plaintext)
    aad_bit_length = (len(aad) * 8).to_bytes(8, "big")
    mac_input = aad + iv + ciphertext + aad_bit_length
    full_mac = local_hmac(mac_key, mac_input, algorithm=hash_algorithm)
    return ciphertext, full_mac[:tag_bytes]


def aes_cbc_hmac_decrypt(
        cek: bytes, iv: bytes, ciphertext: bytes, aad: bytes, tag: bytes, encryption: str
) -> bytes:
    """RFC 7518 Section 5.2.2.2: Verify HMAC tag BEFORE CBC decryption and unpadding."""
    hash_algorithm, enc_key_bytes, mac_key_bytes, iv_bytes, tag_bytes = CBC_HMAC_ALGORITHMS[encryption]
    if len(cek) != mac_key_bytes + enc_key_bytes or len(iv) != iv_bytes or len(tag) != tag_bytes:
        raise JweDecryptionError("JWE decryption failed")

    mac_key = cek[:mac_key_bytes]
    enc_key = cek[mac_key_bytes:]
    aad_bit_length = (len(aad) * 8).to_bytes(8, "big")
    mac_input = aad + iv + ciphertext + aad_bit_length
    expected_tag = local_hmac(mac_key, mac_input, algorithm=hash_algorithm)[:tag_bytes]
    if not compare_digest(tag, expected_tag):
        raise JweDecryptionError("JWE authentication failed")
    return aes_cbc_decrypt_blocks(enc_key, iv, ciphertext)


def aes_gcm_encrypt(cek: bytes, iv: bytes, plaintext: bytes, aad: bytes) -> Tuple[bytes, bytes]:
    """RFC 7518 Section 5.3: AES-GCM encryption (96-bit IV, 128-bit tag) via gcm_demo."""
    if len(iv) != GCM_IV_BYTES:
        raise ValueError(f"AES-GCM JWE requires a {GCM_IV_BYTES}-byte IV")
    ciphertext_and_tag = gcm_encrypt(cek, iv, plaintext, associated_data=aad)
    return ciphertext_and_tag[:-GCM_TAG_BYTES], ciphertext_and_tag[-GCM_TAG_BYTES:]


def aes_gcm_decrypt(
        cek: bytes, iv: bytes, ciphertext: bytes, aad: bytes, tag: bytes
) -> bytes:
    """RFC 7518 Section 5.3: Authenticate AES-GCM tag BEFORE decrypting plaintext via gcm_demo."""
    if len(iv) != GCM_IV_BYTES or len(tag) != GCM_TAG_BYTES:
        raise JweDecryptionError("JWE decryption failed")
    try:
        return gcm_decrypt(cek, iv, ciphertext + tag, associated_data=aad)
    except ValueError as exc:
        raise JweDecryptionError("JWE authentication failed") from exc


# ==============================================================================
# ECDH Key Encoding (JWK 'epk' Header) & Key Agreement Helpers
# ==============================================================================

def public_key_to_jwk(curve_name: str, public_key: Any) -> Dict[str, str]:
    """Serialize a NIST EC point or X25519/X448 public key into a JWK dict for 'epk'."""
    if curve_name in NIST_ECDH_CURVES:
        _, coord_bytes = NIST_ECDH_CURVES[curve_name]
        coord_x, coord_y = public_key
        return {
            "kty": "EC",
            "crv": curve_name,
            "x": base64url_encode(coord_x.to_bytes(coord_bytes, "big")),
            "y": base64url_encode(coord_y.to_bytes(coord_bytes, "big")),
        }
    if curve_name in OKP_ECDH_CURVES:
        _, key_bytes = OKP_ECDH_CURVES[curve_name]
        if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != key_bytes:
            raise ValueError(f"{curve_name} public key must be {key_bytes} bytes")
        return {
            "kty": "OKP",
            "crv": curve_name,
            "x": base64url_encode(bytes(public_key)),
        }
    raise ValueError(f"Unsupported ECDH curve: {curve_name!r}")


def jwk_to_public_key(ephemeral_jwk: Any) -> Tuple[str, Any]:
    """Parse and validate a JWE 'epk' JWK into (curve_name, public_key)."""
    if not isinstance(ephemeral_jwk, Mapping):
        raise JwtFormatError("Header 'epk' must be a JSON object")
    key_type = ephemeral_jwk.get("kty")
    curve_name = ephemeral_jwk.get("crv")
    if not isinstance(key_type, str) or not isinstance(curve_name, str):
        raise JwtFormatError("Header 'epk' must contain string 'kty' and 'crv' fields")

    if curve_name in NIST_ECDH_CURVES:
        if key_type != "EC":
            raise JwtFormatError(f"Curve {curve_name} requires kty='EC'")
        profile_name, coord_bytes = NIST_ECDH_CURVES[curve_name]
        x_encoded = ephemeral_jwk.get("x")
        y_encoded = ephemeral_jwk.get("y")
        if not isinstance(x_encoded, str) or not isinstance(y_encoded, str):
            raise JwtFormatError("EC 'epk' must contain string 'x' and 'y' coordinates")
        x_bytes = base64url_decode(x_encoded)
        y_bytes = base64url_decode(y_encoded)
        if len(x_bytes) != coord_bytes or len(y_bytes) != coord_bytes:
            raise JwtFormatError(f"EC 'epk' coordinates for {curve_name} must be {coord_bytes} bytes")
        point: Point = (int.from_bytes(x_bytes, "big"), int.from_bytes(y_bytes, "big"))
        curve = ECDSA_CURVE_PROFILES[profile_name][0]
        try:
            validate_nist_public_key(point, curve)
        except ValueError as exc:
            raise JweDecryptionError("Invalid ephemeral EC public key") from exc
        return curve_name, point

    if curve_name in OKP_ECDH_CURVES:
        if key_type != "OKP":
            raise JwtFormatError(f"Curve {curve_name} requires kty='OKP'")
        _, key_bytes = OKP_ECDH_CURVES[curve_name]
        x_encoded = ephemeral_jwk.get("x")
        if not isinstance(x_encoded, str):
            raise JwtFormatError("OKP 'epk' must contain string 'x' coordinate")
        raw_public = base64url_decode(x_encoded)
        if len(raw_public) != key_bytes:
            raise JwtFormatError(f"OKP 'epk' for {curve_name} must be {key_bytes} bytes")
        return curve_name, raw_public

    raise JweDecryptionError(f"Unsupported ECDH curve in 'epk': {curve_name!r}")


def parse_ecdh_key_tuple(key: Any, role: str) -> Tuple[str, Any]:
    """Validate an ECDH key represented as (curve_name, key_material)."""
    if not isinstance(key, tuple) or len(key) != 2 or not isinstance(key[0], str):
        raise TypeError(f"{role} must be a (curve_name, key_material) tuple")
    curve_name, key_material = key
    if curve_name not in SUPPORTED_ECDH_CURVES:
        raise ValueError(f"Unsupported ECDH curve: {curve_name!r}")
    return curve_name, key_material


def compute_ecdh_shared_secret(curve_name: str, private_key: Any, peer_public_key: Any) -> bytes:
    """Compute raw ECDH shared secret Z for NIST curves (RFC 7518) or X25519/X448 (RFC 8037)."""
    if curve_name in NIST_ECDH_CURVES:
        profile_name, _ = NIST_ECDH_CURVES[curve_name]
        curve = ECDSA_CURVE_PROFILES[profile_name][0]
        return nist_ecdh(private_key, peer_public_key, curve=curve)
    if curve_name == "X25519":
        shared = x25519(bytes(private_key), bytes(peer_public_key))
        if compare_digest(shared, bytes(X25519_BYTES)):
            raise JweDecryptionError("X25519 shared secret is all zeros (low-order public key)")
        return shared
    if curve_name == "X448":
        shared = x448(bytes(private_key), bytes(peer_public_key))
        if compare_digest(shared, bytes(X448_BYTES)):
            raise JweDecryptionError("X448 shared secret is all zeros (low-order public key)")
        return shared
    raise ValueError(f"Unsupported ECDH curve: {curve_name!r}")


def derive_ecdh_key(
        shared_secret: bytes,
        algorithm: str,
        encryption: str,
        header: Mapping[str, Any],
) -> bytes:
    """Derive either the CEK (ECDH-ES) or KEK (ECDH-ES+A*KW) using RFC 7518 Section 4.6.2."""
    wrapped_alg, kek_bytes = ECDH_ALGORITHMS[algorithm]
    if wrapped_alg is None:
        algorithm_id = encryption.encode("ascii")
        derived_bytes = get_cek_bytes(encryption)
    else:
        assert kek_bytes is not None
        algorithm_id = algorithm.encode("ascii")
        derived_bytes = kek_bytes

    party_u = b""
    if "apu" in header:
        if not isinstance(header["apu"], str):
            raise JwtFormatError("Header 'apu' must be a Base64url string")
        party_u = base64url_decode(header["apu"])
    party_v = b""
    if "apv" in header:
        if not isinstance(header["apv"], str):
            raise JwtFormatError("Header 'apv' must be a Base64url string")
        party_v = base64url_decode(header["apv"])

    return concat_kdf_sha256(
        shared_secret,
        derived_bytes * 8,
        algorithm_id=algorithm_id,
        party_u_info=party_u,
        party_v_info=party_v,
    )


# ==============================================================================
# JWE Key Management & Content Encryption Dispatch
# ==============================================================================

def establish_cek_for_encrypt(
        algorithm: str,
        encryption: str,
        key: Any,
        jose_header: Dict[str, Any],
) -> Tuple[bytes, bytes]:
    """Produce (cek, encrypted_key) and add 'epk' to jose_header when using ECDH-ES*."""
    cek_bytes = get_cek_bytes(encryption)

    if algorithm == DIRECT_ALGORITHM:
        if not isinstance(key, (bytes, bytearray)):
            raise TypeError("Direct ('dir') key must be bytes or bytearray")
        cek = bytes(key)
        if len(cek) != cek_bytes:
            raise ValueError(f"Direct ('dir') key for {encryption} must be {cek_bytes} bytes")
        return cek, b""

    if algorithm in RSA_OAEP_ALGORITHMS:
        modulus, public_exponent = require_rsa_key(key, f"{algorithm} encryption key")
        cek = secrets.token_bytes(cek_bytes)
        encrypted_key = rsa_encrypt(cek, modulus, public_exponent)
        return cek, encrypted_key

    if algorithm in KEY_WRAP_ALGORITHMS:
        (kek_bytes,) = KEY_WRAP_ALGORITHMS[algorithm]
        if not isinstance(key, (bytes, bytearray)) or len(key) != kek_bytes:
            raise ValueError(f"{algorithm} requires a {kek_bytes}-byte AES KEK")
        cek = secrets.token_bytes(cek_bytes)
        encrypted_key = aes_key_wrap(bytes(key), cek)
        return cek, encrypted_key

    if algorithm in ECDH_ALGORITHMS:
        curve_name, recipient_public = parse_ecdh_key_tuple(key, f"{algorithm} recipient public key")
        if curve_name in NIST_ECDH_CURVES:
            profile_name, _ = NIST_ECDH_CURVES[curve_name]
            curve = ECDSA_CURVE_PROFILES[profile_name][0]
            ephemeral_private, ephemeral_public = generate_nist_ecdh_key(curve)
        else:
            okp_name, _ = OKP_ECDH_CURVES[curve_name]
            ephemeral_private, ephemeral_public = generate_okp_key(okp_name)

        jose_header["epk"] = public_key_to_jwk(curve_name, ephemeral_public)
        shared_secret = compute_ecdh_shared_secret(curve_name, ephemeral_private, recipient_public)
        derived_key = derive_ecdh_key(shared_secret, algorithm, encryption, jose_header)
        wrapped_alg, _ = ECDH_ALGORITHMS[algorithm]
        if wrapped_alg is None:
            return derived_key, b""
        cek = secrets.token_bytes(cek_bytes)
        encrypted_key = aes_key_wrap(derived_key, cek)
        return cek, encrypted_key

    raise JweDecryptionError(f"Unsupported JWE key management algorithm: {algorithm!r}")


def recover_cek_for_decrypt(
        algorithm: str,
        encryption: str,
        key: Any,
        encrypted_key: bytes,
        header: Mapping[str, Any],
) -> bytes:
    """Recover the Content Encryption Key (CEK) on the recipient side."""
    cek_bytes = get_cek_bytes(encryption)

    if algorithm == DIRECT_ALGORITHM:
        if encrypted_key != b"":
            raise JweDecryptionError("Direct ('dir') JWE must have an empty Encrypted Key")
        if not isinstance(key, (bytes, bytearray)) or len(key) != cek_bytes:
            raise ValueError(f"Direct ('dir') key for {encryption} must be {cek_bytes} bytes")
        return bytes(key)

    if algorithm in RSA_OAEP_ALGORITHMS:
        modulus, private_exponent = require_rsa_key(key, f"{algorithm} decryption key")
        try:
            cek = rsa_decrypt(encrypted_key, modulus, private_exponent)
        except ValueError as exc:
            raise JweDecryptionError("JWE decryption failed") from exc
        if len(cek) != cek_bytes:
            raise JweDecryptionError("JWE decryption failed")
        return cek

    if algorithm in KEY_WRAP_ALGORITHMS:
        (kek_bytes,) = KEY_WRAP_ALGORITHMS[algorithm]
        if not isinstance(key, (bytes, bytearray)) or len(key) != kek_bytes:
            raise ValueError(f"{algorithm} requires a {kek_bytes}-byte AES KEK")
        cek = aes_key_unwrap(bytes(key), encrypted_key)
        if len(cek) != cek_bytes:
            raise JweDecryptionError("JWE decryption failed")
        return cek

    if algorithm in ECDH_ALGORITHMS:
        curve_name, recipient_private = parse_ecdh_key_tuple(key, f"{algorithm} recipient private key")
        if "epk" not in header:
            raise JwtFormatError(f"{algorithm} requires an 'epk' header parameter")
        epk_curve, ephemeral_public = jwk_to_public_key(header["epk"])
        if epk_curve != curve_name:
            raise JweDecryptionError(
                f"Header 'epk' curve {epk_curve!r} does not match recipient key curve {curve_name!r}"
            )
        shared_secret = compute_ecdh_shared_secret(curve_name, recipient_private, ephemeral_public)
        derived_key = derive_ecdh_key(shared_secret, algorithm, encryption, header)
        wrapped_alg, _ = ECDH_ALGORITHMS[algorithm]
        if wrapped_alg is None:
            if encrypted_key != b"":
                raise JweDecryptionError("Direct ECDH-ES JWE must have an empty Encrypted Key")
            return derived_key
        cek = aes_key_unwrap(derived_key, encrypted_key)
        if len(cek) != cek_bytes:
            raise JweDecryptionError("JWE decryption failed")
        return cek

    raise JweDecryptionError(f"Unsupported JWE key management algorithm: {algorithm!r}")


def encrypt_content(
        cek: bytes, iv: bytes, plaintext: bytes, aad: bytes, encryption: str
) -> Tuple[bytes, bytes]:
    """Dispatch AEAD content encryption for 'enc'."""
    if encryption in CBC_HMAC_ALGORITHMS:
        return aes_cbc_hmac_encrypt(cek, iv, plaintext, aad, encryption)
    if encryption in GCM_ALGORITHMS:
        return aes_gcm_encrypt(cek, iv, plaintext, aad)
    raise JweDecryptionError(f"Unsupported JWE encryption algorithm: {encryption!r}")


def decrypt_content(
        cek: bytes, iv: bytes, ciphertext: bytes, aad: bytes, tag: bytes, encryption: str
) -> bytes:
    """Dispatch AEAD content decryption (verifying authentication tag first)."""
    if encryption in CBC_HMAC_ALGORITHMS:
        return aes_cbc_hmac_decrypt(cek, iv, ciphertext, aad, tag, encryption)
    if encryption in GCM_ALGORITHMS:
        return aes_gcm_decrypt(cek, iv, ciphertext, aad, tag)
    raise JweDecryptionError(f"Unsupported JWE encryption algorithm: {encryption!r}")


def get_iv_bytes(encryption: str) -> int:
    """Return the required IV byte length for 'enc'."""
    if encryption in CBC_HMAC_ALGORITHMS:
        return CBC_HMAC_ALGORITHMS[encryption][3]
    if encryption in GCM_ALGORITHMS:
        return GCM_ALGORITHMS[encryption][1]
    raise JweDecryptionError(f"Unsupported JWE encryption algorithm: {encryption!r}")


# ==============================================================================
# Public JWE, JWE-JWT, and Nested JWT APIs (RFC 7516 & RFC 7519)
# ==============================================================================

def encrypt_jwe(
        plaintext: Union[bytes, bytearray],
        key: Any,
        *,
        algorithm: str = "A256KW",
        encryption: str = "A256GCM",
        headers: Optional[Mapping[str, Any]] = None,
        verbose: bool = False,
) -> str:
    """RFC 7516 Section 5.1: Encrypt arbitrary bytes into a 5-part Compact JWE."""
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("plaintext must be bytes or bytearray")
    if algorithm not in SUPPORTED_KEY_ALGORITHMS:
        raise JweDecryptionError(f"Unsupported JWE key management algorithm: {algorithm!r}")
    if encryption not in SUPPORTED_ENC_ALGORITHMS:
        raise JweDecryptionError(f"Unsupported JWE encryption algorithm: {encryption!r}")

    jose_header: Dict[str, Any] = {"alg": algorithm, "enc": encryption}
    if headers is not None:
        if not isinstance(headers, Mapping):
            raise TypeError("headers must be a mapping")
        for header_name, header_value in headers.items():
            if not isinstance(header_name, str):
                raise TypeError("header parameter names must be strings")
            if header_name == "alg" and header_value != algorithm:
                raise JwtFormatError("Header 'alg' conflicts with algorithm parameter")
            if header_name == "enc" and header_value != encryption:
                raise JwtFormatError("Header 'enc' conflicts with encryption parameter")
            if header_name == "epk":
                raise JwtFormatError("Header 'epk' is generated automatically for ECDH-ES*")
            if header_name == "zip":
                raise JwtFormatError("Compression ('zip') is not supported in this demo")
            jose_header[header_name] = header_value

    cek, encrypted_key = establish_cek_for_encrypt(algorithm, encryption, key, jose_header)
    encoded_header = encode_json_segment(jose_header, "JWE Protected Header")
    aad = encoded_header.encode("ascii")

    iv = secrets.token_bytes(get_iv_bytes(encryption))
    ciphertext, auth_tag = encrypt_content(cek, iv, bytes(plaintext), aad, encryption)

    encoded_encrypted_key = base64url_encode(encrypted_key)
    encoded_iv = base64url_encode(iv)
    encoded_ciphertext = base64url_encode(ciphertext)
    encoded_tag = base64url_encode(auth_tag)
    token = ".".join((
        encoded_header,
        encoded_encrypted_key,
        encoded_iv,
        encoded_ciphertext,
        encoded_tag,
    ))

    if verbose:
        print(f"\nCreating JWE (alg={algorithm}, enc={encryption}):")
        print(f"  1. Protected Header JSON : {json.dumps(jose_header, separators=(',', ':'), ensure_ascii=False)}")
        print(f"     Base64url Header (AAD): {encoded_header}")
        print(f"  2. CEK ({len(cek)} bytes, secret): {cek.hex()}")
        print(f"     Encrypted Key ({len(encrypted_key)}B)   : {encoded_encrypted_key or '(empty)'}")
        print(f"  3. IV ({len(iv)} bytes)         : {iv.hex()}")
        print(f"  4. Ciphertext ({len(ciphertext)} bytes) : {encoded_ciphertext}")
        print(f"  5. Auth Tag ({len(auth_tag)} bytes)   : {auth_tag.hex()}")
        print(f"  6. Compact JWE           : {token}")
    return token


def parse_jwe_compact(
        token: str,
) -> Tuple[Dict[str, Any], bytes, bytes, bytes, bytes, bytes]:
    """Parse a 5-part Compact JWE into (header, encrypted_key, iv, ciphertext, tag, aad)."""
    if not isinstance(token, str):
        raise JwtFormatError("JWE must be a string")
    try:
        token.encode("ascii")
    except UnicodeEncodeError as exc:
        raise JwtFormatError("JWE compact serialization must contain only ASCII characters") from exc

    parts = token.split(".")
    if len(parts) == JWS_COMPACT_SEGMENTS:
        raise JwtFormatError(
            f"{JWS_COMPACT_SEGMENTS}-part JWS token is not a JWE; "
            f"expected {JWE_COMPACT_SEGMENTS}-part JWE compact serialization"
        )
    if len(parts) != JWE_COMPACT_SEGMENTS:
        raise JwtFormatError(
            f"Expected {JWE_COMPACT_SEGMENTS} dot-separated JWE segments, got {len(parts)}"
        )

    encoded_header, encoded_key, encoded_iv, encoded_ciphertext, encoded_tag = parts
    header = decode_json_segment(encoded_header, "JWE Protected Header")
    encrypted_key = base64url_decode(encoded_key)
    iv = base64url_decode(encoded_iv)
    ciphertext = base64url_decode(encoded_ciphertext)
    auth_tag = base64url_decode(encoded_tag)
    aad = encoded_header.encode("ascii")
    return header, encrypted_key, iv, ciphertext, auth_tag, aad


def decrypt_jwe(
        token: str,
        key: Any,
        *,
        algorithms: Collection[str],
        encryptions: Collection[str],
        expected_type: Optional[str] = None,
        verbose: bool = False,
) -> Tuple[Dict[str, Any], bytes]:
    """RFC 7516 Section 5.2: Strictly validate headers, recover CEK, authenticate, and decrypt."""
    if isinstance(algorithms, str) or not isinstance(algorithms, Collection) or not algorithms:
        raise ValueError("algorithms must be a non-empty collection of algorithm names")
    if isinstance(encryptions, str) or not isinstance(encryptions, Collection) or not encryptions:
        raise ValueError("encryptions must be a non-empty collection of encryption names")

    allowed_algorithms = tuple(algorithms)
    allowed_encryptions = tuple(encryptions)
    for allowed_alg in allowed_algorithms:
        if allowed_alg not in SUPPORTED_KEY_ALGORITHMS:
            raise JweDecryptionError(f"Unsupported algorithm in allowed list: {allowed_alg!r}")
    for allowed_enc in allowed_encryptions:
        if allowed_enc not in SUPPORTED_ENC_ALGORITHMS:
            raise JweDecryptionError(f"Unsupported encryption in allowed list: {allowed_enc!r}")

    header, encrypted_key, iv, ciphertext, auth_tag, aad = parse_jwe_compact(token)

    token_algorithm = header.get("alg")
    token_encryption = header.get("enc")
    if not isinstance(token_algorithm, str) or not isinstance(token_encryption, str):
        raise JwtFormatError("JWE Protected Header must contain string 'alg' and 'enc' parameters")

    if "crit" in header:
        critical_headers = header["crit"]
        if (
                not isinstance(critical_headers, list)
                or not critical_headers
                or not all(isinstance(name, str) and name for name in critical_headers)
        ):
            raise JwtFormatError("Header 'crit' must be a non-empty list of header names")
        raise JwtFormatError(f"Unsupported critical header parameter(s): {critical_headers}")

    if "zip" in header:
        raise JwtFormatError(f"Unsupported JWE compression algorithm 'zip': {header['zip']!r}")

    if expected_type is not None:
        token_type = header.get("typ")
        if not isinstance(token_type, str) or (
                normalize_media_type(token_type) != normalize_media_type(expected_type)
        ):
            raise JwtFormatError(
                f"Invalid token type 'typ': expected {expected_type!r}, got {token_type!r}"
            )

    if token_algorithm not in allowed_algorithms:
        raise JweDecryptionError(
            f"Token algorithm {token_algorithm!r} is not in allowed algorithms {allowed_algorithms!r}"
        )
    if token_encryption not in allowed_encryptions:
        raise JweDecryptionError(
            f"Token encryption {token_encryption!r} is not in allowed encryptions {allowed_encryptions!r}"
        )

    cek = recover_cek_for_decrypt(token_algorithm, token_encryption, key, encrypted_key, header)
    plaintext = decrypt_content(cek, iv, ciphertext, aad, auth_tag, token_encryption)

    if verbose:
        print(f"\nDecrypted JWE (alg={token_algorithm}, enc={token_encryption}):")
        print(f"  Header    : {header}")
        print(f"  Plaintext : {plaintext!r}")
    return header, plaintext


def create_jwe_jwt(
        claims: Mapping[str, Any],
        key: Any,
        *,
        algorithm: str = "A256KW",
        encryption: str = "A256GCM",
        headers: Optional[Mapping[str, Any]] = None,
        include_typ: bool = True,
        verbose: bool = False,
) -> str:
    """RFC 7519 Section 7.1: Create an encrypted JWE JWT carrying a JSON Claims Set."""
    if not isinstance(claims, Mapping):
        raise TypeError("claims must be a mapping")
    validate_claim_types(claims)
    serialized_claims = json.dumps(
        dict(claims), separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")
    merged_headers: Dict[str, Any] = {}
    if include_typ:
        merged_headers["typ"] = "JWT"
    if headers is not None:
        merged_headers.update(headers)
    return encrypt_jwe(
        serialized_claims,
        key,
        algorithm=algorithm,
        encryption=encryption,
        headers=merged_headers,
        verbose=verbose,
    )


def decrypt_jwe_jwt(
        token: str,
        key: Any,
        *,
        algorithms: Collection[str],
        encryptions: Collection[str],
        current_time: Optional[Union[int, float]] = None,
        leeway: Union[int, float] = 0,
        expected_issuer: Optional[str] = None,
        expected_subject: Optional[str] = None,
        expected_audience: Optional[str] = None,
        expected_type: Optional[str] = None,
        require_claims: Collection[str] = (),
        verbose: bool = False,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """RFC 7519 Section 7.2: Decrypt a JWE JWT, parse JSON claims, and validate registered claims."""
    header, plaintext = decrypt_jwe(
        token,
        key,
        algorithms=algorithms,
        encryptions=encryptions,
        expected_type=expected_type,
        verbose=verbose,
    )
    claims = decode_json_segment(base64url_encode(plaintext), "JWT Claims Set")
    validate_registered_claims(
        claims,
        current_time=current_time,
        leeway=leeway,
        expected_issuer=expected_issuer,
        expected_subject=expected_subject,
        expected_audience=expected_audience,
        require_claims=require_claims,
    )
    return header, claims


def create_nested_jwt(
        claims: Mapping[str, Any],
        signing_key: Any,
        encryption_key: Any,
        *,
        sign_algorithm: str = "ES256",
        key_algorithm: str = "ECDH-ES+A256KW",
        encryption: str = "A256GCM",
        verbose: bool = False,
) -> str:
    """RFC 7519 Section 5.2: Sign as JWS, then encrypt as JWE with outer header 'cty': 'JWT'."""
    inner_jws = create_jwt(claims, signing_key, algorithm=sign_algorithm, verbose=verbose)
    return encrypt_jwe(
        inner_jws.encode("ascii"),
        encryption_key,
        algorithm=key_algorithm,
        encryption=encryption,
        headers={"typ": "JWT", "cty": "JWT"},
        verbose=verbose,
    )


def decrypt_nested_jwt(
        token: str,
        decryption_key: Any,
        verification_key: Any,
        *,
        key_algorithms: Collection[str],
        encryptions: Collection[str],
        sign_algorithms: Collection[str],
        current_time: Optional[Union[int, float]] = None,
        leeway: Union[int, float] = 0,
        expected_issuer: Optional[str] = None,
        expected_subject: Optional[str] = None,
        expected_audience: Optional[str] = None,
        require_claims: Collection[str] = (),
        verbose: bool = False,
) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    """RFC 7519 Section 5.2: Decrypt outer JWE ('cty': 'JWT'), then verify inner JWS JWT."""
    jwe_header, inner_bytes = decrypt_jwe(
        token,
        decryption_key,
        algorithms=key_algorithms,
        encryptions=encryptions,
        verbose=verbose,
    )
    content_type = jwe_header.get("cty")
    if not isinstance(content_type, str) or content_type.upper() != "JWT":
        raise JwtFormatError(f"Nested JWT outer header must have cty='JWT', got {content_type!r}")
    inner_jws = inner_bytes.decode("ascii")
    jws_header, claims = verify_jwt(
        inner_jws,
        verification_key,
        algorithms=sign_algorithms,
        current_time=current_time,
        leeway=leeway,
        expected_issuer=expected_issuer,
        expected_subject=expected_subject,
        expected_audience=expected_audience,
        require_claims=require_claims,
        verbose=verbose,
    )
    return jwe_header, jws_header, claims


# ==============================================================================
# Key Generation & Independent Cryptography Oracle
# ==============================================================================

def generate_jwe_keypair(
        algorithm: str,
        encryption: str = "A256GCM",
        curve_name: str = "P-256",
) -> Tuple[Any, Any]:
    """Return (encryption_key, decryption_key) for the given JWE 'alg' and 'enc'."""
    if algorithm == DIRECT_ALGORITHM:
        shared_cek = secrets.token_bytes(get_cek_bytes(encryption))
        return shared_cek, shared_cek
    if algorithm in KEY_WRAP_ALGORITHMS:
        (kek_bytes,) = KEY_WRAP_ALGORITHMS[algorithm]
        shared_kek = secrets.token_bytes(kek_bytes)
        return shared_kek, shared_kek
    if algorithm in RSA_OAEP_ALGORITHMS:
        modulus, private_exponent = generate_rsa_key()
        return (modulus, RSA_PUBLIC_EXPONENT), (modulus, private_exponent)
    if algorithm in ECDH_ALGORITHMS:
        if curve_name in NIST_ECDH_CURVES:
            profile_name, _ = NIST_ECDH_CURVES[curve_name]
            curve = ECDSA_CURVE_PROFILES[profile_name][0]
            private_scalar, public_point = generate_nist_ecdh_key(curve)
            return (curve_name, public_point), (curve_name, private_scalar)
        if curve_name in OKP_ECDH_CURVES:
            okp_name, _ = OKP_ECDH_CURVES[curve_name]
            private_bytes, public_bytes = generate_okp_key(okp_name)
            return (curve_name, public_bytes), (curve_name, private_bytes)
        raise ValueError(f"Unsupported ECDH curve: {curve_name!r}")
    raise JweDecryptionError(f"Unsupported JWE key management algorithm: {algorithm!r}")


def reference_decrypt_jwe(token: str, decryption_key: Any) -> Optional[bytes]:
    """Independent cryptography oracle for verifying our pure-Python JWE output.

    Never called by the construction. Returns decrypted plaintext bytes, or None if unavailable.
    """
    try:
        import hmac as standard_hmac
        from cryptography.hazmat.primitives import hashes, keywrap, padding as sym_padding
        from cryptography.hazmat.primitives.asymmetric import ec, x448 as cx448, x25519 as cx25519
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms as cipher_algos, modes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash
    except ImportError:
        return None

    header, encrypted_key, iv, ciphertext, auth_tag, aad = parse_jwe_compact(token)
    algorithm = header["alg"]
    encryption = header["enc"]

    # Recover CEK using cryptography primitives.
    if algorithm == DIRECT_ALGORITHM:
        cek = bytes(decryption_key)
    elif algorithm in KEY_WRAP_ALGORITHMS:
        cek = keywrap.aes_key_unwrap(bytes(decryption_key), encrypted_key)
    elif algorithm in RSA_OAEP_ALGORITHMS:
        # Our pure-Python RSA decryption key is (modulus, d) without prime factors (p, q);
        # RSA-OAEP-256 interoperability with cryptography is verified separately in self_test().
        return None
    elif algorithm in ECDH_ALGORITHMS:
        curve_name, recipient_private = decryption_key
        epk_curve, ephemeral_public = jwk_to_public_key(header["epk"])
        assert epk_curve == curve_name
        if curve_name in NIST_ECDH_CURVES:
            ec_curves = {"P-256": ec.SECP256R1(), "P-384": ec.SECP384R1(), "P-521": ec.SECP521R1()}
            crypto_curve = ec_curves[curve_name]
            recipient_priv_obj = ec.derive_private_key(recipient_private, crypto_curve)
            peer_pub_obj = ec.EllipticCurvePublicNumbers(
                ephemeral_public[0], ephemeral_public[1], crypto_curve
            ).public_key()
            shared_secret = recipient_priv_obj.exchange(ec.ECDH(), peer_pub_obj)
        elif curve_name == "X25519":
            recipient_priv_obj = cx25519.X25519PrivateKey.from_private_bytes(bytes(recipient_private))
            peer_pub_obj = cx25519.X25519PublicKey.from_public_bytes(bytes(ephemeral_public))
            shared_secret = recipient_priv_obj.exchange(peer_pub_obj)
        else:
            recipient_priv_obj = cx448.X448PrivateKey.from_private_bytes(bytes(recipient_private))
            peer_pub_obj = cx448.X448PublicKey.from_public_bytes(bytes(ephemeral_public))
            shared_secret = recipient_priv_obj.exchange(peer_pub_obj)

        wrapped_alg, kek_bytes = ECDH_ALGORITHMS[algorithm]
        if wrapped_alg is None:
            derived_len = get_cek_bytes(encryption)
            alg_id = encryption.encode("ascii")
        else:
            assert kek_bytes is not None
            derived_len = kek_bytes
            alg_id = algorithm.encode("ascii")
        apu = base64url_decode(header["apu"]) if "apu" in header else b""
        apv = base64url_decode(header["apv"]) if "apv" in header else b""
        other_info = (
            length_prefixed(alg_id)
            + length_prefixed(apu)
            + length_prefixed(apv)
            + (derived_len * 8).to_bytes(4, "big")
        )
        derived = ConcatKDFHash(algorithm=hashes.SHA256(), length=derived_len, otherinfo=other_info).derive(
            shared_secret
        )
        cek = derived if wrapped_alg is None else keywrap.aes_key_unwrap(derived, encrypted_key)
    else:
        return None

    # Decrypt content using cryptography primitives.
    if encryption in GCM_ALGORITHMS:
        return AESGCM(cek).decrypt(iv, ciphertext + auth_tag, aad)

    if encryption in CBC_HMAC_ALGORITHMS:
        hash_name, _, mac_key_bytes, _, tag_bytes = CBC_HMAC_ALGORITHMS[encryption]
        mac_key, enc_key = cek[:mac_key_bytes], cek[mac_key_bytes:]
        aad_bit_length = (len(aad) * 8).to_bytes(8, "big")
        expected_tag = standard_hmac.new(
            mac_key, aad + iv + ciphertext + aad_bit_length, hash_name
        ).digest()[:tag_bytes]
        if not compare_digest(auth_tag, expected_tag):
            raise ValueError("Oracle MAC verification failed")
        decryptor = Cipher(cipher_algos.AES(enc_key), modes.CBC(iv)).decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = sym_padding.PKCS7(128).unpadder()
        return unpadder.update(padded) + unpadder.finalize()
    return None


# ==============================================================================
# Self-Test & CLI Demonstration
# ==============================================================================

def check_equal(actual: object, expected: object, label: str) -> None:
    if actual != expected:
        raise AssertionError(f"{label}\nExpected: {expected!r}\nActual:   {actual!r}")


def assert_raises(error_type: type, callable_obj: Any, label: str) -> None:
    try:
        callable_obj()
    except error_type:
        return
    raise AssertionError(f"{label}: expected {error_type.__name__} was not raised")


def self_test() -> None:
    # 1. RFC 3394 Section 4.1 & 4.6 published AES Key Wrap vectors.
    kek128 = bytes.fromhex("000102030405060708090A0B0C0D0E0F")
    data128 = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    expected128 = bytes.fromhex("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5")
    check_equal(aes_key_wrap(kek128, data128), expected128, "RFC 3394 Section 4.1 wrap")
    check_equal(aes_key_unwrap(kek128, expected128), data128, "RFC 3394 Section 4.1 unwrap")

    kek256 = bytes.fromhex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
    data256 = bytes.fromhex("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F")
    expected256 = bytes.fromhex(
        "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21"
    )
    check_equal(aes_key_wrap(kek256, data256), expected256, "RFC 3394 Section 4.6 wrap")
    check_equal(aes_key_unwrap(kek256, expected256), data256, "RFC 3394 Section 4.6 unwrap")
    print("PASS: RFC 3394 Sections 4.1 and 4.6 AES-128/256 Key Wrap test vectors")

    # 2. RFC 7516 Appendix A.3 published A128KW + A128CBC-HS256 end-to-end JWE test vector.
    rfc7516_a3_kek = base64url_decode("GawgguFyGrWKav7AX4VKUg")
    rfc7516_a3_cek = bytes([
        4, 211, 31, 197, 84, 157, 252, 254, 11, 100, 157, 250, 63, 170, 106, 206,
        107, 124, 212, 45, 111, 107, 9, 219, 200, 177, 0, 240, 143, 156, 44, 207,
    ])
    rfc7516_a3_iv = bytes([3, 22, 60, 12, 43, 67, 104, 105, 108, 108, 105, 99, 111, 116, 104, 101])
    rfc7516_a3_plaintext = b"Live long and prosper."
    rfc7516_a3_header_b64 = "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0"
    rfc7516_a3_wrapped = aes_key_wrap(rfc7516_a3_kek, rfc7516_a3_cek)
    check_equal(
        base64url_encode(rfc7516_a3_wrapped),
        "6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ",
        "RFC 7516 Appendix A.3 Encrypted Key",
    )
    rfc7516_a3_ct, rfc7516_a3_tag = aes_cbc_hmac_encrypt(
        rfc7516_a3_cek,
        rfc7516_a3_iv,
        rfc7516_a3_plaintext,
        rfc7516_a3_header_b64.encode("ascii"),
        "A128CBC-HS256",
    )
    check_equal(
        base64url_encode(rfc7516_a3_ct),
        "KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY",
        "RFC 7516 Appendix A.3 Ciphertext",
    )
    check_equal(
        base64url_encode(rfc7516_a3_tag),
        "U0m_YmjN04DJvceFICbCVQ",
        "RFC 7516 Appendix A.3 Authentication Tag",
    )
    rfc7516_a3_assembled = ".".join((
        rfc7516_a3_header_b64,
        base64url_encode(rfc7516_a3_wrapped),
        base64url_encode(rfc7516_a3_iv),
        base64url_encode(rfc7516_a3_ct),
        base64url_encode(rfc7516_a3_tag),
    ))
    header_a3, plain_a3 = decrypt_jwe(
        rfc7516_a3_assembled,
        rfc7516_a3_kek,
        algorithms=("A128KW",),
        encryptions=("A128CBC-HS256",),
    )
    check_equal(header_a3, {"alg": "A128KW", "enc": "A128CBC-HS256"}, "RFC 7516 A.3 header")
    check_equal(plain_a3, rfc7516_a3_plaintext, "RFC 7516 A.3 plaintext")
    oracle_a3 = reference_decrypt_jwe(rfc7516_a3_assembled, rfc7516_a3_kek)
    if oracle_a3 is not None:
        check_equal(oracle_a3, rfc7516_a3_plaintext, "RFC 7516 A.3 oracle")
    print("PASS: RFC 7516 Appendix A.3 (A128KW + A128CBC-HS256) exact test vector")

    # 3. RFC 7518 Appendix C published ECDH-ES + A128GCM Concat KDF vector (P-256).
    alice_d = int.from_bytes(base64url_decode("0_NxaRPUMQoAJt50Gz8YiTr8gRTwyEaCumd-MToTmIo"), "big")
    bob_d = int.from_bytes(base64url_decode("VEmDZpDXXK8p8N0Cndsxs924q6nS1RXFASRl6BfUqdw"), "big")
    p256_curve = ECDSA_CURVE_PROFILES["p256"][0]
    bob_pub = scalar_multiply(bob_d, p256_curve[3], p256_curve)
    shared_z = compute_ecdh_shared_secret("P-256", alice_d, bob_pub)
    check_equal(
        shared_z,
        bytes([
            158, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132, 38, 156,
            251, 49, 110, 163, 218, 128, 106, 72, 246, 218, 167, 121, 140, 254, 144, 196,
        ]),
        "RFC 7518 Appendix C shared secret Z",
    )
    derived_cek = concat_kdf_sha256(
        shared_z,
        128,
        algorithm_id=b"A128GCM",
        party_u_info=b"Alice",
        party_v_info=b"Bob",
    )
    check_equal(
        base64url_encode(derived_cek),
        "VqqN6vgjbSBcIijNcacQGg",
        "RFC 7518 Appendix C derived 128-bit CEK",
    )
    print("PASS: RFC 7518 Appendix C (ECDH-ES P-256 + Concat KDF SHA-256) test vector")

    # 4. Full matrix round-trip across ALL recommended alg x enc + all ECDH curves + oracle!
    fixed_now = 1_700_000_000
    sample_claims = {
        "iss": "https://auth.example.com",
        "sub": "alice",
        "aud": "secret-service",
        "exp": fixed_now + 600,
        "nbf": fixed_now - 10,
        "iat": fixed_now - 10,
        "jti": "jwe-001",
        "secret_note": "机密内容 🔐",
    }

    # Reuse one freshly generated RSA-2048 keypair across the 4 enc tests for RSA-OAEP-256.
    rsa_enc_key, rsa_dec_key = generate_jwe_keypair("RSA-OAEP-256")
    oracle_checked = 0
    matrix_count = 0
    for algorithm in SUPPORTED_KEY_ALGORITHMS:
        for encryption in SUPPORTED_ENC_ALGORITHMS:
            if algorithm == "RSA-OAEP-256":
                enc_key, dec_key = rsa_enc_key, rsa_dec_key
            else:
                enc_key, dec_key = generate_jwe_keypair(algorithm, encryption, curve_name="P-256")

            extra_headers = {"kid": f"k-{algorithm.lower()}"}
            if algorithm in ECDH_ALGORITHMS:
                extra_headers["apu"] = base64url_encode(b"Alice")
                extra_headers["apv"] = base64url_encode(b"Bob")

            token = create_jwe_jwt(
                sample_claims,
                enc_key,
                algorithm=algorithm,
                encryption=encryption,
                headers=extra_headers,
            )
            header, claims = decrypt_jwe_jwt(
                token,
                dec_key,
                algorithms=(algorithm,),
                encryptions=(encryption,),
                current_time=fixed_now,
                expected_issuer="https://auth.example.com",
                expected_subject="alice",
                expected_audience="secret-service",
                expected_type="JWT",
                require_claims=("iss", "sub", "aud", "exp"),
            )
            check_equal(header["alg"], algorithm, f"{algorithm}/{encryption} header alg")
            check_equal(header["enc"], encryption, f"{algorithm}/{encryption} header enc")
            check_equal(claims, sample_claims, f"{algorithm}/{encryption} claims")
            matrix_count += 1

            oracle_plain = reference_decrypt_jwe(token, dec_key)
            if oracle_plain is not None:
                check_equal(
                    json.loads(oracle_plain.decode("utf-8")),
                    sample_claims,
                    f"{algorithm}/{encryption} independent oracle",
                )
                oracle_checked += 1

    # Also test all ECDH curves (P-256, P-384, P-521, X25519, X448) with ECDH-ES+A256KW / A256GCM.
    for curve_name in SUPPORTED_ECDH_CURVES:
        enc_key, dec_key = generate_jwe_keypair("ECDH-ES+A256KW", "A256GCM", curve_name=curve_name)
        token = create_jwe_jwt(
            sample_claims, enc_key, algorithm="ECDH-ES+A256KW", encryption="A256GCM"
        )
        header, claims = decrypt_jwe_jwt(
            token,
            dec_key,
            algorithms=("ECDH-ES+A256KW",),
            encryptions=("A256GCM",),
            current_time=fixed_now,
        )
        check_equal(header["epk"]["crv"], curve_name, f"ECDH curve {curve_name} epk.crv")
        check_equal(claims, sample_claims, f"ECDH curve {curve_name} round-trip")
        oracle_plain = reference_decrypt_jwe(token, dec_key)
        if oracle_plain is not None:
            check_equal(json.loads(oracle_plain.decode("utf-8")), sample_claims, f"ECDH {curve_name} oracle")
            oracle_checked += 1

    # Also verify RSA-OAEP-256 against cryptography when installed.
    try:
        from cryptography.hazmat.primitives import hashes as crypto_hashes
        from cryptography.hazmat.primitives.asymmetric import padding as crypto_padding, rsa as crypto_rsa
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM as CryptoAESGCM
    except ImportError:
        pass
    else:
        crypto_rsa_priv = crypto_rsa.generate_private_key(RSA_PUBLIC_EXPONENT, 2048)
        pub_nums = crypto_rsa_priv.public_key().public_numbers()
        rsa_token = create_jwe_jwt(
            sample_claims,
            (pub_nums.n, pub_nums.e),
            algorithm="RSA-OAEP-256",
            encryption="A256GCM",
        )
        _, rsa_enc_key_bytes, rsa_iv, rsa_ct, rsa_tag, rsa_aad = parse_jwe_compact(rsa_token)
        unwrapped_cek = crypto_rsa_priv.decrypt(
            rsa_enc_key_bytes,
            crypto_padding.OAEP(
                mgf=crypto_padding.MGF1(algorithm=crypto_hashes.SHA256()),
                algorithm=crypto_hashes.SHA256(),
                label=None,
            ),
        )
        oracle_rsa_plain = CryptoAESGCM(unwrapped_cek).decrypt(rsa_iv, rsa_ct + rsa_tag, rsa_aad)
        check_equal(json.loads(oracle_rsa_plain.decode("utf-8")), sample_claims, "RSA-OAEP-256 oracle")
        oracle_checked += 1

    print(
        f"PASS: full {matrix_count}-combination alg x enc matrix + {len(SUPPORTED_ECDH_CURVES)} ECDH curves "
        f"({oracle_checked} verified against independent cryptography oracle)"
    )

    # 5. Nested JWT (RFC 7519 Section 5.2: JWS ES256 inside JWE ECDH-ES+A256KW / A256GCM).
    jws_sign_key, jws_verify_key = generate_jws_keypair("ES256")
    jwe_enc_key, jwe_dec_key = generate_jwe_keypair("ECDH-ES+A256KW", "A256GCM", curve_name="X25519")
    nested_token = create_nested_jwt(
        sample_claims,
        jws_sign_key,
        jwe_enc_key,
        sign_algorithm="ES256",
        key_algorithm="ECDH-ES+A256KW",
        encryption="A256GCM",
    )
    outer_header, inner_header, nested_claims = decrypt_nested_jwt(
        nested_token,
        jwe_dec_key,
        jws_verify_key,
        key_algorithms=("ECDH-ES+A256KW",),
        encryptions=("A256GCM",),
        sign_algorithms=("ES256",),
        current_time=fixed_now,
        expected_issuer="https://auth.example.com",
    )
    check_equal(outer_header["cty"], "JWT", "Nested JWT outer cty")
    check_equal(inner_header["alg"], "ES256", "Nested JWT inner alg")
    check_equal(nested_claims, sample_claims, "Nested JWT claims")
    print("PASS: RFC 7519 Section 5.2 Nested JWT (JWS ES256 inside JWE ECDH-ES+A256KW/X25519/A256GCM)")

    # 6. Tampering, wrong key, disallowed alg/enc, format errors, and claim validation.
    kek = secrets.token_bytes(AES_256_KEY_BYTES)
    valid_token = create_jwe_jwt(sample_claims, kek, algorithm="A256KW", encryption="A256GCM")
    seg_hdr, seg_key, seg_iv, seg_ct, seg_tag = valid_token.split(".")

    def flip_first_byte(segment: str) -> str:
        raw = bytearray(base64url_decode(segment))
        raw[0] ^= 0x01
        return base64url_encode(bytes(raw))

    tampered_header = encode_json_segment(
        {"typ": "JWT", "alg": "A256KW", "enc": "A256GCM", "extra": 1}, "tampered header"
    )
    for label, bad_token in (
        ("tampered header (AAD)", ".".join((tampered_header, seg_key, seg_iv, seg_ct, seg_tag))),
        ("tampered encrypted key", ".".join((seg_hdr, flip_first_byte(seg_key), seg_iv, seg_ct, seg_tag))),
        ("tampered IV", ".".join((seg_hdr, seg_key, flip_first_byte(seg_iv), seg_ct, seg_tag))),
        ("tampered ciphertext", ".".join((seg_hdr, seg_key, seg_iv, flip_first_byte(seg_ct), seg_tag))),
        ("tampered auth tag", ".".join((seg_hdr, seg_key, seg_iv, seg_ct, flip_first_byte(seg_tag)))),
    ):
        assert_raises(
            JweDecryptionError,
            lambda candidate=bad_token: decrypt_jwe_jwt(
                candidate, kek, algorithms=("A256KW",), encryptions=("A256GCM",), current_time=fixed_now
            ),
            f"reject {label}",
        )

    assert_raises(
        JweDecryptionError,
        lambda: decrypt_jwe_jwt(
            valid_token, secrets.token_bytes(AES_256_KEY_BYTES), algorithms=("A256KW",), encryptions=("A256GCM",),
            current_time=fixed_now
        ),
        "reject wrong KEK",
    )
    assert_raises(
        JweDecryptionError,
        lambda: decrypt_jwe_jwt(
            valid_token, kek, algorithms=("A128KW",), encryptions=("A256GCM",), current_time=fixed_now
        ),
        "reject disallowed alg",
    )
    assert_raises(
        JweDecryptionError,
        lambda: decrypt_jwe_jwt(
            valid_token, kek, algorithms=("A256KW",), encryptions=("A128GCM",), current_time=fixed_now
        ),
        "reject disallowed enc",
    )
    assert_raises(
        JwtFormatError,
        lambda: parse_jwe_compact("a.b.c"),
        "reject 3-part JWS passed to JWE parser",
    )
    # Reject non-empty Encrypted Key on 'dir'.
    dir_key = secrets.token_bytes(AES_256_KEY_BYTES)
    dir_token = create_jwe_jwt(sample_claims, dir_key, algorithm="dir", encryption="A256GCM")
    d_hdr, _, d_iv, d_ct, d_tag = dir_token.split(".")
    bad_dir_token = ".".join((d_hdr, base64url_encode(b"nonempty"), d_iv, d_ct, d_tag))
    assert_raises(
        JweDecryptionError,
        lambda: decrypt_jwe_jwt(
            bad_dir_token, dir_key, algorithms=("dir",), encryptions=("A256GCM",), current_time=fixed_now
        ),
        "reject non-empty encrypted key on dir",
    )
    print("PASS: tampering (all 5 segments), wrong key, alg/enc pinning, and format checks")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="RFC 7516 JWE & RFC 7519 Encrypted JWT using local pure-Python primitives"
    )
    parser.add_argument(
        "--alg",
        choices=list(SUPPORTED_KEY_ALGORITHMS) + ["all"],
        default="ECDH-ES+A256KW",
        help="JWE key management algorithm (default: ECDH-ES+A256KW)",
    )
    parser.add_argument(
        "--enc",
        choices=list(SUPPORTED_ENC_ALGORITHMS),
        default="A256GCM",
        help="JWE content encryption algorithm (default: A256GCM)",
    )
    parser.add_argument(
        "--curve",
        choices=list(SUPPORTED_ECDH_CURVES),
        default="P-256",
        help="Curve for ECDH-ES* algorithms (default: P-256)",
    )
    parser.add_argument("--subject", default="alice", help="Registered 'sub' claim")
    parser.add_argument("--issuer", default="crypto101-demo", help="Registered 'iss' claim")
    parser.add_argument(
        "--expires-in",
        type=int,
        default=DEFAULT_EXPIRES_IN_SECONDS,
        help=f"Token lifetime in seconds (default: {DEFAULT_EXPIRES_IN_SECONDS})",
    )
    parser.add_argument(
        "--nested",
        action="store_true",
        help="Demonstrate RFC 7519 Section 5.2 Nested JWT (JWS ES256 inside JWE)",
    )
    parser.add_argument("--quiet", action="store_true", help="Hide step-by-step trace")
    parser.add_argument("--self-test", action="store_true", help="Run RFC vectors and full matrix tests")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return

    print("JWE (RFC 7516): Header . EncryptedKey . IV . Ciphertext . AuthTag")
    print("Teaching demo: verbose output exposes secrets and plaintext; do not use in production.")

    issued_at = int(time.time())
    claims = {
        "iss": args.issuer,
        "sub": args.subject,
        "iat": issued_at,
        "nbf": issued_at,
        "exp": issued_at + args.expires_in,
        "jti": secrets.token_hex(DEFAULT_JTI_BYTES),
        "confidential": "top-secret-demo-claim",
    }

    if args.nested:
        alg = "ECDH-ES+A256KW" if args.alg == "all" else args.alg
        jws_sign_key, jws_verify_key = generate_jws_keypair("ES256")
        jwe_enc_key, jwe_dec_key = generate_jwe_keypair(alg, args.enc, curve_name=args.curve)
        token = create_nested_jwt(
            claims,
            jws_sign_key,
            jwe_enc_key,
            sign_algorithm="ES256",
            key_algorithm=alg,
            encryption=args.enc,
            verbose=not args.quiet,
        )
        _, _, verified_claims = decrypt_nested_jwt(
            token,
            jwe_dec_key,
            jws_verify_key,
            key_algorithms=(alg,),
            encryptions=(args.enc,),
            sign_algorithms=("ES256",),
            current_time=issued_at,
            expected_issuer=args.issuer,
            expected_subject=args.subject,
            verbose=not args.quiet,
        )
        check_equal(verified_claims, claims, "Nested JWT round-trip")
        print(f"Nested JWT (JWS ES256 inside JWE {alg}/{args.enc}): verified sub={verified_claims['sub']!r}")
        return

    algorithms = list(SUPPORTED_KEY_ALGORITHMS) if args.alg == "all" else [args.alg]
    for algorithm in algorithms:
        enc_key, dec_key = generate_jwe_keypair(algorithm, args.enc, curve_name=args.curve)
        token = create_jwe_jwt(
            claims,
            enc_key,
            algorithm=algorithm,
            encryption=args.enc,
            verbose=not args.quiet,
        )
        _, decrypted_claims = decrypt_jwe_jwt(
            token,
            dec_key,
            algorithms=(algorithm,),
            encryptions=(args.enc,),
            current_time=issued_at,
            expected_issuer=args.issuer,
            expected_subject=args.subject,
            expected_type="JWT",
            verbose=not args.quiet,
        )
        check_equal(decrypted_claims, claims, f"{algorithm}/{args.enc} round-trip")
        oracle_plain = reference_decrypt_jwe(token, dec_key)
        suffix = ""
        if oracle_plain is not None:
            check_equal(json.loads(oracle_plain.decode("utf-8")), claims, f"{algorithm}/{args.enc} oracle")
            suffix = " (matches independent cryptography oracle)"
        print(f"JWE {algorithm}/{args.enc}: decrypted sub={decrypted_claims['sub']!r}{suffix}")


if __name__ == "__main__":
    main()
