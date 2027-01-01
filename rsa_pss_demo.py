"""Educational RSASSA-PSS: SHA-256/384/512, matching MGF1, and hash-length salt.
RFC 8017 sections 8.1, 9.1, and B.2.1: https://www.rfc-editor.org/rfc/rfc8017.html
Run: python3 rsa_pss_demo.py

Uses this repository's pure-Python SHA-2 family, RSA key generator, and MGF1.
Python's private exponentiation is not constant-time.
"""
from hmac import compare_digest
from secrets import token_bytes
from typing import Callable, Dict, Tuple

from hmac_demo import HASH_FUNCTIONS
from rsa_oaep_demo import PUBLIC_EXPONENT, generate_key, mgf1

# Each entry: (hash_function, digest_size_bytes, salt_length_bytes).
HASH_PROFILES: Dict[str, Tuple[Callable[[bytes], bytes], int, int]] = {
    name: (HASH_FUNCTIONS[name][0], HASH_FUNCTIONS[name][2], HASH_FUNCTIONS[name][2])
    for name in ("sha256", "sha384", "sha512")
}
HASH_BYTES = HASH_PROFILES["sha256"][1]
SALT_BYTES = HASH_PROFILES["sha256"][2]
TRAILER = b"\xbc"


def get_hash_profile(hash_algorithm: str) -> Tuple[Callable[[bytes], bytes], int, int]:
    """Return (hash_function, hash_bytes, salt_bytes) for hash_algorithm."""
    if hash_algorithm not in HASH_PROFILES:
        raise ValueError(f"Unsupported RSASSA-PSS hash algorithm: {hash_algorithm}")
    return HASH_PROFILES[hash_algorithm]


def validate_key(modulus: int, exponent: int) -> None:
    """Check component ranges, not full RSA key validity or PSS encoding size."""
    # Full validation needs the prime factors; encoding size is checked below
    # using PSS's modBits - 1 rule rather than OAEP's modulus-byte rule.
    if type(modulus) is not int or type(exponent) is not int:
        raise TypeError("RSA modulus and exponent must be integers")
    if modulus <= 1 or modulus % 2 == 0:
        raise ValueError("RSA modulus must be odd and greater than one")
    if not 1 < exponent < modulus or exponent % 2 == 0:
        raise ValueError("RSA exponent must be odd and satisfy 1 < exponent < modulus")


def apply_mask(data: bytes, source: bytes, hash_algorithm: str = "sha256") -> bytearray:
    mask = mgf1(source, len(data), hash_algorithm=hash_algorithm)
    return bytearray(data_byte ^ mask_byte for data_byte, mask_byte in zip(data, mask))


def pss_hash(message: bytes, salt: bytes, hash_algorithm: str = "sha256") -> bytes:
    # The eight zero bytes are part of the RFC format, even for an empty message.
    hash_function, _, _ = get_hash_profile(hash_algorithm)
    return hash_function(bytes(8) + hash_function(message) + salt)


def rsa_pss_sign(message: bytes, modulus: int, private_exponent: int,
                 verbose: bool = False, hash_algorithm: str = "sha256") -> bytes:
    """Encode the message with a fresh salt, then apply the private exponent."""
    validate_key(modulus, private_exponent)
    _, hash_bytes, salt_bytes = get_hash_profile(hash_algorithm)
    # Use one fewer bit than the modulus so the encoded integer is always < n.
    encoded_bits = modulus.bit_length() - 1
    width = (encoded_bits + 7) // 8
    padding_length = width - hash_bytes - salt_bytes - 2
    if padding_length < 0:
        raise ValueError(
            f"Modulus too short for {hash_algorithm.upper()} and a {salt_bytes}-byte salt"
        )
    salt = token_bytes(salt_bytes)
    digest = pss_hash(message, salt, hash_algorithm=hash_algorithm)
    data = bytes(padding_length) + b"\x01" + salt
    masked = apply_mask(data, digest, hash_algorithm=hash_algorithm)
    masked[0] &= 0xff >> (8 * width - encoded_bits)
    encoded = bytes(masked) + digest + TRAILER
    if verbose:
        print("Salt:", salt.hex())
        print("PSS hash:", digest.hex())
        print("Encoded message (masked data || hash || bc):", encoded.hex())
    signature = pow(int.from_bytes(encoded, "big"), private_exponent, modulus)
    return signature.to_bytes((modulus.bit_length() + 7) // 8, "big")


def rsa_pss_verify(message: bytes, signature: bytes, modulus: int,
                   public_exponent: int, hash_algorithm: str = "sha256") -> bool:
    """Recover the encoding with the public key and check it against the message."""
    validate_key(modulus, public_exponent)
    _, hash_bytes, salt_bytes = get_hash_profile(hash_algorithm)
    encoded_bits = modulus.bit_length() - 1
    width = (encoded_bits + 7) // 8
    padding_length = width - hash_bytes - salt_bytes - 2
    if padding_length < 0 or len(signature) != (modulus.bit_length() + 7) // 8:
        return False
    value = int.from_bytes(signature, "big")
    if value >= modulus:
        return False
    recovered = pow(value, public_exponent, modulus)
    # This also rejects any nonzero unused high bits before unmasking.
    if recovered.bit_length() > encoded_bits:
        return False
    encoded = recovered.to_bytes(width, "big")
    if encoded[-1:] != TRAILER:
        return False
    digest = encoded[-hash_bytes - 1:-1]
    data = apply_mask(encoded[:-hash_bytes - 1], digest, hash_algorithm=hash_algorithm)
    # Signing discarded the high mask bits; discard them again after XOR.
    data[0] &= 0xff >> (8 * width - encoded_bits)
    if not compare_digest(data[:padding_length + 1], bytes(padding_length) + b"\x01"):
        return False
    salt = bytes(data[-salt_bytes:]) if salt_bytes else b""
    return compare_digest(pss_hash(message, salt, hash_algorithm=hash_algorithm), digest)


def main() -> None:
    modulus, private_exponent = generate_key()
    message = b"Hello, RSA-PSS!"
    signature = rsa_pss_sign(message, modulus, private_exponent, verbose=True)
    print("Signature:", signature.hex())
    print("Original message verifies:", rsa_pss_verify(message, signature, modulus, PUBLIC_EXPONENT))
    print("Changed message verifies:", rsa_pss_verify(message + b"!", signature, modulus, PUBLIC_EXPONENT))


if __name__ == "__main__":
    main()
