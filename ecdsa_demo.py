"""ECDSA with NIST P-256/SHA-256, P-384/SHA-384, and P-521/SHA-512.

Run: python3 ecdsa_demo.py
References:
    https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm
    https://www.rfc-editor.org/rfc/rfc6979.html (deterministic nonce generation)
    https://www.rfc-editor.org/rfc/rfc5903.html (P-256, P-384, P-521 domain parameters)

Reuse DSA's hash conversion and RFC 6979 generator, ECDH's point arithmetic
and key validation, and this repository's pure-Python SHA-2 implementations.
Signatures are (r, s) integer tuples, not DER encodings.
Curve parameters are fixed; fresh PRIVATE keys are generated on each run.
Educational only: Python arithmetic is not constant-time, and verbose output
reveals the signing nonce (enough to recover the private key). Authenticate the
public key separately. ECDSA signs data; it does not encrypt it.
"""

from typing import Callable, Dict, Tuple

from dsa_demo import bits_to_int, nonce_candidates
from ecdh_demo import (Curve, Point, generate_key as generate_curve_key, point_add,
                       scalar_multiply, validate_private_key, validate_public_key)
from sha256_demo import sha256
from sha512_demo import sha384, sha512

# RFC 5903 section 3.1: P-256 (secp256r1), y^2 = x^3 - 3x + b modulo p, cofactor h=1.
P256: Curve = (
    (1 << 256) - (1 << 224) + (1 << 192) + (1 << 96) - 1,
    -3,
    0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
    (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5),
    0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
)

# RFC 5903 section 3.2: P-384 (secp384r1), y^2 = x^3 - 3x + b modulo p, cofactor h=1.
P384: Curve = (
    (1 << 384) - (1 << 128) - (1 << 96) + (1 << 32) - 1,
    -3,
    0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef,
    (0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
     0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f),
    0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973,
)

# RFC 5903 section 3.3: P-521 (secp521r1), y^2 = x^3 - 3x + b modulo p, cofactor h=1.
P521: Curve = (
    (1 << 521) - 1,
    -3,
    0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00,
    (0x00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66,
     0x011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650),
    0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409,
)

# Each entry: (curve parameters, hash_name, hash_function, coordinate_byte_width).
CURVE_PROFILES: Dict[str, Tuple[Curve, str, Callable[[bytes], bytes], int]] = {
    "p256": (P256, "sha256", sha256, (P256[0].bit_length() + 7) // 8),
    "p384": (P384, "sha384", sha384, (P384[0].bit_length() + 7) // 8),
    "p521": (P521, "sha512", sha512, (P521[0].bit_length() + 7) // 8),
}
SUBGROUP_ORDER = P384[4]  # Default P-384 subgroup order; scalar arithmetic uses n.


def get_curve_profile(curve_name: str) -> Tuple[Curve, str, Callable[[bytes], bytes], int]:
    """Return (curve, hash_name, hash_function, coordinate_bytes) for curve_name."""
    if curve_name not in CURVE_PROFILES:
        raise ValueError(f"Unsupported ECDSA curve: {curve_name}")
    return CURVE_PROFILES[curve_name]


def generate_key(curve_name: str = "p384") -> Tuple[int, Point]:
    """Return a random private scalar d and the public point Q=dG on the selected curve."""
    curve, _, _, _ = get_curve_profile(curve_name)
    return generate_curve_key(curve)


def ecdsa_sign(message: bytes, private_key: int, verbose: bool = False,
               curve_name: str = "p384") -> Tuple[int, int]:
    """Hash, derive k, compute R=kG, then compute the signature (r, s)."""
    if not isinstance(message, bytes):
        raise TypeError("Message must be bytes")
    curve, hash_name, hash_function, _ = get_curve_profile(curve_name)
    subgroup_order = curve[4]
    validate_private_key(private_key, curve)
    message_hash = hash_function(message)
    hash_integer = bits_to_int(message_hash, subgroup_order)
    for nonce in nonce_candidates(private_key, message_hash, subgroup_order, hash_name):
        nonce_point = scalar_multiply(nonce, curve[3], curve)
        if nonce_point is None:
            continue
        # DSA uses (g**k mod p) mod q; ECDSA uses the x coordinate of kG mod n.
        first_component = nonce_point[0] % subgroup_order
        inverse_nonce = pow(nonce, -1, subgroup_order)
        second_component = (inverse_nonce * (hash_integer + private_key * first_component)) % subgroup_order
        if first_component == 0 or second_component == 0:
            continue  # Resume the RFC generator, including its rejection update.
        if verbose:
            print(f"{hash_name.upper()}:", message_hash.hex())
            print("Hash integer z:", hex(hash_integer))
            print("Secret nonce k (teaching only):", hex(nonce))
            print("R = kG:", nonce_point)
            print("k inverse modulo n:", hex(inverse_nonce))
            print("r = R.x mod n:", hex(first_component))
            print("s = k^-1 * (z + d*r) mod n:", hex(second_component))
        # No low-s normalization: retain the exact RFC 6979 signature.
        return first_component, second_component
    raise RuntimeError("Nonce generator unexpectedly exhausted")


def ecdsa_verify(message: bytes, signature: Tuple[int, int], public_key: Point,
                 verbose: bool = False, curve_name: str = "p384") -> bool:
    """Raise for bad API inputs/keys; return False for invalid signatures."""
    if not isinstance(message, bytes):
        raise TypeError("Message must be bytes")
    curve, _, hash_function, _ = get_curve_profile(curve_name)
    subgroup_order = curve[4]
    validate_public_key(public_key, curve)
    if not isinstance(signature, tuple) or len(signature) != 2:
        return False
    if any(type(value) is not int or not 1 <= value < subgroup_order for value in signature):
        return False
    first_component, second_component = signature
    hash_integer = bits_to_int(hash_function(message), subgroup_order)
    inverse_signature = pow(second_component, -1, subgroup_order)
    message_scalar = hash_integer * inverse_signature % subgroup_order
    public_scalar = first_component * inverse_signature % subgroup_order
    recovered_point = point_add(scalar_multiply(message_scalar, curve[3], curve),
                                scalar_multiply(public_scalar, public_key, curve), curve)
    # For a valid signature: u1*G + u2*Q = ((z+r*d)/s)*G = kG.
    # Invalid signatures can produce infinity, which has no x coordinate.
    if recovered_point is None:
        return False
    recovered = recovered_point[0] % subgroup_order
    if verbose:
        print("w = s^-1 mod n:", hex(inverse_signature))
        print("u1 = z*w mod n:", hex(message_scalar))
        print("u2 = r*w mod n:", hex(public_scalar))
        print("Recovered point u1*G + u2*Q:", recovered_point)
        print("v = recovered.x mod n:", hex(recovered))
    return recovered == first_component


def main() -> None:
    private_key, public_key = generate_key()
    message = b"Hello, ECDSA!"
    print("P-384 / SHA-384 with RFC 6979")
    print("Private d (teaching only):", hex(private_key))
    print("Public Q:", public_key)
    signature = ecdsa_sign(message, private_key, verbose=True)
    print("Signature twice will generate the same signature? :", ecdsa_sign(message, private_key) == signature)
    print("Original verifies:", ecdsa_verify(message, signature, public_key, verbose=True))
    print("Changed message verifies:", ecdsa_verify(message + b"!", signature, public_key))


if __name__ == "__main__":
    main()
