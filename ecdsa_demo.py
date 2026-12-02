"""ECDSA with P-384 and SHA-384, using only the Python standard library.

Run: python3 ecdsa_demo.py
References:
    https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm
    https://www.rfc-editor.org/rfc/rfc6979.html (deterministic nonce generation)
    https://www.rfc-editor.org/rfc/rfc5903.html (P-384 domain parameters)

Reuse DSA's hash conversion and RFC 6979 generator, and ECDH's point arithmetic
and key validation. Signatures are (r, s) integer tuples, not DER encodings.
Curve parameters are fixed; fresh PRIVATE keys are generated on each run.
Educational only: Python arithmetic is not constant-time, and verbose output
reveals the signing nonce (enough to recover the private key). Authenticate the
public key separately. ECDSA signs data; it does not encrypt it.
"""

from hashlib import sha384
from typing import Tuple

from dsa_demo import bits_to_int, nonce_candidates
from ecdh_demo import (Curve, Point, generate_key as generate_curve_key, point_add,
                       scalar_multiply, validate_private_key, validate_public_key)

# RFC 5903 section 3.2: y^2 = x^3 - 3x + b modulo p, cofactor h=1.
P384: Curve = (
    (1 << 384) - (1 << 128) - (1 << 96) + (1 << 32) - 1,
    -3,
    0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef,
    (0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
     0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f),
    0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973,
)
SUBGROUP_ORDER = P384[4]  # Scalar arithmetic uses n; point coordinates use p.


def generate_key() -> Tuple[int, Point]:
    """Return a random private scalar d and the public point Q=dG on P-384."""
    return generate_curve_key(P384)


def ecdsa_sign(message: bytes, private_key: int, verbose: bool = False) -> Tuple[int, int]:
    """Hash, derive k, compute R=kG, then compute the signature (r, s)."""
    if not isinstance(message, bytes):
        raise TypeError("Message must be bytes")
    validate_private_key(private_key, P384)
    message_hash = sha384(message).digest()
    hash_integer = bits_to_int(message_hash, SUBGROUP_ORDER)
    for nonce in nonce_candidates(private_key, message_hash, SUBGROUP_ORDER, "sha384"):
        nonce_point = scalar_multiply(nonce, P384[3], P384)
        if nonce_point is None:
            continue
        # DSA uses (g**k mod p) mod q; ECDSA uses the x coordinate of kG mod n.
        first_component = nonce_point[0] % SUBGROUP_ORDER
        inverse_nonce = pow(nonce, -1, SUBGROUP_ORDER)
        second_component = (inverse_nonce * (hash_integer + private_key * first_component)) % SUBGROUP_ORDER
        if first_component == 0 or second_component == 0:
            continue  # Resume the RFC generator, including its rejection update.
        if verbose:
            print("SHA-384:", message_hash.hex())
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
                 verbose: bool = False) -> bool:
    """Raise for bad API inputs/keys; return False for invalid signatures."""
    if not isinstance(message, bytes):
        raise TypeError("Message must be bytes")
    validate_public_key(public_key, P384)
    if not isinstance(signature, tuple) or len(signature) != 2:
        return False
    if any(type(value) is not int or not 1 <= value < SUBGROUP_ORDER for value in signature):
        return False
    first_component, second_component = signature
    hash_integer = bits_to_int(sha384(message).digest(), SUBGROUP_ORDER)
    inverse_signature = pow(second_component, -1, SUBGROUP_ORDER)
    message_scalar = hash_integer * inverse_signature % SUBGROUP_ORDER
    public_scalar = first_component * inverse_signature % SUBGROUP_ORDER
    recovered_point = point_add(scalar_multiply(message_scalar, P384[3], P384),
                                scalar_multiply(public_scalar, public_key, P384), P384)
    # For a valid signature: u1*G + u2*Q = ((z+r*d)/s)*G = kG.
    # Invalid signatures can produce infinity, which has no x coordinate.
    if recovered_point is None:
        return False
    recovered = recovered_point[0] % SUBGROUP_ORDER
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
