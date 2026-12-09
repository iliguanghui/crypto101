"""Ed25519 and Ed448 teaching implementation, using standard Python only.

Run: python3 ed25519_ed448_demo.py
Reference: https://www.rfc-editor.org/rfc/rfc8032.html
Supports pure Ed25519 and Ed448 (with optional context), not ctx/ph variants
of Ed25519 or Ed448ph. hashlib supplies SHA-512 and SHAKE256, not signatures.

These use Edwards curves: a*x^2 + y^2 = 1 + d*x^2*y^2 modulo p.
They are NOT ECDSA or the X25519/X448 key-agreement functions. Private seeds,
public keys and signatures occupy 32/32/64 bytes or 57/57/114 bytes respectively.
In particular, Ed448 keys use 57 bytes, unlike X448's 56-byte keys.

Verification here uses a strict policy: canonical encodings, a nonidentity
prime-subgroup public key, a prime-subgroup R, and S*B = R + challenge*A.
This rejects some torsion-containing inputs accepted by RFC cofactored checks;
it accepts signatures made by the RFC signing procedure with ordinary keys.

Educational only: affine arithmetic, inverses and branches are not constant-time.
Verbose output exposes signing secrets. Authenticate public keys separately.
"""

from hashlib import sha512, shake_256
from secrets import token_bytes
from typing import Tuple

Point = Tuple[int, int]
# p, a, d, subgroup order, base point, encoded byte count.
Curve = Tuple[int, int, int, int, Point, int]
IDENTITY: Point = (0, 1)
ED25519_PRIME = (1 << 255) - 19
ED25519: Curve = (
    ED25519_PRIME, -1, -121665 * pow(121666, -1, ED25519_PRIME) % ED25519_PRIME,
    (1 << 252) + 0x14def9dea2f79cd65812631a5cf5d3ed,
    (15112221349535400772501151409588531511454012693041857206046113283949847762202,
     46316835694926478169428394003475163141307993866256225615783033603165251855960), 32,
)
ED448: Curve = (
    (1 << 448) - (1 << 224) - 1, 1, -39081,
    (1 << 446) - 0x8335dc163bb124b65129c96fde933d8d723a70aadc873d6d54a7bb0d,
    (224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710,
     298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660),
    57,
)


def get_curve(algorithm: str) -> Curve:
    if algorithm == "ed25519":
        return ED25519
    if algorithm == "ed448":
        return ED448
    raise ValueError("Algorithm must be 'ed25519' or 'ed448'")


def require_bytes(value: bytes, name: str) -> None:
    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes")


def point_add(first: Point, second: Point, curve: Curve) -> Point:
    """Add valid Edwards points, including identity, inverses and doubling.

    These complete formulas work on both supported curves. Division means
    multiplication by a modular inverse, not ordinary floating-point division.
    Internal callers supply valid points; decode_point checks external inputs.
    """
    prime, coefficient_a, coefficient_d, _, _, _ = curve
    first_x, first_y = first
    second_x, second_y = second
    product = coefficient_d * first_x * second_x * first_y * second_y % prime
    result_x = (first_x * second_y + first_y * second_x) * pow(1 + product, -1, prime) % prime
    result_y = (first_y * second_y - coefficient_a * first_x * second_x) * pow(1 - product, -1, prime) % prime
    return result_x, result_y


def scalar_multiply(scalar: int, point: Point, curve: Curve) -> Point:
    """Simple double-and-add; do not reduce scalar, since we also test L*P."""
    if type(scalar) is not int or scalar < 0:
        raise ValueError("Scalar must be a nonnegative integer")
    result = IDENTITY
    for bit in bin(scalar)[2:]:
        result = point_add(result, result, curve)
        if bit == "1":
            result = point_add(result, point, curve)
    return result


def encode_point(point: Point, curve: Curve) -> bytes:
    """Encode y little-endian, with x's parity in the highest encoding bit."""
    horizontal, vertical = point
    size = curve[5]
    return (vertical | ((horizontal & 1) << (8 * size - 1))).to_bytes(size, "little")


def decode_point(encoded: bytes, curve: Curve) -> Point:
    """Recover x from y; reject noncanonical encodings and non-curve values."""
    require_bytes(encoded, "Encoded point")
    prime, coefficient_a, coefficient_d, _, _, size = curve
    if len(encoded) != size:
        raise ValueError("Incorrect point length")
    integer = int.from_bytes(encoded, "little")
    parity = integer >> (8 * size - 1)
    vertical = integer & ((1 << (8 * size - 1)) - 1)
    # This also rejects Ed448's seven unused y bits when any is set.
    if vertical >= prime:
        raise ValueError("Noncanonical y-coordinate")
    square_y = vertical * vertical % prime
    denominator = (coefficient_a - coefficient_d * square_y) % prime
    if denominator == 0:
        raise ValueError("Cannot recover x-coordinate")
    square_x = (1 - square_y) * pow(denominator, -1, prime) % prime
    if prime % 4 == 3:  # Ed448: square root for primes congruent to 3 mod 4.
        horizontal = pow(square_x, (prime + 1) // 4, prime)
    else:  # Ed25519: p = 5 mod 8; a candidate may need multiplication by sqrt(-1).
        horizontal = pow(square_x, (prime + 3) // 8, prime)
        if horizontal * horizontal % prime != square_x:
            horizontal = horizontal * pow(2, (prime - 1) // 4, prime) % prime
    if horizontal * horizontal % prime != square_x:
        raise ValueError("Point is not on the curve")
    if horizontal == 0 and parity:
        raise ValueError("Zero x cannot have odd parity")
    if horizontal & 1 != parity:
        horizontal = prime - horizontal
    return horizontal, vertical


def hash_bytes(data: bytes, curve: Curve) -> bytes:
    return sha512(data).digest() if curve == ED25519 else shake_256(data).digest(114)


def domain_prefix(context: bytes, curve: Curve) -> bytes:
    require_bytes(context, "Context")
    if len(context) > 255:
        raise ValueError("Context must contain at most 255 bytes")
    if curve == ED25519:
        if context:
            raise ValueError("Pure Ed25519 does not support a context")
        return b""
    if curve == ED448:
        # Ed448 always uses dom4, even with an empty context. Flag 0 means no prehash.
        return b"SigEd448" + bytes((0, len(context))) + context
    raise ValueError("Algorithm must be 'ed25519' or 'ed448'")


def expand_seed(private_seed: bytes, curve: Curve) -> Tuple[int, bytes]:
    """Hash the seed, prune the first half into a scalar, keep the nonce prefix."""
    require_bytes(private_seed, "Private seed")
    size = curve[5]
    if len(private_seed) != size:
        raise ValueError(f"Private seed must contain {size} bytes")
    expanded = hash_bytes(private_seed, curve)
    assert len(expanded) == 2 * size
    scalar_bytes = bytearray(expanded[:size])
    if curve == ED25519:
        scalar_bytes[0] &= 0b11111000
        scalar_bytes[-1] = scalar_bytes[-1] & 0b00111111 | 0b01000000
    else:
        scalar_bytes[0] &= 0b11111100
        scalar_bytes[-1] = 0
        scalar_bytes[-2] |= 0b10000000
    return int.from_bytes(scalar_bytes, "little"), expanded[size:]


def public_key_from_seed(private_seed: bytes, algorithm: str = "ed25519") -> bytes:
    curve = get_curve(algorithm)
    private_scalar, _ = expand_seed(private_seed, curve)
    return encode_point(scalar_multiply(private_scalar, curve[4], curve), curve)


def generate_key(algorithm: str = "ed25519") -> Tuple[bytes, bytes]:
    """Return a fresh random private seed and its encoded public key."""
    private_seed = token_bytes(get_curve(algorithm)[5])
    return private_seed, public_key_from_seed(private_seed, algorithm)


def sign(message: bytes, private_seed: bytes, algorithm: str = "ed25519",
         context: bytes = b"", verbose: bool = False) -> bytes:
    """Deterministically compute R=r*B and S=(r + challenge*secret) mod L."""
    require_bytes(message, "Message")
    curve = get_curve(algorithm)
    domain = domain_prefix(context, curve)
    _, _, _, order, base, size = curve
    private_scalar, nonce_prefix = expand_seed(private_seed, curve)
    public_key = encode_point(scalar_multiply(private_scalar, base, curve), curve)
    # Unlike ECDSA, EdDSA needs no per-signature random number or scalar inverse.
    nonce = int.from_bytes(hash_bytes(domain + nonce_prefix + message, curve), "little") % order
    encoded_nonce = encode_point(scalar_multiply(nonce, base, curve), curve)
    challenge = int.from_bytes(hash_bytes(domain + encoded_nonce + public_key + message, curve), "little") % order
    response = (nonce + challenge * private_scalar) % order
    if verbose:
        print(f"Private scalar: {private_scalar:x}\nNonce prefix: {nonce_prefix.hex()}")
        print(f"Nonce r: {nonce:x}\nEncoded R: {encoded_nonce.hex()}")
        print(f"Challenge: {challenge:x}\nResponse S: {response:x}")
    return encoded_nonce + response.to_bytes(size, "little")


def verify(message: bytes, signature: bytes, public_key: bytes,
           algorithm: str = "ed25519", context: bytes = b"",
           verbose: bool = False) -> bool:
    """Return False for malformed/invalid signatures or public keys.

    Bad message/context types or unsupported algorithm names raise exceptions.
    Enforce S<L: reducing an out-of-range S would admit altered signatures.
    """
    require_bytes(message, "Message")
    curve = get_curve(algorithm)
    domain = domain_prefix(context, curve)
    _, _, _, order, base, size = curve
    if not isinstance(signature, bytes) or len(signature) != 2 * size:
        return False
    if not isinstance(public_key, bytes) or len(public_key) != size:
        return False
    response = int.from_bytes(signature[size:], "little")
    if response >= order:
        return False
    try:
        public_point = decode_point(public_key, curve)
        nonce_point = decode_point(signature[:size], curve)
    except ValueError:
        return False
    # Strict subgroup policy; do not accept identity public keys (trivial forgery).
    if public_point == IDENTITY or scalar_multiply(order, public_point, curve) != IDENTITY:
        return False
    if scalar_multiply(order, nonce_point, curve) != IDENTITY:
        return False
    challenge = int.from_bytes(hash_bytes(domain + signature[:size] + public_key + message, curve), "little") % order
    left = scalar_multiply(response, base, curve)
    right = point_add(nonce_point, scalar_multiply(challenge, public_point, curve), curve)
    if verbose:
        print(f"S*B: {encode_point(left, curve).hex()}")
        print(f"R + challenge*A: {encode_point(right, curve).hex()}")
    return left == right


def main() -> None:
    for algorithm in ("ed25519", "ed448"):
        print(f"=== {algorithm} ===")
        private_seed, public_key = generate_key(algorithm)
        message = b"Learning Edwards-curve signatures"
        print(f"Private seed: {private_seed.hex()}\nPublic key: {public_key.hex()}")
        signature = sign(message, private_seed, algorithm, verbose=True)
        print(f"Signature: {signature.hex()}")
        print("Verified:", verify(message, signature, public_key, algorithm, verbose=True))


if __name__ == "__main__":
    main()
