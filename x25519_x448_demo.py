"""X25519 and X448 ECDH, using only standard Python (RFC 7748).

Run: python3 x25519_x448_demo.py
References:
https://www.rfc-editor.org/rfc/rfc7748.html
https://en.wikipedia.org/wiki/Elliptic-curve_Diffie%E2%80%93Hellman

A public key is only a Montgomery u-coordinate, not an (x, y) pair.
Private inputs, public keys and shared secrets are little-endian byte strings:
32 bytes for X25519, 56 for X448. Scalars are clamped internally on every call.
The ladder computes scalar multiplication with projective coordinates u=X/Z.

Educational only: Python arithmetic and conditional swaps are not constant-time.
Verbose output exposes secrets. ECDH does not authenticate peers or encrypt data;
a real protocol authenticates the exchange and uses a KDF binding the shared
secret, both public keys and protocol context. This demo returns the raw secret.
"""

from hmac import compare_digest
from secrets import token_bytes
from typing import Tuple

X25519_BYTES = 32
X448_BYTES = 56
X25519_PRIME = (1 << 255) - 19
X448_PRIME = (1 << 448) - (1 << 224) - 1
X25519_BASE = (9).to_bytes(X25519_BYTES, "little")
X448_BASE = (5).to_bytes(X448_BYTES, "little")


def validate_bytes(value: bytes, length: int, name: str) -> None:
    """Require an exact-width byte string; do not silently pad or truncate."""
    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes")
    if len(value) != length:
        raise ValueError(f"{name} must contain {length} bytes")


def montgomery_ladder(scalar: int, coordinate: int, field_prime: int,
                      bit_count: int, doubling_constant: int,
                      verbose: bool = False) -> int:
    """RFC 7748 section 5 ladder; inputs here have already been decoded.

    Two projective points track adjacent multiples of the input point. Each
    bit selects which point to double; differential addition computes their
    sum using their known difference (the original point). No v-coordinate
    is needed. A final field inverse converts X/Z to a normal u-coordinate.
    """
    first_x, first_z = 1, 0  # Projective infinity: the initial zero multiple.
    second_x, second_z = coordinate, 1
    previous_bit = 0
    for bit_index in range(bit_count - 1, -1, -1):
        scalar_bit = (scalar >> bit_index) & 1
        # Swaps select the ladder branch. Written plainly for teaching only.
        if previous_bit ^ scalar_bit:
            first_x, second_x = second_x, first_x
            first_z, second_z = second_z, first_z
        previous_bit = scalar_bit
        coordinate_sum = (first_x + first_z) % field_prime
        sum_squared = (coordinate_sum ** 2) % field_prime
        coordinate_difference = (first_x - first_z) % field_prime
        difference_squared = (coordinate_difference ** 2) % field_prime
        square_difference = (sum_squared - difference_squared) % field_prime
        cross_first = (second_x - second_z) * coordinate_sum % field_prime
        cross_second = (second_x + second_z) * coordinate_difference % field_prime
        second_x = ((cross_first + cross_second) ** 2) % field_prime
        second_z = coordinate * (cross_first - cross_second) ** 2 % field_prime
        first_x = sum_squared * difference_squared % field_prime
        first_z = square_difference * (sum_squared + doubling_constant * square_difference) % field_prime
        if verbose and bit_index in (bit_count - 1, bit_count - 2, 1, 0):
            print(f"  Bit {bit_index}, scalar bit {scalar_bit}: X={first_x:x}, Z={first_z:x}")
    if previous_bit:
        first_x, second_x = second_x, first_x
        first_z, second_z = second_z, first_z
    # Fermat's theorem gives Z^-1 = Z^(p-2) for nonzero Z. If Z=0,
    # pow returns 0, yielding the all-zero result required by the primitive.
    result = first_x * pow(first_z, field_prime - 2, field_prime) % field_prime
    if verbose:
        print(f"  Result u-coordinate: {result:x}")
    return result


def x25519(private_key: bytes, public_key: bytes, verbose: bool = False) -> bytes:
    """Raw X25519(k, u), including RFC acceptance of noncanonical u values."""
    validate_bytes(private_key, X25519_BYTES, "Private key")
    validate_bytes(public_key, X25519_BYTES, "Public key")
    # Clear low 3 bits (multiple of cofactor 8), clear bit 255, set bit 254.
    scalar = (int.from_bytes(private_key, "little") & ((1 << 255) - 8)) | (1 << 254)
    # Only X25519 ignores the top input-coordinate bit. Reduce modulo p too.
    coordinate = (int.from_bytes(public_key, "little") & ((1 << 255) - 1)) % X25519_PRIME
    if verbose:
        print(f"X25519 clamped scalar: {scalar:x}\n  Decoded u: {coordinate:x}")
    result = montgomery_ladder(scalar, coordinate, X25519_PRIME, 255, 121665, verbose)
    return result.to_bytes(X25519_BYTES, "little")


def x448(private_key: bytes, public_key: bytes, verbose: bool = False) -> bytes:
    """Raw X448(k, u); all 448 coordinate bits are significant."""
    validate_bytes(private_key, X448_BYTES, "Private key")
    validate_bytes(public_key, X448_BYTES, "Public key")
    # Clear low 2 bits (multiple of cofactor 4), set bit 447.
    scalar = (int.from_bytes(private_key, "little") & ~3) | (1 << 447)
    coordinate = int.from_bytes(public_key, "little") % X448_PRIME
    if verbose:
        print(f"X448 clamped scalar: {scalar:x}\n  Decoded u: {coordinate:x}")
    # For this ladder formula the constant is (A-2)/4, not (A+2)/4.
    result = montgomery_ladder(scalar, coordinate, X448_PRIME, 448, 39081, verbose)
    return result.to_bytes(X448_BYTES, "little")


def generate_key(algorithm: str = "x25519") -> Tuple[bytes, bytes]:
    """Generate fresh private bytes and their corresponding public u-coordinate."""
    if algorithm == "x25519":
        private_key = token_bytes(X25519_BYTES)
        return private_key, x25519(private_key, X25519_BASE)
    if algorithm == "x448":
        private_key = token_bytes(X448_BYTES)
        return private_key, x448(private_key, X448_BASE)
    raise ValueError("Algorithm must be 'x25519' or 'x448'")


def ecdh(private_key: bytes, peer_public_key: bytes, algorithm: str = "x25519",
         verbose: bool = False) -> bytes:
    """Agree on a raw secret, rejecting small-order inputs giving all zeros."""
    if algorithm == "x25519":
        shared_secret = x25519(private_key, peer_public_key, verbose)
    elif algorithm == "x448":
        shared_secret = x448(private_key, peer_public_key, verbose)
    else:
        raise ValueError("Algorithm must be 'x25519' or 'x448'")
    # Such a result has lost the private key's contribution to the exchange.
    if compare_digest(shared_secret, bytes(len(shared_secret))):
        raise ValueError("Peer public key produces an all-zero shared secret")
    if verbose:
        print(f"  Shared secret (little-endian bytes): {shared_secret.hex()}")
    return shared_secret


def main() -> None:
    for algorithm in ("x25519", "x448"):
        print(f"=== {algorithm.upper()} fresh key exchange ===")
        alice_private, alice_public = generate_key(algorithm)
        bob_private, bob_public = generate_key(algorithm)
        print(f"Alice private: {alice_private.hex()}\nAlice public:  {alice_public.hex()}")
        print(f"Bob private:   {bob_private.hex()}\nBob public:    {bob_public.hex()}")
        alice_secret = ecdh(alice_private, bob_public, algorithm, verbose=True)
        bob_secret = ecdh(bob_private, alice_public, algorithm)
        print(f"Bob secret:    {bob_secret.hex()}")
        print(f"Secrets match: {compare_digest(alice_secret, bob_secret)}\n")


if __name__ == "__main__":
    main()
