"""Elliptic-curve Diffie-Hellman teaching demo, using only standard Python.

Run: python3 ecdh_demo.py
Reference: https://www.rfc-editor.org/rfc/rfc5903.html (P-256 and section 8.1)

First trace arithmetic on y^2 = x^3 + 2x + 2 modulo 17, then exchange fresh
P-256 public keys. A point is an (x, y) tuple; None represents infinity O.
Coordinates use arithmetic modulo p; private scalars lie in 1..n-1, where
n is the order of the base point G. These are DIFFERENT moduli.

Educational only: Python arithmetic and double-and-add are not constant-time.
The trace prints private values. ECDH agrees on a secret; it does not encrypt
or authenticate. Authenticate peer public keys to prevent man-in-the-middle
attacks, and feed the raw shared secret into a protocol-specified KDF before
using it as an encryption key. No network protocol or KDF is implemented here.
"""

from secrets import randbelow
from typing import Optional, Tuple, Union

Point = Optional[Tuple[int, int]]
Curve = Tuple[int, int, int, Tuple[int, int], int]  # p, a, b, G, n
TOY_CURVE: Curve = (17, 2, 2, (5, 1), 19)
P256: Curve = (
    0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff,
    -3,
    0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
    (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5),
    0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
)


def enumerate_points(prime: int, coefficient_a: int, coefficient_b: int) -> list[Union[tuple[int, int], None]]:
    """List points on y² = x³ + ax + b over an odd prime field."""
    # Map each square residue to every y that produces it.
    # For example, modulo 17: 1 -> [1, 16].
    square_roots: dict[int, list[int]] = {}
    for vertical in range(prime):
        square = vertical * vertical % prime
        square_roots.setdefault(square, []).append(vertical)
    points: list[Union[tuple[int, int], None]] = [None]  # Infinity.
    for horizontal in range(prime):
        right_side = (horizontal ** 3 + coefficient_a * horizontal + coefficient_b) % prime
        # No entry means no y satisfies the equation for this x.
        for vertical in square_roots.get(right_side, []):
            points.append((horizontal, vertical))
    return points


def is_on_curve(point: Point, curve: Curve) -> bool:
    """Check canonical coordinates and the equation; O is on every curve."""
    if point is None:
        return True
    if not isinstance(point, tuple) or len(point) != 2:
        return False
    field_prime, coefficient_a, coefficient_b, _, _ = curve
    horizontal, vertical = point
    return (type(horizontal) is int and type(vertical) is int
            and 0 <= horizontal < field_prime and 0 <= vertical < field_prime
            and (vertical * vertical - horizontal ** 3
                 - coefficient_a * horizontal - coefficient_b) % field_prime == 0)


def point_add(first: Point, second: Point, curve: Curve,
              verbose: bool = False) -> Point:
    """Add valid curve points, including identity, inverse and doubling cases."""
    if not is_on_curve(first, curve) or not is_on_curve(second, curve):
        raise ValueError("Point is not on the curve")
    if first is None:
        return second
    if second is None:
        return first
    field_prime, coefficient_a, _, _, _ = curve
    first_x, first_y = first
    second_x, second_y = second
    # A vertical line gives infinity. This also handles doubling when y=0,
    # where attempting to invert 2*y would fail.
    if first_x == second_x and (first_y + second_y) % field_prime == 0:
        if verbose:
            print("Inverse points (or vertical tangent) -> O")
        return None
    if first == second:
        numerator = 3 * first_x * first_x + coefficient_a
        denominator = 2 * first_y
    else:
        numerator = second_y - first_y
        denominator = second_x - first_x
    # Finite-field division means multiplication by a modular inverse.
    slope = numerator * pow(denominator, -1, field_prime) % field_prime
    result_x = (slope * slope - first_x - second_x) % field_prime
    result_y = (slope * (first_x - result_x) - first_y) % field_prime
    result = (result_x, result_y)
    if verbose:
        print(f"{first} + {second}: slope={slope}, result={result}")
    return result


def scalar_multiply(scalar: int, point: Point, curve: Curve,
                    verbose: bool = False) -> Point:
    """Compute scalar*point with left-to-right binary double-and-add."""
    if type(scalar) is not int:
        raise TypeError("Scalar must be an integer")
    if scalar < 0:
        raise ValueError("Scalar must be nonnegative")
    if not is_on_curve(point, curve):
        raise ValueError("Point is not on the curve")
    result = None
    # Do NOT reduce scalar modulo n here: n*Q must be an actual subgroup check.
    for bit in bin(scalar)[2:]:
        result = point_add(result, result, curve, verbose)
        if bit == "1":
            result = point_add(result, point, curve, verbose)
        if verbose:
            print(f"  After scalar bit {bit}: {result}")
    return result


def validate_private_key(private_key: int, curve: Curve) -> None:
    if type(private_key) is not int:
        raise TypeError("Private key must be an integer")
    if not 1 <= private_key < curve[4]:
        raise ValueError("Private key must satisfy 1 <= d < n")


def validate_public_key(public_key: Point, curve: Curve) -> None:
    """Reject infinity, invalid coordinates, and points outside the subgroup."""
    if public_key is None or not is_on_curve(public_key, curve):
        raise ValueError("Invalid public point")
    if scalar_multiply(curve[4], public_key, curve) is not None:
        raise ValueError("Public point is outside the base-point subgroup")


def generate_key(curve: Curve = P256) -> Tuple[int, Point]:
    """Return a fresh private scalar and public point Q=dG."""
    private_key = 1 + randbelow(curve[4] - 1)
    return private_key, scalar_multiply(private_key, curve[3], curve)


def ecdh(private_key: int, peer_public_key: Point, curve: Curve = P256,
         verbose: bool = False) -> bytes:
    """Return the shared point's x coordinate as fixed-width big-endian bytes.

    Curve parameters must be trusted; this module does not validate arbitrary
    curve domains. Use P256 or TOY_CURVE. Point validation is not authentication.
    """
    validate_private_key(private_key, curve)
    validate_public_key(peer_public_key, curve)
    shared_point = scalar_multiply(private_key, peer_public_key, curve, verbose)
    if shared_point is None:
        raise ValueError("Shared point must not be infinity")
    if verbose:
        print("Shared point:", shared_point)
    width = (curve[0].bit_length() + 7) // 8
    return shared_point[0].to_bytes(width, "big")


def demonstrate(curve: Curve, trace: bool) -> None:
    alice_private, alice_public = generate_key(curve)
    bob_private, bob_public = generate_key(curve)
    print("Alice private (teaching only):", hex(alice_private))
    print("Bob private (teaching only):", hex(bob_private))
    print("Alice public:", alice_public)
    print("Bob public:", bob_public)
    # Only public points are exchanged. Neither side needs the other's scalar.
    alice_secret = ecdh(alice_private, bob_public, curve, verbose=trace)
    bob_secret = ecdh(bob_private, alice_public, curve, verbose=trace)
    print("Alice raw shared secret:", alice_secret.hex())
    print("Bob raw shared secret:  ", bob_secret.hex())
    if alice_secret != bob_secret:
        raise AssertionError("ECDH secrets differ")
    print("Shared secrets match: True")


def main() -> None:
    print("Toy curve: y^2 = x^3 + 2x + 2 modulo 17; G=(5,1), n=19")
    points = enumerate_points(TOY_CURVE[0], TOY_CURVE[1], TOY_CURVE[2])
    print(points)
    print(f"Total points: {len(points)}, Trace: {TOY_CURVE[0] + 1 - len(points)}")  ## 19 points, trace = -1
    demonstrate(TOY_CURVE, trace=True)
    print("\nP-256: fresh keys; arithmetic trace omitted for readability")
    demonstrate(P256, trace=False)


if __name__ == "__main__":
    main()
