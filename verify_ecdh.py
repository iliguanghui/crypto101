"""Plain ECDH checks. Run: python3 verify_ecdh.py
Vector: https://www.rfc-editor.org/rfc/rfc5903.html#section-8.1
"""

from typing import Callable
from ecdh_demo import (P256, TOY_CURVE, ecdh, generate_key, is_on_curve,
                       point_add, scalar_multiply, validate_public_key)


def check_equal(actual: object, expected: object, label: str) -> None:
    if actual != expected:
        raise AssertionError(label)


def expect_error(operation: Callable[[], object], kind: type) -> None:
    try:
        operation()
    except kind:
        return
    raise AssertionError(f"Expected {kind.__name__}")


def verify_vector() -> None:
    alice_private = 0xc88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433
    bob_private = 0xc6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53
    alice_public = (
        0xdad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180,
        0x5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3)
    bob_public = (
        0xd12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63,
        0x56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab)
    shared_point = (
        0xd6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de,
        0x522bde0af0d8585b8def9c183b5ae38f50235206a8674ecb5d98edb20eb153a2)
    check_equal(scalar_multiply(alice_private, P256[3], P256), alice_public, "Alice public")
    check_equal(scalar_multiply(bob_private, P256[3], P256), bob_public, "Bob public")
    check_equal(scalar_multiply(alice_private, bob_public, P256), shared_point, "Shared point")
    for private, public in ((alice_private, bob_public), (bob_private, alice_public)):
        check_equal(ecdh(private, public), shared_point[0].to_bytes(32, "big"), "RFC secret")
    print("[PASS] RFC 5903 P-256 public points and shared secret")


def verify_arithmetic() -> None:
    base = TOY_CURVE[3]
    check_equal(point_add(base, base, TOY_CURVE), (6, 3), "2G")
    check_equal(point_add(base, (5, 16), TOY_CURVE), None, "Inverse")
    check_equal(point_add(None, base, TOY_CURVE), base, "Identity")
    check_equal(scalar_multiply(0, base, TOY_CURVE), None, "Zero")
    check_equal(scalar_multiply(19, base, TOY_CURVE), None, "Order")
    # Exercise a vertical tangent on a different, nonsingular small curve.
    check_equal(point_add((0, 0), (0, 0), (17, 1, 0, (0, 0), 2)), None, "y=0 doubling")
    running = None
    for scalar in range(39):
        check_equal(scalar_multiply(scalar, base, TOY_CURVE), running, "Repeated addition")
        check_equal(is_on_curve(running, TOY_CURVE), True, "Closure")
        running = point_add(running, base, TOY_CURVE)
    # Same toy curve, deliberately different claimed subgroup order: no reduction shortcut.
    expect_error(lambda: validate_public_key(base, (17, 2, 2, base, 2)), ValueError)
    for public in (None, (0, 0), (22, 1), (-12, 1), (True, 1), (5,), "point"):
        expect_error(lambda: ecdh(1, public, TOY_CURVE), ValueError)
    for private in (0, -1, 19):
        expect_error(lambda: ecdh(private, base, TOY_CURVE), ValueError)
    expect_error(lambda: ecdh(True, base, TOY_CURVE), TypeError)
    expect_error(lambda: scalar_multiply(-1, base, TOY_CURVE), ValueError)
    # x=0 is valid on this toy curve and must serialize to a zero byte.
    check_equal(ecdh(1, (0, 6), TOY_CURVE), b"\x00", "Zero x encoding")
    print("[PASS] Point arithmetic, infinity, subgroup checks and invalid inputs")


def verify_fresh_keys() -> None:
    for curve in (TOY_CURVE, P256):
        for _ in range(4):
            alice_private, alice_public = generate_key(curve)
            bob_private, bob_public = generate_key(curve)
            first = ecdh(alice_private, bob_public, curve)
            second = ecdh(bob_private, alice_public, curve)
            check_equal(first, second, "Fresh agreement")
            check_equal(len(first), (curve[0].bit_length() + 7) // 8, "Fixed width")
    print("[PASS] Fresh key exchanges on both curves")


if __name__ == "__main__":
    verify_vector()
    verify_arithmetic()
    verify_fresh_keys()
    print("[PASS] All ECDH checks completed")
