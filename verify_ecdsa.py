"""Plain-function P-384/SHA-384 tests. Run: python3 verify_ecdsa.py
Vectors: https://www.rfc-editor.org/rfc/rfc6979.html#appendix-A.2.6
No third-party libraries or test framework.
"""

from hashlib import sha384
import random
from typing import Callable

from dsa_demo import nonce_candidates
from ecdh_demo import scalar_multiply
from ecdsa_demo import P384, SUBGROUP_ORDER, ecdsa_sign, ecdsa_verify, generate_key

PRIVATE_KEY = int("6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D8"
                  "96D5724E4C70A825F872C9EA60D2EDF5", 16)
PUBLIC_KEY = (
    int("EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13", 16),
    int("8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720", 16),
)
# message, k, r, s: both SHA-384 vectors for the supported curve/hash profile.
VECTORS = (
    (b"sample",
     "94ED910D1A099DAD3254E9242AE85ABDE4BA15168EAF0CA87A555FD56D10FBCA2907E3E83BA95368623B8C4686915CF9",
     "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46",
     "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8"),
    (b"test",
     "015EE46A5BF88773ED9123A5AB0807962D193719503C527B031B4C2D225092ADA71F4A459BC0DA98ADB95837DB8312EA",
     "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB",
     "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5"),
)


def check_equal(actual: object, expected: object, label: str) -> None:
    if actual != expected:
        raise AssertionError(label)


def expect_error(operation: Callable[[], object], kind: type) -> None:
    try:
        operation()
    except kind:
        return
    raise AssertionError(f"Expected {kind.__name__}")


def verify_vectors() -> None:
    check_equal(scalar_multiply(PRIVATE_KEY, P384[3], P384), PUBLIC_KEY, "RFC public key")
    check_equal(scalar_multiply(SUBGROUP_ORDER, P384[3], P384), None, "Base point order")
    for message, nonce, first, second in VECTORS:
        expected = (int(first, 16), int(second, 16))
        check_equal(next(nonce_candidates(PRIVATE_KEY, sha384(message).digest(), SUBGROUP_ORDER, "sha384")),
                    int(nonce, 16), "RFC nonce")
        check_equal(ecdsa_sign(message, PRIVATE_KEY), expected, "RFC signature")
        check_equal(ecdsa_verify(message, expected, PUBLIC_KEY), True, "RFC verification")
        # Basic ECDSA accepts (r, n-s) too; low-s canonicalization is not required here.
        check_equal(ecdsa_verify(message, (expected[0], SUBGROUP_ORDER - expected[1]), PUBLIC_KEY),
                    True, "Equivalent signature")
    print("[PASS] RFC public key and both P-384/SHA-384 nonce/signature vectors")


def verify_messages() -> None:
    generator = random.Random(2024)
    private, public = generate_key()
    _, wrong_public = generate_key()
    for length in (0, 1, 47, 48, 49, 111, 112, 127, 128, 129, 1024, 4096):
        message = bytes(generator.getrandbits(8) for _ in range(length))
        signature = ecdsa_sign(message, private)
        check_equal(ecdsa_sign(message, private), signature, "Determinism")
        check_equal(ecdsa_verify(message, signature, public), True, "Fresh key")
        check_equal(ecdsa_verify(message + b"!", signature, public), False, "Changed message")
        check_equal(ecdsa_verify(message, signature, wrong_public), False, "Wrong key")
    for private in (1, SUBGROUP_ORDER - 1):
        public = scalar_multiply(private, P384[3], P384)
        check_equal(ecdsa_verify(b"edge", ecdsa_sign(b"edge", private), public), True, "Private boundary")
    print("[PASS] Empty/long messages, hash boundaries, fresh keys, determinism and tampering")


def verify_rejections() -> None:
    for signature in (None, (), (1,), [1, 1], (True, 1), (1, "1"), (0, 1), (1, 0),
                      (-1, 1), (SUBGROUP_ORDER, 1), (1, SUBGROUP_ORDER)):
        check_equal(ecdsa_verify(b"test", signature, PUBLIC_KEY), False, "Invalid signature")
    for private in (0, -1, SUBGROUP_ORDER):
        expect_error(lambda: ecdsa_sign(b"", private), ValueError)
    expect_error(lambda: ecdsa_sign(b"", True), TypeError)
    expect_error(lambda: ecdsa_sign("text", PRIVATE_KEY), TypeError)
    expect_error(lambda: ecdsa_verify("text", (1, 1), PUBLIC_KEY), TypeError)
    for public in (None, (0, 0), (P384[0], 1), (-1, 1), (True, 1), (1,), "point"):
        expect_error(lambda: ecdsa_verify(b"", (1, 1), public), ValueError)
    # Choose Q=G, r=-z mod n, s=1: u1*G+u2*Q=O despite valid r/s ranges.
    message = b"infinity rejection"
    first = -int.from_bytes(sha384(message).digest(), "big") % SUBGROUP_ORDER
    check_equal(first != 0, True, "Nonzero synthetic r")
    check_equal(ecdsa_verify(message, (first, 1), P384[3]), False, "Infinity rejection")
    expect_error(lambda: next(nonce_candidates(PRIVATE_KEY, bytes(32), SUBGROUP_ORDER, "sha384")), ValueError)
    print("[PASS] Malformed signatures, invalid keys/types, digest length and infinity")


def main() -> None:
    verify_vectors()
    verify_messages()
    verify_rejections()
    print("[PASS] All ECDSA checks completed")


if __name__ == "__main__":
    main()
