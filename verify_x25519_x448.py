"""Plain-function tests for every RFC 7748 section 5.2/6.1/6.2 test vector.

Run: python3 verify_x25519_x448.py
Full iteration tests: python3 verify_x25519_x448.py --million
The million-iteration vectors are included but optional: pure Python may take
hours. The default checks the 1- and 1,000-iteration vectors for both curves.
Reference: https://www.rfc-editor.org/rfc/rfc7748.html
No third-party dependencies or test framework.
"""

import argparse
from typing import Callable

from x25519_x448_demo import (
    X25519_BASE, X25519_PRIME, X448_BASE, X448_PRIME,
    ecdh, generate_key, x25519, x448,
)

# Each row: scalar bytes, input u bytes, expected output u bytes (little-endian).
FUNCTION_VECTORS = {
    "x25519": (
        ("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
         "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
         "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"),
        ("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
         "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
         "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"),
    ),
    "x448": (
        ("3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121"
         "700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3",
         "06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9"
         "814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086",
         "ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239f"
         "e14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f"),
        ("203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c5"
         "38345dd77c3e4806e25f46d3315c44e0a5b4371282dd2c8d5be3095f",
         "0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b"
         "165d015894e56c4d3570bee52fe205e28a78b91cdfbde71ce8d157db",
         "884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7"
         "ad1b3ee3a5700df34321d62077e63633c575c1c954514e99da7c179d"),
    ),
}
ITERATION_VECTORS = {
    "x25519": {
        1: "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079",
        1000: "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51",
        1000000: "7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424",
    },
    "x448": {
        1: "3f482c8a9f19b01e6c46ee9711d9dc14fd4bf67af30765c2ae2b846a"
           "4d23a8cd0db897086239492caf350b51f833868b9bc2b3bca9cf4113",
        1000: "aa3b4749d55b9daf1e5b00288826c467274ce3ebbdd5c17b975e09d4"
              "af6c67cf10d087202db88286e2b79fceea3ec353ef54faa26e219f38",
        1000000: "077f453681caca3693198420bbe515cae0002472519b3e67661a7e89"
                 "cab94695c8f4bcd66e61b9b9c946da8d524de3d69bd9d9d66b997e37",
    },
}
# Alice private/public, Bob private/public, shared secret.
EXCHANGE_VECTORS = {
    "x25519": (
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
    ),
    "x448": (
        "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d"
        "d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b",
        "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c"
        "22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0",
        "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d"
        "6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d",
        "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b430"
        "27d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609",
        "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282b"
        "b60c0b56fd2464c335543936521c24403085d59a449a5037514a879d",
    ),
}
PROFILES = (("x25519", x25519, X25519_BASE, X25519_PRIME),
            ("x448", x448, X448_BASE, X448_PRIME))


def check_equal(actual: object, expected: object, label: str) -> None:
    if actual != expected:
        raise AssertionError(f"{label}: {actual!r} != {expected!r}")


def expect_error(operation: Callable[[], object], kind: type) -> None:
    try:
        operation()
    except kind:
        return
    raise AssertionError(f"Expected {kind.__name__}")


def verify_vectors() -> None:
    for name, function, base, _ in PROFILES:
        for scalar, coordinate, expected in FUNCTION_VECTORS[name]:
            check_equal(function(bytes.fromhex(scalar), bytes.fromhex(coordinate)),
                        bytes.fromhex(expected), f"{name} scalar multiplication")
        alice_private, alice_public, bob_private, bob_public, shared = (
            bytes.fromhex(value) for value in EXCHANGE_VECTORS[name])
        check_equal(function(alice_private, base), alice_public, f"{name} Alice public")
        check_equal(function(bob_private, base), bob_public, f"{name} Bob public")
        check_equal(ecdh(alice_private, bob_public, name), shared, f"{name} Alice secret")
        check_equal(ecdh(bob_private, alice_public, name), shared, f"{name} Bob secret")
    print("[PASS] All four scalar multiplication vectors and both ECDH vectors")


def verify_iterations(million: bool = False) -> None:
    for name, function, base, _ in PROFILES:
        scalar = coordinate = base
        for iteration in range(1, (1000000 if million else 1000) + 1):
            # Simultaneous assignment is essential: next u is the OLD k.
            scalar, coordinate = function(scalar, coordinate), scalar
            if iteration in ITERATION_VECTORS[name]:
                check_equal(scalar, bytes.fromhex(ITERATION_VECTORS[name][iteration]),
                            f"{name} iteration {iteration}")
                print(f"[PASS] {name} {iteration:,} iterations", flush=True)
            elif million and iteration % 10000 == 0:
                print(f"[PROGRESS] {name} {iteration:,} iterations", flush=True)
    if not million:
        print("[SKIP] Both 1,000,000-iteration vectors; use --million to run")


def verify_edges() -> None:
    for name, function, base, prime in PROFILES:
        size = len(base)
        private = bytes(range(size))
        # Noncanonical coordinates must be accepted and reduced, not rejected.
        for coordinate in (prime, prime + 1, prime + int.from_bytes(base, "little"),
                           (1 << (255 if size == 32 else 448)) - 1):
            check_equal(function(private, coordinate.to_bytes(size, "little")),
                        function(private, (coordinate % prime).to_bytes(size, "little")),
                        f"{name} noncanonical coordinate")
        # Clamping means these changes to raw private bytes have no effect.
        altered = bytearray(private)
        altered[0] ^= 7 if size == 32 else 3
        altered[-1] ^= 0xc0 if size == 32 else 0x80
        check_equal(function(private, base), function(bytes(altered), base), f"{name} clamp")
        for coordinate in (0, 1, prime - 1, prime, prime + 1):
            encoded = coordinate.to_bytes(size, "little")
            check_equal(function(private, encoded), bytes(size), f"{name} low order")
            expect_error(lambda: ecdh(private, encoded, name), ValueError)
        for value in (b"", bytes(size - 1), bytes(size + 1)):
            expect_error(lambda: function(value, base), ValueError)
            expect_error(lambda: function(private, value), ValueError)
        for value in (None, 1, "text", [0] * size, bytearray(size)):
            expect_error(lambda: function(value, base), TypeError)
            expect_error(lambda: function(private, value), TypeError)
        # Even all-zero raw private bytes become a nonzero scalar after clamping.
        for value in (bytes(size), b"\xff" * size):
            output = function(value, base)
            check_equal(len(output), size, "Fixed-width result")
            check_equal(int.from_bytes(output, "little") < prime, True, "Canonical result")
            check_equal(output != bytes(size), True, "Clamped private boundary")
        for _ in range(5):
            alice_private, alice_public = generate_key(name)
            bob_private, bob_public = generate_key(name)
            check_equal(function(alice_private, base), alice_public, "Generated public key")
            check_equal(ecdh(alice_private, bob_public, name),
                        ecdh(bob_private, alice_public, name), f"{name} fresh exchange")
    high_25519 = (9 | (1 << 255)).to_bytes(32, "little")
    check_equal(x25519(bytes(32), high_25519), x25519(bytes(32), X25519_BASE), "Ignored top bit")
    high_448 = (5 | (1 << 447)).to_bytes(56, "little")
    check_equal(x448(bytes(56), high_448) != x448(bytes(56), X448_BASE), True, "X448 keeps top bit")
    expect_error(lambda: generate_key("unknown"), ValueError)
    expect_error(lambda: ecdh(bytes(32), X25519_BASE, "unknown"), ValueError)
    print("[PASS] Clamping, encoding, low-order rejection, invalid inputs and fresh exchanges")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--million", action="store_true", help="Run both slow million-iteration vectors")
    arguments = parser.parse_args()
    verify_vectors()
    verify_edges()
    verify_iterations(arguments.million)
    print("[PASS] All selected checks completed")


if __name__ == "__main__":
    main()
