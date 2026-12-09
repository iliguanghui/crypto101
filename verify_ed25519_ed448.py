"""Plain-function EdDSA tests; run: python3 verify_ed25519_ed448.py
Selected RFC 8032 sections 7.1 and 7.4 vectors, plus boundary/rejection checks.
https://www.rfc-editor.org/rfc/rfc8032.html
No third-party dependencies or test framework.
"""

from typing import Callable

from ed25519_ed448_demo import (
    ED25519, ED448, IDENTITY, decode_point, encode_point, generate_key,
    point_add, public_key_from_seed, scalar_multiply, sign, verify,
)

# Algorithm, seed, public key, message, context, signature (hexadecimal bytes).
VECTORS = (
    ("ed25519",
     "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
     "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("ed25519",
     "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72", "",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("ed25519",
     "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82", "",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
     "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
    ("ed448",
     "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3"
     "528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
     "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778"
     "edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180", "", "",
     "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f"
     "2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a"
     "9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4db"
     "b61149f05a7363268c71d95808ff2e652600"),
    ("ed448",
     "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463a"
     "fbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e",
     "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c086"
     "6aea01eb00742802b8438ea4cb82169c235160627b4c3a9480", "03", "",
     "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f435"
     "2541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cb"
     "cee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0f"
     "f3348ab21aa4adafd1d234441cf807c03a00"),
    ("ed448",
     "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463a"
     "fbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e",
     "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c086"
     "6aea01eb00742802b8438ea4cb82169c235160627b4c3a9480", "03", "666f6f",
     "d4f8f6131770dd46f40867d6fd5d5055de43541f8c5e35abbcd001b32a89f7d2"
     "151f7647f11d8ca2ae279fb842d607217fce6e042f6815ea000c85741de5c8da"
     "1144a6a1aba7f96de42505d7a7298524fda538fccbbb754f578c1cad10d54d0d"
     "5428407e85dcbc98a49155c13764e66c3c00"),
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
    for index, (algorithm, *values) in enumerate(VECTORS, 1):
        seed, public, message, context, signature = map(bytes.fromhex, values)
        check_equal(public_key_from_seed(seed, algorithm), public, "RFC public key")
        check_equal(sign(message, seed, algorithm, context), signature, "RFC signature")
        check_equal(verify(message, signature, public, algorithm, context), True, "RFC verification")
        print(f"[PASS] RFC vector {index}: {algorithm}", flush=True)


def verify_edges() -> None:
    for algorithm, curve in (("ed25519", ED25519), ("ed448", ED448)):
        prime, coefficient_a, coefficient_d, order, base, size = curve
        check_equal((coefficient_a * base[0] ** 2 + base[1] ** 2 - 1
                     - coefficient_d * base[0] ** 2 * base[1] ** 2) % prime, 0, "Base on curve")
        check_equal(scalar_multiply(order, base, curve), IDENTITY, "Base order")
        check_equal(scalar_multiply(0, base, curve), IDENTITY, "Zero scalar")
        check_equal(point_add(base, ((-base[0]) % prime, base[1]), curve), IDENTITY, "Inverse point")
        for point in (IDENTITY, base, ((-base[0]) % prime, base[1])):
            check_equal(decode_point(encode_point(point, curve), curve), point, "Encoding round trip")
        seed, public = generate_key(algorithm)
        _, other_public = generate_key(algorithm)
        for length in (0, 1, 127, 128, 129, 1024):
            message = bytes(index % 256 for index in range(length))
            signature = sign(message, seed, algorithm)
            check_equal(len(signature), 2 * size, "Signature width")
            check_equal(sign(message, seed, algorithm), signature, "Determinism")
            check_equal(verify(message, signature, public, algorithm), True, "Fresh signature")
            check_equal(verify(message + b"!", signature, public, algorithm), False, "Changed message")
            check_equal(verify(message, signature, other_public, algorithm), False, "Wrong key")
        message = b"edge"
        signature = sign(message, seed, algorithm)
        for position in (0, size - 1, size, 2 * size - 1):
            altered = bytearray(signature)
            altered[position] ^= 1
            check_equal(verify(message, bytes(altered), public, algorithm), False, "Tampered signature")
        for bad in (None, "text", b"", signature[:-1], signature + b"\x00"):
            check_equal(verify(message, bad, public, algorithm), False, "Bad signature encoding")
        for response in (order, int.from_bytes(signature[size:], "little") + order):
            altered = signature[:size] + response.to_bytes(size, "little")
            check_equal(verify(message, altered, public, algorithm), False, "Noncanonical S")
        invalid_points = (prime.to_bytes(size, "little"),
                          (1 | (1 << (size * 8 - 1))).to_bytes(size, "little"))
        for encoded in invalid_points:
            expect_error(lambda: decode_point(encoded, curve), ValueError)
            check_equal(verify(message, signature, encoded, algorithm), False, "Invalid public point")
            check_equal(verify(message, encoded + signature[size:], public, algorithm), False, "Invalid R")
        # The order-two point is on the curve but outside the prime subgroup.
        torsion = (0, prime - 1)
        check_equal(scalar_multiply(order, torsion, curve), torsion, "Odd subgroup order times an order-two point", )
        mixed = point_add(base, torsion, curve)
        for point in (IDENTITY, torsion, mixed):
            check_equal(verify(message, signature, encode_point(point, curve), algorithm), False,
                        "Subgroup public check")
        for point in (torsion, mixed):
            altered = encode_point(point, curve) + signature[size:]
            check_equal(verify(message, altered, public, algorithm), False, "Subgroup R check")
        for bad_seed in (b"", bytes(size - 1), bytes(size + 1)):
            expect_error(lambda: sign(message, bad_seed, algorithm), ValueError)
        expect_error(lambda: sign("text", seed, algorithm), TypeError)
        expect_error(lambda: sign(message, None, algorithm), TypeError)
        expect_error(lambda: sign(message, seed, algorithm, b"x" * 256), ValueError)
        expect_error(lambda: verify(message, signature, public, algorithm, "text"), TypeError)
        if algorithm == "ed448":
            for context in (b"foo", bytes(255)):
                contextual = sign(message, seed, algorithm, context)
                check_equal(verify(message, contextual, public, algorithm, context), True, "Context")
                check_equal(verify(message, contextual, public, algorithm), False, "Wrong context")
            # Ed448's unused coordinate bits must be zero.
            encoded = bytearray(public)
            encoded[-1] |= 1
            check_equal(verify(message, signature, bytes(encoded), algorithm), False, "Unused bits")
        else:
            expect_error(lambda: sign(message, seed, algorithm, b"foo"), ValueError)
        print(f"[PASS] {algorithm} arithmetic, fresh keys, boundaries and rejection", flush=True)
    expect_error(lambda: generate_key("unknown"), ValueError)


def main() -> None:
    verify_vectors()
    verify_edges()
    print("[PASS] All Ed25519/Ed448 checks completed")


if __name__ == "__main__":
    main()
