"""Plain-function DSA checks. Run: python3 verify_dsa.py
RFC 6979 A.2.1 SHA-256 vectors: https://www.rfc-editor.org/rfc/rfc6979.html#appendix-A.2.1
No third-party dependencies or test framework.
"""

from hashlib import sha256
import sys

from dsa_demo import (FIELD_BITS, ORDER_BITS, bits_to_int, dsa_sign, dsa_verify,
                      generate_key, generate_parameters, nonce_candidates,
                      validate_parameters)
from rsa_oaep_demo import is_probable_prime

FIELD_PRIME = int(
    "86F5CA03DCFEB225063FF830A0C769B9DD9D6153AD91D7CE27F787C43278B447"
    "E6533B86B18BED6E8A48B784A14C252C5BE0DBF60B86D6385BD2F12FB763ED88"
    "73ABFD3F5BA2E0A8C0A59082EAC056935E529DAF7C610467899C77ADEDFC846C"
    "881870B7B19B2B58F9BE0521A17002E3BDD6B86685EE90B3D9A1B02B782B1779", 16)
SUBGROUP_ORDER = int("996F967F6C8E388D9E28D01E205FBA957A5698B1", 16)
GENERATOR = int(
    "07B0F92546150B62514BB771E2A0C0CE387F03BDA6C56B505209FF25FD3C133D"
    "89BBCD97E904E09114D9A7DEFDEADFC9078EA544D2E401AEECC40BB9FBBF78FD"
    "87995A10A1C27CB7789B594BA7EFB5C4326A9FE59A070E136DB77175464ADCA4"
    "17BE5DCE2F40D10A46A3A3943F26AB7FD9C0398FF8C76EE0A56826A8A88F1DBD", 16)

PARAMETERS = (FIELD_PRIME, SUBGROUP_ORDER, GENERATOR)
PRIVATE_KEY = int("411602CB19A6CCC34494D79D98EF1E7ED5AF25F7", 16)
# Each entry contains message, expected secret nonce, r, and s.
VECTORS = (
    (b"sample", "519BA0546D0C39202A7D34D7DFA5E760B318BCFB",
     "81F2F5850BE5BC123C43F71A3033E9384611C545", "4CDD914B65EB6C66A8AAAD27299BEE6B035F5E89"),
    (b"test", "5A67592E8128E03A417B0484410FB72C0B630E1A",
     "22518C127299B0F6FDC9872B282B9E70D0790812", "6837EC18F150D55DE95B5E29BE7AF5D01E4FE160"),
)


def check_equal(actual: object, expected: object, case: str) -> None:
    if actual != expected:
        raise AssertionError(f"{case}: expected {expected!r}, got {actual!r}")


def verify_vectors() -> None:
    public_key = pow(GENERATOR, PRIVATE_KEY, FIELD_PRIME)
    for message, nonce, first, second in VECTORS:
        check_equal(next(nonce_candidates(PRIVATE_KEY, sha256(message).digest(), SUBGROUP_ORDER)),
                    int(nonce, 16), "RFC nonce")
        signature = (int(first, 16), int(second, 16))
        check_equal(dsa_sign(message, PRIVATE_KEY, PARAMETERS), signature, "RFC signature")
        check_equal(dsa_verify(message, signature, public_key, PARAMETERS), True, "RFC verification")
    # A non-byte-aligned order must retain the leftmost bits.
    check_equal(bits_to_int(bytes.fromhex("abcd"), 251), 0xab, "8-bit truncation")
    check_equal(bits_to_int(bytes.fromhex("abcd"), 31), 0x15, "5-bit truncation")
    print("[PASS] Both RFC SHA-256 nonce/signature vectors and hash truncation")


def verify_fresh_parameters() -> None:
    parameters = generate_parameters()
    field_prime, subgroup_order, generator = parameters
    check_equal(field_prime.bit_length(), FIELD_BITS, "p size")
    check_equal(subgroup_order.bit_length(), ORDER_BITS, "q size")
    check_equal(is_probable_prime(field_prime), True, "p primality recheck")
    check_equal(is_probable_prime(subgroup_order), True, "q primality recheck")
    check_equal((field_prime - 1) % subgroup_order, 0, "q divides p-1")
    check_equal(pow(generator, subgroup_order, field_prime), 1, "generator order")
    check_equal(generator > 1, True, "nonidentity generator")
    private_key, public_key = generate_key(parameters)
    check_equal(1 <= private_key < subgroup_order, True, "private range")
    check_equal(public_key, pow(generator, private_key, field_prime), "public key")
    for message in (b"", b"abc", bytes(range(256)), bytes(4096)):
        signature = dsa_sign(message, private_key, parameters)
        check_equal(dsa_sign(message, private_key, parameters), signature, "deterministic signing")
        check_equal(dsa_verify(message, signature, public_key, parameters), True, "fresh key verifies")
        check_equal(dsa_verify(message + b"!", signature, public_key, parameters), False, "tampering")
    for signature in ((0, 1), (1, 0), (subgroup_order, 1), (1, subgroup_order),
                      (True, 1), (), None):
        check_equal(dsa_verify(b"", signature, public_key, parameters), False, "malformed signature")
    print("[PASS] Fresh p, q, g, x, y; signing, determinism, boundaries and tampering")


def verify_invalid_inputs() -> None:
    cases = [
        (lambda: validate_parameters((23, 11, 1)), ValueError),
        (lambda: validate_parameters((23, 7, 2)), ValueError),
        (lambda: validate_parameters((23, 11, 5)), ValueError),
        (lambda: validate_parameters((True, 11, 2)), TypeError),
        (lambda: validate_parameters((23, 11)), TypeError),
        (lambda: dsa_sign(b"", 0, PARAMETERS), ValueError),
        (lambda: dsa_sign(b"", SUBGROUP_ORDER, PARAMETERS), ValueError),
        (lambda: dsa_sign(b"", True, PARAMETERS), TypeError),
        (lambda: dsa_sign("text", PRIVATE_KEY, PARAMETERS), TypeError),
        (lambda: dsa_verify(b"", (1, 1), 1, PARAMETERS), ValueError),
        (lambda: dsa_verify(b"", (1, 1), FIELD_PRIME, PARAMETERS), ValueError),
    ]
    for operation, expected_error in cases:
        try:
            operation()
        except expected_error:
            continue
        raise AssertionError(f"Expected {expected_error.__name__}")
    print("[PASS] Invalid parameters, keys and input types")


def main() -> None:
    verify_vectors()
    verify_invalid_inputs()
    verify_fresh_parameters()
    print("[PASS] All DSA checks completed")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        sys.exit(f"[FAIL] {type(error).__name__}: {error}")
