"""Readable PBKDF2 (RFC 8018 Section 5.2) using this project's custom HMAC.

RFC 8018 section 5.2 (PKCS #5 v2.1) is authoritative:
  DK = T_1 || T_2 || ... || T_l  (truncated to dkLen octets)
  T_i = F(Password, Salt, c, i) = U_1 XOR U_2 XOR ... XOR U_c
  U_1 = PRF(Password, Salt || INT_32_BE(i))
  U_j = PRF(Password, U_{j-1})  for j = 2..c

All PBKDF2 steps, demonstrations, and verification functions live in this file.
All HMAC calls use the local pure-Python implementation in hmac_demo.py.
No third-party dependencies. Standard-library hashlib/hmac are only test oracles.

python3 pbkdf2_demo.py --algo sha256 --password "password" --salt "salt" --iterations 4 --dk-len 32
python3 pbkdf2_demo.py --algo all --quiet
python3 pbkdf2_demo.py --self-test

References:
https://www.rfc-editor.org/rfc/rfc8018.html
https://www.rfc-editor.org/info/rfc8018/
https://www.rfc-editor.org/rfc/rfc6070.html
https://www.rfc-editor.org/rfc/rfc7914.html
"""

import argparse
import secrets
from typing import Optional

from hmac_demo import HASH_FUNCTIONS, HmacInput, hmac, print_bytes, to_bytes, xor_bytes

MAX_BLOCK_INDEX = (1 << 32) - 1  # INT(i) is a 4-octet big-endian unsigned integer.


def get_hash_len(algorithm: str) -> int:
    """Return hLen (PRF output length in octets) for a supported hash algorithm."""
    if algorithm not in HASH_FUNCTIONS:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")
    _, _, digest_size = HASH_FUNCTIONS[algorithm]
    return digest_size


def as_bytes(value: HmacInput, name: str) -> bytes:
    """Encode str as UTF-8 and copy bytes/bytearray with a parameter-specific error."""
    if not isinstance(value, (str, bytes, bytearray)):
        raise TypeError(f"{name} must be bytes, bytearray, or str")
    return to_bytes(value)


def pbkdf2_block(
        password: HmacInput,
        salt: HmacInput,
        iterations: int,
        block_index: int,
        algorithm: str = "sha256",
        verbose: bool = False,
) -> bytes:
    """RFC 8018 Section 5.2 helper F(P, S, c, i) -> T_i.

    Note that unlike HKDF-Extract, PBKDF2 uses the password as the HMAC key
    and (Salt || INT_32_BE(i)) or U_{j-1} as the HMAC message.
    """
    get_hash_len(algorithm)
    password_bytes = as_bytes(password, "password")
    salt_bytes = as_bytes(salt, "salt")
    if type(iterations) is not int:
        raise TypeError("iterations must be an integer")
    if iterations < 1:
        raise ValueError("iterations must be a positive integer")
    if type(block_index) is not int:
        raise TypeError("block_index must be an integer")
    if block_index < 1 or block_index > MAX_BLOCK_INDEX:
        raise ValueError(f"block_index must be between 1 and {MAX_BLOCK_INDEX}")

    # U_1 = PRF(P, S || INT_32_BE(i)), using our custom HMAC from hmac_demo.py.
    index_bytes = block_index.to_bytes(4, "big")
    first_input = salt_bytes + index_bytes
    previous_u = hmac(password_bytes, first_input, algorithm)
    accumulator = previous_u

    if verbose:
        print(f"\nBlock T_{block_index} = F(P, S, c={iterations}, i={block_index})")
        print_bytes(f"INT({block_index}) (4-byte big-endian)", index_bytes)
        print_bytes(f"U_1 input = S || INT({block_index})", first_input)
        print_bytes("U_1 = HMAC-Hash(P, U_1 input)", previous_u)

    omitted_printed = False
    for step in range(2, iterations + 1):
        # U_j = PRF(P, U_{j-1}); accumulate T_i = U_1 XOR U_2 XOR ... XOR U_c.
        previous_u = hmac(password_bytes, previous_u, algorithm)
        accumulator = xor_bytes(accumulator, previous_u)
        if verbose:
            if iterations <= 10 or step <= 3 or step == iterations:
                print_bytes(f"U_{step} = HMAC-Hash(P, U_{step - 1})", previous_u)
            elif not omitted_printed:
                print(f"... ({iterations - 4} intermediate U_j iterations omitted) ...")
                omitted_printed = True

    if verbose:
        print_bytes(f"T_{block_index} = U_1 XOR ... XOR U_{iterations}", accumulator)
    return accumulator


def pbkdf2(
        password: HmacInput,
        salt: HmacInput,
        iterations: int,
        dk_len: Optional[int] = None,
        algorithm: str = "sha256",
        verbose: bool = False,
) -> bytes:
    """RFC 8018 Section 5.2: PBKDF2(P, S, c, dkLen) -> DK.

    If dk_len is None, it defaults to hLen (the digest size of algorithm).
    All PRF calls use our custom pure-Python HMAC implementation.
    """
    hash_len = get_hash_len(algorithm)
    password_bytes = as_bytes(password, "password")
    salt_bytes = as_bytes(salt, "salt")
    if type(iterations) is not int:
        raise TypeError("iterations must be an integer")
    if iterations < 1:
        raise ValueError("iterations must be a positive integer")

    if dk_len is None:
        dk_len = hash_len
    elif type(dk_len) is not int:
        raise TypeError("dk_len must be an integer")
    elif dk_len < 1:
        raise ValueError("dk_len must be a positive integer")

    # Step 1: If dkLen > (2^32 - 1) * hLen, output "derived key too long" and stop.
    max_dk_len = MAX_BLOCK_INDEX * hash_len
    if dk_len > max_dk_len:
        raise ValueError("derived key too long")

    # Step 2: Let l = ceil(dkLen / hLen) and r = dkLen - (l - 1) * hLen.
    block_count = (dk_len + hash_len - 1) // hash_len
    last_block_len = dk_len - (block_count - 1) * hash_len

    if verbose:
        print(
            f"\nPBKDF2-HMAC-{algorithm}: hLen={hash_len}, c={iterations}, "
            f"dkLen={dk_len}, l={block_count}, r={last_block_len}"
        )
        print_bytes("Password P", password_bytes)
        print_bytes("Salt S", salt_bytes)

    # Step 3 & 4: Compute T_1..T_l and concatenate, keeping r octets from T_l.
    blocks = [
        pbkdf2_block(password_bytes, salt_bytes, iterations, block_index, algorithm, verbose=verbose)
        for block_index in range(1, block_count + 1)
    ]
    blocks[-1] = blocks[-1][:last_block_len]
    derived_key = b"".join(blocks)

    if verbose:
        print_bytes(f"DK (first {dk_len} bytes of T_1 || ... || T_{block_count})", derived_key)
    return derived_key


def pbkdf2_hex(
        password: HmacInput,
        salt: HmacInput,
        iterations: int,
        dk_len: Optional[int] = None,
        algorithm: str = "sha256",
        verbose: bool = False,
) -> str:
    """Hexadecimal is an output representation only."""
    return pbkdf2(password, salt, iterations, dk_len, algorithm=algorithm, verbose=verbose).hex()


def reference_pbkdf2(
        password: HmacInput,
        salt: HmacInput,
        iterations: int,
        dk_len: Optional[int] = None,
        algorithm: str = "sha256",
) -> bytes:
    """Independent standard-library oracle; never called by the construction.

    Uses hashlib.pbkdf2_hmac when supported by the platform SSL backend, and
    falls back to standard-library hmac for SHA-3 algorithms.
    """
    import hashlib
    import hmac as standard_hmac

    hash_len = get_hash_len(algorithm)
    password_bytes = as_bytes(password, "password")
    salt_bytes = as_bytes(salt, "salt")
    target_len = hash_len if dk_len is None else dk_len

    try:
        return hashlib.pbkdf2_hmac(algorithm, password_bytes, salt_bytes, iterations, target_len)
    except ValueError:
        block_count = (target_len + hash_len - 1) // hash_len
        blocks: list[bytes] = []
        for block_index in range(1, block_count + 1):
            previous_u = standard_hmac.new(
                password_bytes, salt_bytes + block_index.to_bytes(4, "big"), algorithm
            ).digest()
            acc = bytearray(previous_u)
            for _ in range(2, iterations + 1):
                previous_u = standard_hmac.new(password_bytes, previous_u, algorithm).digest()
                for idx, byte in enumerate(previous_u):
                    acc[idx] ^= byte
            blocks.append(bytes(acc))
        return b"".join(blocks)[:target_len]


def check_equal(actual: object, expected: object, label: str) -> None:
    """Explicit failures remain active when Python is run with -O."""
    if actual != expected:
        raise AssertionError(f"{label}\nExpected: {expected!r}\nActual:   {actual!r}")


def self_test() -> None:
    # RFC 6070 Section 2 PBKDF2-HMAC-SHA1 test vectors (vectors 1, 2, 3, 5, 6;
    # vector 4 uses c=16,777,216 which is intentionally omitted in pure Python).
    rfc6070_vectors = (
        ("RFC 6070 vector 1 (c=1)", b"password", b"salt", 1, 20,
         "0c60c80f961f0e71f3a9b524af6012062fe037a6"),
        ("RFC 6070 vector 2 (c=2)", b"password", b"salt", 2, 20,
         "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"),
        ("RFC 6070 vector 3 (c=4096)", b"password", b"salt", 4096, 20,
         "4b007901b765489abead49d926f721d065a429c1"),
        ("RFC 6070 vector 5 (c=4096, 2 blocks)", b"passwordPASSWORDpassword",
         b"saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096, 25,
         "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038"),
        ("RFC 6070 vector 6 (c=4096, embedded NULs)", b"pass\x00word", b"sa\x00lt", 4096, 16,
         "56fa6aa75548099dcc37d7f03425e0c3"),
    )
    for label, password, salt, iterations, dk_len, expected in rfc6070_vectors:
        check_equal(pbkdf2_hex(password, salt, iterations, dk_len, "sha1"), expected, label)
    print("PASS: 5 RFC 6070 PBKDF2-HMAC-SHA1 test vectors (c=1, 2, 4096, multi-block, NULs)")

    # RFC 7914 Section 11 PBKDF2-HMAC-SHA256 vector 1 (c=1, dkLen=64 = 2 blocks;
    # vector 2 uses c=80,000 and is omitted to keep pure-Python self-test fast).
    rfc7914_expected = (
        "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
        "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
    )
    check_equal(
        pbkdf2_hex(b"passwd", b"salt", 1, 64, "sha256"),
        rfc7914_expected,
        "RFC 7914 Section 11 PBKDF2-HMAC-SHA256 vector 1",
    )
    print("PASS: RFC 7914 Section 11 PBKDF2-HMAC-SHA256 test vector")

    # Cross-check all 10 local hash algorithms across block and iteration boundaries.
    count = 0
    for algorithm, (_, _, hash_len) in HASH_FUNCTIONS.items():
        password = b"boundary-password"
        salt = b"boundary-salt-bytes"

        # Default dk_len=None produces exactly hLen bytes.
        default_dk = pbkdf2(password, salt, 3, algorithm=algorithm)
        check_equal(len(default_dk), hash_len, f"{algorithm} default dk_len size")
        check_equal(
            default_dk,
            reference_pbkdf2(password, salt, 3, hash_len, algorithm),
            f"{algorithm} default dk_len oracle",
        )

        for iterations in (1, 2, 5):
            for dk_len in (1, hash_len - 1, hash_len, hash_len + 1, 2 * hash_len + 3):
                dk = pbkdf2(password, salt, iterations, dk_len, algorithm)
                expected = reference_pbkdf2(password, salt, iterations, dk_len, algorithm)
                check_equal(dk, expected, f"{algorithm}: c={iterations}, dkLen={dk_len}")
                check_equal(len(dk), dk_len, f"{algorithm} length dkLen={dk_len}")
                count += 1

        # Prefix property: shorter DK is an exact prefix of longer DK for the same (P, S, c).
        long_dk = pbkdf2(password, salt, 3, 2 * hash_len + 3, algorithm)
        short_dk = pbkdf2(password, salt, 3, hash_len - 2, algorithm)
        check_equal(short_dk, long_dk[: hash_len - 2], f"{algorithm} prefix property")

        # Empty password and empty salt are valid octet strings in RFC 8018.
        check_equal(
            pbkdf2(b"", b"", 2, hash_len, algorithm),
            reference_pbkdf2(b"", b"", 2, hash_len, algorithm),
            f"{algorithm} empty password/salt",
        )

        # UTF-8 strings and bytearray inputs (verify caller bytearrays stay unmodified).
        check_equal(
            pbkdf2("口令 🔐", "盐值", 3, 24, algorithm),
            reference_pbkdf2("口令 🔐", "盐值", 3, 24, algorithm),
            f"{algorithm} UTF-8",
        )
        password_ba = bytearray(b"pw-bytes")
        salt_ba = bytearray(b"salt-bytes")
        check_equal(
            pbkdf2(password_ba, salt_ba, 3, 24, algorithm),
            reference_pbkdf2(b"pw-bytes", b"salt-bytes", 3, 24, algorithm),
            f"{algorithm} bytearray",
        )
        check_equal(
            (password_ba, salt_ba),
            (bytearray(b"pw-bytes"), bytearray(b"salt-bytes")),
            "input preservation",
        )
    print(f"PASS: {count} boundary comparisons with standard-library oracle across all 10 hashes")
    print("PASS: default dkLen, prefix property, empty inputs, UTF-8, and bytearray inputs")

    # Verbose trace verification (including ellipsis truncation when iterations > 10).
    import io
    from contextlib import redirect_stdout

    trace = io.StringIO()
    with redirect_stdout(trace):
        traced = pbkdf2(b"password", b"salt", 12, 40, algorithm="sha256", verbose=True)
    check_equal(traced, reference_pbkdf2(b"password", b"salt", 12, 40, "sha256"), "verbose result")
    trace_text = trace.getvalue()
    for marker in ("PBKDF2-HMAC-sha256", "Block T_1", "Block T_2", "U_1 =", "omitted", "U_12 =", "DK (first 40 bytes"):
        check_equal(marker in trace_text, True, f"trace {marker}")

    # Invalid input checks (RFC 8018 Section 5.2 preconditions and Step 1 length bound).
    invalid_calls = (
        (lambda: pbkdf2(None, b"salt", 1, 20), TypeError),
        (lambda: pbkdf2(b"pw", 123, 1, 20), TypeError),
        (lambda: pbkdf2(b"pw", b"salt", True, 20), TypeError),
        (lambda: pbkdf2(b"pw", b"salt", 1.5, 20), TypeError),
        (lambda: pbkdf2(b"pw", b"salt", 0, 20), ValueError),
        (lambda: pbkdf2(b"pw", b"salt", -5, 20), ValueError),
        (lambda: pbkdf2(b"pw", b"salt", 1, True), TypeError),
        (lambda: pbkdf2(b"pw", b"salt", 1, 0), ValueError),
        (lambda: pbkdf2(b"pw", b"salt", 1, -1), ValueError),
        (lambda: pbkdf2(b"pw", b"salt", 1, MAX_BLOCK_INDEX * 32 + 1, "sha256"), ValueError),
        (lambda: pbkdf2(b"pw", b"salt", 1, MAX_BLOCK_INDEX * 20 + 1, "sha1"), ValueError),
        (lambda: pbkdf2(b"pw", b"salt", 1, 20, "unknown"), ValueError),
        (lambda: pbkdf2_block(b"pw", b"salt", 1, 0), ValueError),
        (lambda: pbkdf2_block(b"pw", b"salt", 1, MAX_BLOCK_INDEX + 1), ValueError),
        (lambda: pbkdf2_block(b"pw", b"salt", 1, True), TypeError),
    )
    for call, error_type in invalid_calls:
        try:
            call()
        except error_type:
            pass
        else:
            raise AssertionError(f"Expected {error_type.__name__} was not raised")
    print("PASS: intermediate trace and invalid-input checks")


def main() -> None:
    parser = argparse.ArgumentParser(description="RFC 8018 PBKDF2 using local custom HMAC")
    parser.add_argument("--algo", choices=list(HASH_FUNCTIONS) + ["all"], default="sha256")
    parser.add_argument("--password", default="password", help="UTF-8 password")
    parser.add_argument("--salt", help="UTF-8 salt (default: generate 16 random bytes)")
    parser.add_argument(
        "--iterations",
        type=int,
        default=4,
        help="Iteration count c (default: 4 for readable trace; use >= 600,000 in production)",
    )
    parser.add_argument("--dk-len", type=int, default=32, help="Derived key length in bytes")
    parser.add_argument("--quiet", action="store_true", help="Hide intermediate bytes")
    parser.add_argument("--self-test", action="store_true", help="Run RFC vectors and oracle tests")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return

    print("PBKDF2: T_i = U_1 XOR U_2 XOR ... XOR U_c, DK = (T_1 || ... || T_l)[:dkLen]")
    print("Teaching demo: default c=4 is tiny and the trace exposes secrets; do not use in production.")
    algorithms = list(HASH_FUNCTIONS) if args.algo == "all" else [args.algo]
    password = args.password.encode("utf-8")
    salt = secrets.token_bytes(16) if args.salt is None else args.salt.encode("utf-8")

    for algorithm in algorithms:
        dk = pbkdf2(
            password,
            salt,
            args.iterations,
            args.dk_len,
            algorithm=algorithm,
            verbose=not args.quiet,
        )
        expected = reference_pbkdf2(password, salt, args.iterations, args.dk_len, algorithm)
        check_equal(dk, expected, algorithm + " library verification")
        print(f"PBKDF2-HMAC-{algorithm} ({args.dk_len} bytes): {dk.hex()} (matches standard-library oracle)")


if __name__ == "__main__":
    main()
