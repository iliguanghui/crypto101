"""Readable HKDF (RFC 5869) construction using this project's custom HMAC.

RFC 5869 section 2 is authoritative:
  1. HKDF-Extract(salt, IKM) -> PRK = HMAC-Hash(salt, IKM)
  2. HKDF-Expand(PRK, info, L) -> OKM = first L octets of T(1) || ... || T(N)
     where T(0) = empty, T(i) = HMAC-Hash(PRK, T(i-1) || info || i) for i = 1..N.

All HKDF steps, demonstrations, and verification functions live in this file.
All HMAC calls use the local pure-Python implementation in hmac_demo.py.
No third-party dependencies. Standard-library hmac is only a test oracle.

python3 hkdf_demo.py --algo sha256 --ikm "secret" --salt "salt" --info "app" --length 42
python3 hkdf_demo.py --algo all --quiet
python3 hkdf_demo.py --self-test

References:
https://www.rfc-editor.org/rfc/rfc5869.html
https://www.rfc-editor.org/info/rfc5869/
"""

import argparse
import secrets
from typing import Optional

from hmac_demo import HASH_FUNCTIONS, HmacInput, hmac, print_bytes, to_bytes


def get_hash_len(algorithm: str) -> int:
    """Return HashLen (digest size in octets) for a supported hash algorithm."""
    if algorithm not in HASH_FUNCTIONS:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")
    _, _, digest_size = HASH_FUNCTIONS[algorithm]
    return digest_size


def as_bytes(value: HmacInput, name: str) -> bytes:
    """Encode str as UTF-8 and copy bytes/bytearray with a parameter-specific error."""
    if not isinstance(value, (str, bytes, bytearray)):
        raise TypeError(f"{name} must be bytes, bytearray, or str")
    return to_bytes(value)


def hkdf_extract(
        salt: Optional[HmacInput],
        ikm: HmacInput,
        algorithm: str = "sha256",
        verbose: bool = False,
) -> bytes:
    """RFC 5869 Section 2.2: HKDF-Extract(salt, IKM) -> PRK.

    Note that salt is the HMAC key and IKM is the HMAC message (Section 3.1).
    When salt is not provided (None), it defaults to HashLen zero octets.
    """
    hash_len = get_hash_len(algorithm)
    ikm_bytes = as_bytes(ikm, "ikm")
    if salt is None:
        salt_bytes = bytes(hash_len)
        salt_label = f"Salt (not provided -> {hash_len} zero bytes)"
    else:
        salt_bytes = as_bytes(salt, "salt")
        salt_label = "Salt"

    # Extract uses our custom pure-Python HMAC from hmac_demo.py.
    prk = hmac(salt_bytes, ikm_bytes, algorithm)
    if verbose:
        print(f"\nHKDF-Extract ({algorithm}, HashLen={hash_len} bytes)")
        print_bytes(salt_label, salt_bytes)
        print_bytes("IKM", ikm_bytes)
        print_bytes("PRK = HMAC-Hash(salt, IKM)", prk)
    return prk


def hkdf_expand(
        prk: HmacInput,
        info: Optional[HmacInput],
        length: int,
        algorithm: str = "sha256",
        verbose: bool = False,
) -> bytes:
    """RFC 5869 Section 2.3: HKDF-Expand(PRK, info, L) -> OKM.

    Expands a pseudorandom key PRK (at least HashLen octets) and optional
    context info into L octets of output keying material (0 <= L <= 255*HashLen).
    """
    hash_len = get_hash_len(algorithm)
    prk_bytes = as_bytes(prk, "prk")
    if len(prk_bytes) < hash_len:
        raise ValueError(f"prk must be at least {hash_len} bytes for {algorithm}")
    info_bytes = b"" if info is None else as_bytes(info, "info")
    if type(length) is not int:
        raise TypeError("length must be an integer")
    max_length = 255 * hash_len
    if length < 0 or length > max_length:
        raise ValueError(f"length must be between 0 and {max_length} for {algorithm}")

    # N = ceil(L / HashLen); N is 0 when L == 0.
    block_count = (length + hash_len - 1) // hash_len
    if verbose:
        print(f"\nHKDF-Expand ({algorithm}, HashLen={hash_len}, L={length}, N={block_count})")
        print_bytes("PRK", prk_bytes)
        print_bytes("Info", info_bytes)

    previous_block = b""  # T(0) = empty string (zero length)
    output_blocks: list[bytes] = []
    for counter in range(1, block_count + 1):
        # Single-octet counter 0x01..0xFF prevents repeating identical HMAC inputs.
        block_input = previous_block + info_bytes + bytes([counter])
        previous_block = hmac(prk_bytes, block_input, algorithm)
        output_blocks.append(previous_block)
        if verbose:
            print_bytes(f"T({counter}) input = T({counter - 1}) || info || 0x{counter:02x}", block_input)
            print_bytes(f"T({counter}) = HMAC-Hash(PRK, input)", previous_block)

    okm = b"".join(output_blocks)[:length]
    if verbose:
        print_bytes(f"OKM (first {length} bytes of T)", okm)
    return okm


def hkdf(
        ikm: HmacInput,
        length: int,
        salt: Optional[HmacInput] = None,
        info: Optional[HmacInput] = b"",
        algorithm: str = "sha256",
        verbose: bool = False,
) -> bytes:
    """One-shot RFC 5869 HKDF: extract PRK from (salt, IKM), then expand to L bytes."""
    prk = hkdf_extract(salt, ikm, algorithm, verbose=verbose)
    return hkdf_expand(prk, info, length, algorithm, verbose=verbose)


def hkdf_hex(
        ikm: HmacInput,
        length: int,
        salt: Optional[HmacInput] = None,
        info: Optional[HmacInput] = b"",
        algorithm: str = "sha256",
        verbose: bool = False,
) -> str:
    """Hexadecimal is an output representation only."""
    return hkdf(ikm, length, salt=salt, info=info, algorithm=algorithm, verbose=verbose).hex()


def reference_hkdf(
        ikm: HmacInput,
        length: int,
        salt: Optional[HmacInput] = None,
        info: Optional[HmacInput] = b"",
        algorithm: str = "sha256",
) -> tuple[bytes, bytes]:
    """Independent standard-library HMAC oracle; never called by the construction."""
    import hmac as standard_hmac

    hash_len = get_hash_len(algorithm)
    ikm_bytes = as_bytes(ikm, "ikm")
    salt_bytes = bytes(hash_len) if salt is None else as_bytes(salt, "salt")
    info_bytes = b"" if info is None else as_bytes(info, "info")

    prk = standard_hmac.new(salt_bytes, ikm_bytes, algorithm).digest()
    block_count = (length + hash_len - 1) // hash_len
    previous = b""
    blocks: list[bytes] = []
    for counter in range(1, block_count + 1):
        previous = standard_hmac.new(prk, previous + info_bytes + bytes([counter]), algorithm).digest()
        blocks.append(previous)
    return prk, b"".join(blocks)[:length]


def check_equal(actual: object, expected: object, label: str) -> None:
    """Explicit failures remain active when Python is run with -O."""
    if actual != expected:
        raise AssertionError(f"{label}\nExpected: {expected!r}\nActual:   {actual!r}")


def self_test() -> None:
    # All 7 official RFC 5869 Appendix A test cases (A.1 through A.7).
    rfc5869_vectors: tuple[tuple[str, str, bytes, Optional[bytes], bytes, int, str, str], ...] = (
        (
            "A.1 Test Case 1 (SHA-256 basic)",
            "sha256",
            bytes.fromhex("0b" * 22),
            bytes.fromhex("000102030405060708090a0b0c"),
            bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"),
            42,
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        ),
        (
            "A.2 Test Case 2 (SHA-256 longer inputs/outputs)",
            "sha256",
            bytes(range(0x00, 0x50)),
            bytes(range(0x60, 0xb0)),
            bytes(range(0xb0, 0x100)),
            82,
            "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
            (
                "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
                "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
                "cc30c58179ec3e87c14c01d5c1f3434f1d87"
            ),
        ),
        (
            "A.3 Test Case 3 (SHA-256 zero-length salt/info)",
            "sha256",
            bytes.fromhex("0b" * 22),
            b"",
            b"",
            42,
            "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
        ),
        (
            "A.4 Test Case 4 (SHA-1 basic)",
            "sha1",
            bytes.fromhex("0b" * 11),
            bytes.fromhex("000102030405060708090a0b0c"),
            bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"),
            42,
            "9b6c18c432a7bf8f0e71c8eb88f4b30baa2ba243",
            "085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cdd4f155fda2c22e422478d305f3f896",
        ),
        (
            "A.5 Test Case 5 (SHA-1 longer inputs/outputs)",
            "sha1",
            bytes(range(0x00, 0x50)),
            bytes(range(0x60, 0xb0)),
            bytes(range(0xb0, 0x100)),
            82,
            "8adae09a2a307059478d309b26c4115a224cfaf6",
            (
                "0bd770a74d1160f7c9f12cd5912a06ebff6adcae899d92191fe4305673ba2ffe"
                "8fa3f1a4e5ad79f3f334b3b202b2173c486ea37ce3d397ed034c7f9dfeb15c5e"
                "927336d0441f4c4300e2cff0d0900b52d3b4"
            ),
        ),
        (
            "A.6 Test Case 6 (SHA-1 zero-length salt/info)",
            "sha1",
            bytes.fromhex("0b" * 22),
            b"",
            b"",
            42,
            "da8c8a73c7fa77288ec6f5e7c297786aa0d32d01",
            "0ac1af7002b3d761d1e55298da9d0506b9ae52057220a306e07b6b87e8df21d0ea00033de03984d34918",
        ),
        (
            "A.7 Test Case 7 (SHA-1 salt not provided, zero-length info)",
            "sha1",
            bytes.fromhex("0c" * 22),
            None,
            b"",
            42,
            "2adccada18779e7c2077ad2eb19d3f3e731385dd",
            "2c91117204d745f3500d636a62f64f0ab3bae548aa53d423b0d1f27ebba6f5e5673a081d70cce7acfc48",
        ),
    )

    for label, algorithm, ikm, salt, info, length, expected_prk, expected_okm in rfc5869_vectors:
        prk = hkdf_extract(salt, ikm, algorithm)
        check_equal(prk.hex(), expected_prk, f"{label} PRK")
        okm = hkdf_expand(prk, info, length, algorithm)
        check_equal(okm.hex(), expected_okm, f"{label} OKM (expand)")
        check_equal(
            hkdf_hex(ikm, length, salt=salt, info=info, algorithm=algorithm),
            expected_okm,
            f"{label} OKM (one-shot)",
        )
    print("PASS: all 7 RFC 5869 Appendix A test vectors (PRK and OKM)")

    # Cross-check all 10 local hash algorithms against the standard-library oracle.
    count = 0
    for algorithm, (_, _, hash_len) in HASH_FUNCTIONS.items():
        ikm = bytes((index * 7 + 3) % 256 for index in range(hash_len + 13))
        salt = bytes((index * 11 + 5) % 256 for index in range(19))
        info = b"hkdf-boundary-context"

        # Salt omission, empty salt, and HashLen zero bytes are equivalent in HMAC.
        prk_none = hkdf_extract(None, ikm, algorithm)
        prk_empty = hkdf_extract(b"", ikm, algorithm)
        prk_zeros = hkdf_extract(bytes(hash_len), ikm, algorithm)
        check_equal(prk_none, prk_empty, f"{algorithm} salt None vs empty")
        check_equal(prk_none, prk_zeros, f"{algorithm} salt None vs zeros")
        check_equal(len(prk_none), hash_len, f"{algorithm} PRK length")

        # Test block boundaries around HashLen and zero-length output.
        for length in (0, 1, hash_len - 1, hash_len, hash_len + 1, 2 * hash_len, 2 * hash_len + 5):
            okm = hkdf(ikm, length, salt=salt, info=info, algorithm=algorithm)
            expected_prk, expected_okm = reference_hkdf(ikm, length, salt=salt, info=info, algorithm=algorithm)
            check_equal(hkdf_extract(salt, ikm, algorithm), expected_prk, f"{algorithm} PRK oracle")
            check_equal(okm, expected_okm, f"{algorithm} OKM oracle L={length}")
            check_equal(len(okm), length, f"{algorithm} OKM length L={length}")
            count += 1

        # Prefix property: shorter OKM is an exact prefix of longer OKM.
        long_okm = hkdf(ikm, 2 * hash_len + 5, salt=salt, info=info, algorithm=algorithm)
        short_okm = hkdf(ikm, hash_len - 3, salt=salt, info=info, algorithm=algorithm)
        check_equal(short_okm, long_okm[: hash_len - 3], f"{algorithm} prefix property")

        # info=None equals info=b"".
        check_equal(
            hkdf(ikm, hash_len, salt=salt, info=None, algorithm=algorithm),
            hkdf(ikm, hash_len, salt=salt, info=b"", algorithm=algorithm),
            f"{algorithm} info None vs empty",
        )

        # UTF-8 and bytearray inputs (verify caller bytearrays stay unmodified).
        check_equal(
            hkdf("主密钥", 32, salt="盐值", info="上下文 🔑", algorithm=algorithm),
            reference_hkdf("主密钥", 32, salt="盐值", info="上下文 🔑", algorithm=algorithm)[1],
            f"{algorithm} UTF-8",
        )
        ikm_ba = bytearray(b"ikm-bytes")
        salt_ba = bytearray(b"salt-bytes")
        info_ba = bytearray(b"info-bytes")
        check_equal(
            hkdf(ikm_ba, 24, salt=salt_ba, info=info_ba, algorithm=algorithm),
            reference_hkdf(b"ikm-bytes", 24, salt=b"salt-bytes", info=b"info-bytes", algorithm=algorithm)[1],
            f"{algorithm} bytearray",
        )
        check_equal(
            (ikm_ba, salt_ba, info_ba),
            (bytearray(b"ikm-bytes"), bytearray(b"salt-bytes"), bytearray(b"info-bytes")),
            "input preservation",
        )
    print(f"PASS: {count} boundary comparisons with standard-library oracle across all 10 hashes")
    print("PASS: salt equivalence, prefix property, UTF-8, and bytearray inputs")

    # Maximum allowed output length (255 * HashLen) for SHA-1 and SHA-256.
    for algorithm in ("sha1", "sha256"):
        max_len = 255 * get_hash_len(algorithm)
        max_okm = hkdf(b"max-length-ikm", max_len, salt=b"salt", info=b"max", algorithm=algorithm)
        _, expected_max = reference_hkdf(
            b"max-length-ikm", max_len, salt=b"salt", info=b"max", algorithm=algorithm
        )
        check_equal(max_okm, expected_max, f"{algorithm} max length {max_len}")
    print("PASS: maximum output length (255 * HashLen) for sha1 and sha256")

    # Verbose trace output check.
    import io
    from contextlib import redirect_stdout

    trace = io.StringIO()
    with redirect_stdout(trace):
        traced = hkdf(b"ikm", 42, salt=None, info=b"ctx", algorithm="sha256", verbose=True)
    _, expected_traced = reference_hkdf(b"ikm", 42, salt=None, info=b"ctx", algorithm="sha256")
    check_equal(traced, expected_traced, "verbose result")
    for marker in ("HKDF-Extract", "32 zero bytes", "PRK =", "HKDF-Expand", "T(1)", "T(2)", "OKM"):
        check_equal(marker in trace.getvalue(), True, f"trace {marker}")

    # Invalid input checks.
    invalid_calls = (
        (lambda: hkdf_extract(b"s", None), TypeError),
        (lambda: hkdf_extract(123, b"ikm"), TypeError),
        (lambda: hkdf_extract(b"s", b"ikm", "unknown"), ValueError),
        (lambda: hkdf_expand(b"short", b"", 16, "sha256"), ValueError),
        (lambda: hkdf_expand(None, b"", 16, "sha256"), TypeError),
        (lambda: hkdf_expand(bytes(32), 123, 16, "sha256"), TypeError),
        (lambda: hkdf_expand(bytes(32), b"", True, "sha256"), TypeError),
        (lambda: hkdf_expand(bytes(32), b"", 16.0, "sha256"), TypeError),
        (lambda: hkdf_expand(bytes(32), b"", -1, "sha256"), ValueError),
        (lambda: hkdf_expand(bytes(32), b"", 255 * 32 + 1, "sha256"), ValueError),
        (lambda: hkdf_expand(bytes(20), b"", 255 * 20 + 1, "sha1"), ValueError),
        (lambda: hkdf(b"ikm", 16, algorithm="unknown"), ValueError),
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
    parser = argparse.ArgumentParser(description="RFC 5869 HKDF using local custom HMAC")
    parser.add_argument("--algo", choices=list(HASH_FUNCTIONS) + ["all"], default="sha256")
    parser.add_argument("--ikm", help="UTF-8 input keying material (default: generate 32 random bytes)")
    parser.add_argument("--salt", help="Optional UTF-8 salt (default: omitted -> HashLen zeros)")
    parser.add_argument("--info", default="", help="Optional UTF-8 context/application info")
    parser.add_argument("--length", type=int, default=42, help="Output keying material length in bytes")
    parser.add_argument("--quiet", action="store_true", help="Hide intermediate bytes")
    parser.add_argument("--self-test", action="store_true", help="Run RFC 5869 vectors and oracle tests")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return

    print("HKDF-Extract(salt, IKM) = HMAC-Hash(salt, IKM) -> PRK")
    print("HKDF-Expand(PRK, info, L) -> first L octets of T(1) || T(2) || ... || T(N)")
    print("Teaching demo: the trace exposes key material; do not use real secrets.")
    algorithms = list(HASH_FUNCTIONS) if args.algo == "all" else [args.algo]
    ikm: HmacInput = secrets.token_bytes(32) if args.ikm is None else args.ikm.encode("utf-8")
    salt: Optional[bytes] = None if args.salt is None else args.salt.encode("utf-8")
    info = args.info.encode("utf-8")

    for algorithm in algorithms:
        okm = hkdf(ikm, args.length, salt=salt, info=info, algorithm=algorithm, verbose=not args.quiet)
        _, expected = reference_hkdf(ikm, args.length, salt=salt, info=info, algorithm=algorithm)
        check_equal(okm, expected, algorithm + " library verification")
        print(f"HKDF-{algorithm} ({args.length} bytes): {okm.hex()} (matches standard-library oracle)")


if __name__ == "__main__":
    main()
