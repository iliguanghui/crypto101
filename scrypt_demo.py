"""Readable scrypt (RFC 7914) using this project's custom PBKDF2 and HMAC.

RFC 7914 sections 3 through 6 are authoritative:
  1. Salsa20/8 Core (Section 3): 8-round ARX permutation on 64-octet blocks.
  2. scryptBlockMix (Section 4): mixes 2*r 64-octet blocks and shuffles even/odd.
  3. scryptROMix (Section 5): fills V[0..N-1], then mixes with V[Integerify(X) mod N].
  4. scrypt (Section 6):
       B[0] || ... || B[p-1] = PBKDF2-HMAC-SHA256(P, S, 1, p * 128 * r)
       B[i] = scryptROMix(r, B[i], N)  for i = 0..p-1
       DK   = PBKDF2-HMAC-SHA256(P, B[0] || ... || B[p-1], 1, dkLen)

All scrypt steps, demonstrations, and verification functions live in this file.
PBKDF2-HMAC-SHA256 calls our local pure-Python stack (pbkdf2_demo -> hmac_demo -> sha256_demo).
No third-party dependencies. Platform hashlib/cryptography scrypt is only an optional test oracle.

python3 scrypt_demo.py --password "password" --salt "NaCl" --cost 16 --block-size 1 --parallelization 1 --dk-len 64
python3 scrypt_demo.py --self-test
python3 scrypt_demo.py --self-test --slow

References:
https://www.rfc-editor.org/rfc/rfc7914.html
"""

import argparse
import secrets
from typing import Optional

from hmac_demo import HmacInput, print_bytes, to_bytes, xor_bytes
from pbkdf2_demo import pbkdf2, MAX_BLOCK_INDEX

MASK32 = 0xFFFFFFFF
SHA256_HLEN = 32
MAX_PBKDF2_BLOCKS = MAX_BLOCK_INDEX


def as_bytes(value: HmacInput, name: str) -> bytes:
    """Encode str as UTF-8 and copy bytes/bytearray with a parameter-specific error."""
    if not isinstance(value, (str, bytes, bytearray)):
        raise TypeError(f"{name} must be bytes, bytearray, or str")
    return to_bytes(value)


def require_bytes(value: object, name: str) -> bytes:
    """Accept raw bytes or bytearray and return an immutable bytes copy."""
    if not isinstance(value, (bytes, bytearray)):
        raise TypeError(f"{name} must be bytes or bytearray")
    return bytes(value)


def rotl32(value: int, shift: int) -> int:
    """Rotate an unsigned 32-bit integer left by shift bits."""
    return ((value << shift) | (value >> (32 - shift))) & MASK32


def salsa20_quarter_round(
        state: list[int], first: int, second: int, third: int, fourth: int
) -> None:
    """Mix four selected words in place using Salsa20's ARX quarter-round."""
    state[second] ^= rotl32((state[first] + state[fourth]) & MASK32, 7)
    state[third] ^= rotl32((state[second] + state[first]) & MASK32, 9)
    state[fourth] ^= rotl32((state[third] + state[second]) & MASK32, 13)
    state[first] ^= rotl32((state[fourth] + state[third]) & MASK32, 18)


def salsa20_8_core(block: bytes) -> bytes:
    """RFC 7914 Section 3: Salsa20/8 Core on a single 64-octet block.

    Interprets the 64-byte input as a 4x4 matrix of sixteen little-endian
    32-bit words, applies 4 double-rounds (column round + row round = 8 rounds),
    adds the original words modulo 2^32, and serializes back to 64 little-endian octets.
    """
    raw = require_bytes(block, "block")
    if len(raw) != 64:
        raise ValueError("Salsa20/8 Core requires a 64-byte block")

    initial = [int.from_bytes(raw[offset: offset + 4], "little") for offset in range(0, 64, 4)]
    state = initial.copy()

    # Four double-rounds: odd rounds operate on columns, even rounds on rows.
    for _ in range(4):
        # View the 16 words as a 4x4 matrix: first columns, then rows.
        for indices in (
                (0, 4, 8, 12), (5, 9, 13, 1), (10, 14, 2, 6), (15, 3, 7, 11),
                (0, 1, 2, 3), (5, 6, 7, 4), (10, 11, 8, 9), (15, 12, 13, 14),
        ):
            salsa20_quarter_round(state, *indices)

    # Feed-forward addition prevents the core from being trivially inverted.
    return b"".join(
        ((word + original) & MASK32).to_bytes(4, "little")
        for word, original in zip(state, initial)
    )


def scrypt_block_mix(block: bytes, block_size: Optional[int] = None) -> bytes:
    """RFC 7914 Section 4: scryptBlockMix on a 128*r-octet block.

    Splits B into 2*r 64-byte chunks B[0]..B[2*r-1], sequentially mixes each
    chunk with Salsa20/8(X XOR B[i]), and outputs even chunks followed by odd chunks.
    """
    raw = require_bytes(block, "block")
    if block_size is None:
        if len(raw) < 128 or len(raw) % 128 != 0:
            raise ValueError("block length must be a positive multiple of 128 bytes")
        block_size = len(raw) // 128
    else:
        if type(block_size) is not int:
            raise TypeError("block_size must be an integer")
        if block_size < 1:
            raise ValueError("block_size must be a positive integer")
        if len(raw) != 128 * block_size:
            raise ValueError(f"block length must be 128 * block_size ({128 * block_size} bytes)")

    # Step 1: X = B[2*r - 1]
    state = raw[-64:]
    even_blocks: list[bytes] = []
    odd_blocks: list[bytes] = []

    # Step 2: For i = 0..2*r-1: T = X XOR B[i]; X = Salsa20/8(T); Y[i] = X
    for index in range(2 * block_size):
        chunk = raw[index * 64: (index + 1) * 64]
        state = salsa20_8_core(xor_bytes(state, chunk))
        if index % 2 == 0:
            even_blocks.append(state)
        else:
            odd_blocks.append(state)

    # Step 3: B' = (Y[0], Y[2], ..., Y[2*r - 2], Y[1], Y[3], ..., Y[2*r - 1])
    return b"".join(even_blocks) + b"".join(odd_blocks)


def integerify(block: bytes) -> int:
    """RFC 7914 Section 5: interpret the final 64-octet chunk B[2*r-1] as little-endian."""
    raw = require_bytes(block, "block")
    if len(raw) < 64 or len(raw) % 64 != 0:
        raise ValueError("block length must be a positive multiple of 64 bytes")
    return int.from_bytes(raw[-64:], "little")


def validate_cost_and_block_size(cpu_memory_cost: int, block_size: int) -> None:
    """Validate RFC 7914 Section 5/6 constraints on N (cpu_memory_cost) and r (block_size)."""
    if type(block_size) is not int:
        raise TypeError("block_size must be an integer")
    if block_size < 1:
        raise ValueError("block_size must be a positive integer")
    if type(cpu_memory_cost) is not int:
        raise TypeError("cpu_memory_cost must be an integer")
    # RFC 7914: N must be > 1, a power of 2, and < 2^(128 * r / 8) = 2^(16 * r).
    if cpu_memory_cost <= 1 or (cpu_memory_cost & (cpu_memory_cost - 1)) != 0:
        raise ValueError("cpu_memory_cost must be a power of 2 greater than 1")
    if cpu_memory_cost.bit_length() > 16 * block_size:
        raise ValueError("cpu_memory_cost must be less than 2^(128 * block_size / 8)")


def scrypt_ro_mix(
        block_size: int,
        block: bytes,
        cpu_memory_cost: int,
        verbose: bool = False,
) -> bytes:
    """RFC 7914 Section 5: scryptROMix(r, B, N) -> B'.

    Memory-hard sequential function: stores N successive scryptBlockMix states
    in V[0..N-1], then performs N data-dependent lookups j = Integerify(X) mod N.
    """
    validate_cost_and_block_size(cpu_memory_cost, block_size)
    state = require_bytes(block, "block")
    if len(state) != 128 * block_size:
        raise ValueError(f"block length must be 128 * block_size ({128 * block_size} bytes)")

    if verbose:
        print(
            f"\nscryptROMix(r={block_size}, N={cpu_memory_cost}, "
            f"block_len={len(state)} bytes, memory={cpu_memory_cost * len(state)} bytes)"
        )
        print_bytes("Initial X = B", state)

    # Phase 1: Fill memory array V[0..N-1] sequentially.
    memory: list[bytes] = [b""] * cpu_memory_cost
    for step in range(cpu_memory_cost):
        memory[step] = state
        state = scrypt_block_mix(state, block_size)
    if verbose:
        print_bytes(f"After filling V[0..{cpu_memory_cost - 1}], X", state)

    # Phase 2: Pseudo-random memory lookups driven by Integerify(X) mod N.
    mask = cpu_memory_cost - 1  # Valid because N is a power of 2.
    sample_indices: list[int] = []
    for step in range(cpu_memory_cost):
        lookup_index = integerify(state) & mask
        if verbose and step < 8:
            sample_indices.append(lookup_index)
        state = scrypt_block_mix(xor_bytes(state, memory[lookup_index]), block_size)

    if verbose:
        preview = ", ".join(str(idx) for idx in sample_indices)
        suffix = ", ..." if cpu_memory_cost > 8 else ""
        print(f"First lookup indices j = Integerify(X) mod {cpu_memory_cost}: [{preview}{suffix}]")
        print_bytes("ROMix output B'", state)
    return state


def scrypt(
        password: HmacInput,
        salt: HmacInput,
        cpu_memory_cost: int,
        block_size: int,
        parallelization: int,
        dk_len: int = 64,
        verbose: bool = False,
) -> bytes:
    """RFC 7914 Section 6: scrypt(P, S, N, r, p, dkLen) -> DK.

    Uses our custom PBKDF2-HMAC-SHA256 from pbkdf2_demo.py (backed by hmac_demo.py
    and sha256_demo.py) together with Salsa20/8 Core, scryptBlockMix, and scryptROMix.
    """
    password_bytes = as_bytes(password, "password")
    salt_bytes = as_bytes(salt, "salt")
    validate_cost_and_block_size(cpu_memory_cost, block_size)

    if type(parallelization) is not int:
        raise TypeError("parallelization must be an integer")
    if parallelization < 1:
        raise ValueError("parallelization must be a positive integer")
    # RFC 7914 Section 6: p <= (2^32 - 1) * hLen / MFLen, where hLen=32, MFLen=128*r.
    block_len = 128 * block_size
    if parallelization * block_len > MAX_PBKDF2_BLOCKS * SHA256_HLEN:
        raise ValueError("parallelization * 128 * block_size exceeds PBKDF2 maximum output length")

    if type(dk_len) is not int:
        raise TypeError("dk_len must be an integer")
    if dk_len < 1:
        raise ValueError("dk_len must be a positive integer")
    if dk_len > MAX_PBKDF2_BLOCKS * SHA256_HLEN:
        raise ValueError("dk_len exceeds PBKDF2 maximum output length")

    if verbose:
        print(
            f"\nscrypt: N={cpu_memory_cost}, r={block_size}, p={parallelization}, "
            f"dkLen={dk_len} (ROMix RAM={cpu_memory_cost * block_len} bytes/lane)"
        )
        print_bytes("Password P", password_bytes)
        print_bytes("Salt S", salt_bytes)

    # Step 1: Initial expensive-salt expansion via PBKDF2-HMAC-SHA256 (c = 1).
    initial_blocks = pbkdf2(password_bytes, salt_bytes, 1, parallelization * block_len, algorithm="sha256")
    if verbose:
        print_bytes(f"Step 1: B = PBKDF2-HMAC-SHA256(P, S, 1, {parallelization * block_len})", initial_blocks)

    # Step 2: Apply scryptROMix independently to each 128*r-byte block B[0..p-1].
    mixed_blocks: list[bytes] = []
    for lane in range(parallelization):
        lane_input = initial_blocks[lane * block_len: (lane + 1) * block_len]
        if verbose:
            print(f"\n--- Step 2: Mixing lane B[{lane}] ---")
        mixed_blocks.append(scrypt_ro_mix(block_size, lane_input, cpu_memory_cost, verbose=verbose))
    mixed_salt = b"".join(mixed_blocks)

    # Step 3: Final key derivation via PBKDF2-HMAC-SHA256 (c = 1).
    derived_key = pbkdf2(password_bytes, mixed_salt, 1, dk_len, algorithm="sha256")
    if verbose:
        print_bytes("\nStep 3: Mixed B' = B'[0] || ... || B'[p-1]", mixed_salt)
        print_bytes(f"DK = PBKDF2-HMAC-SHA256(P, B', 1, {dk_len})", derived_key)
    return derived_key


def scrypt_hex(
        password: HmacInput,
        salt: HmacInput,
        cpu_memory_cost: int,
        block_size: int,
        parallelization: int,
        dk_len: int = 64,
        verbose: bool = False,
) -> str:
    """Hexadecimal is an output representation only."""
    return scrypt(
        password, salt, cpu_memory_cost, block_size, parallelization, dk_len=dk_len, verbose=verbose
    ).hex()


def reference_scrypt(
        password: HmacInput,
        salt: HmacInput,
        cpu_memory_cost: int,
        block_size: int,
        parallelization: int,
        dk_len: int = 64,
) -> Optional[bytes]:
    """Optional independent oracle (hashlib.scrypt or cryptography Scrypt).

    Never called by the construction. Returns None if neither backend is available.
    """
    password_bytes = as_bytes(password, "password")
    salt_bytes = as_bytes(salt, "salt")

    import hashlib

    if hasattr(hashlib, "scrypt"):
        maxmem = max(32 * 1024 * 1024, 128 * block_size * cpu_memory_cost * 2)
        return hashlib.scrypt(
            password_bytes,
            salt=salt_bytes,
            n=cpu_memory_cost,
            r=block_size,
            p=parallelization,
            maxmem=maxmem,
            dklen=dk_len,
        )

    try:
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    except ImportError:
        return None
    return Scrypt(
        salt=salt_bytes,
        length=dk_len,
        n=cpu_memory_cost,
        r=block_size,
        p=parallelization,
    ).derive(password_bytes)


def check_equal(actual: object, expected: object, label: str) -> None:
    """Explicit failures remain active when Python is run with -O."""
    if actual != expected:
        raise AssertionError(f"{label}\nExpected: {expected!r}\nActual:   {actual!r}")


def self_test(include_slow: bool = False) -> None:
    # RFC 7914 Section 8: Salsa20/8 Core test vector.
    salsa_input = bytes.fromhex(
        "7e 87 9a 21 4f 3e c9 86 7c a9 40 e6 41 71 8f 26"
        "ba ee 55 5b 8c 61 c1 b5 0d f8 46 11 6d cd 3b 1d"
        "ee 24 f3 19 df 9b 3d 85 14 12 1e 4b 5a c5 aa 32"
        "76 02 1d 29 09 c7 48 29 ed eb c6 8d b8 b8 c2 5e"
    )
    salsa_expected = bytes.fromhex(
        "a4 1f 85 9c 66 08 cc 99 3b 81 ca cb 02 0c ef 05"
        "04 4b 21 81 a2 fd 33 7d fd 7b 1c 63 96 68 2f 29"
        "b4 39 31 68 e3 c9 e6 bc fe 6b c5 b7 a0 6d 96 ba"
        "e4 24 cc 10 2c 91 74 5c 24 ad 67 3d c7 61 8f 81"
    )
    check_equal(salsa20_8_core(salsa_input), salsa_expected, "RFC 7914 Section 8 Salsa20/8 Core")
    print("PASS: RFC 7914 Section 8 Salsa20/8 Core test vector")

    # RFC 7914 Section 9: scryptBlockMix (r = 1) test vector.
    bm_input = bytes.fromhex(
        "f7 ce 0b 65 3d 2d 72 a4 10 8c f5 ab e9 12 ff dd"
        "77 76 16 db bb 27 a7 0e 82 04 f3 ae 2d 0f 6f ad"
        "89 f6 8f 48 11 d1 e8 7b cc 3b d7 40 0a 9f fd 29"
        "09 4f 01 84 63 95 74 f3 9a e5 a1 31 52 17 bc d7"
        "89 49 91 44 72 13 bb 22 6c 25 b5 4d a8 63 70 fb"
        "cd 98 43 80 37 46 66 bb 8f fc b5 bf 40 c2 54 b0"
        "67 d2 7c 51 ce 4a d5 fe d8 29 c9 0b 50 5a 57 1b"
        "7f 4d 1c ad 6a 52 3c da 77 0e 67 bc ea af 7e 89"
    )
    bm_expected = bytes.fromhex(
        "a4 1f 85 9c 66 08 cc 99 3b 81 ca cb 02 0c ef 05"
        "04 4b 21 81 a2 fd 33 7d fd 7b 1c 63 96 68 2f 29"
        "b4 39 31 68 e3 c9 e6 bc fe 6b c5 b7 a0 6d 96 ba"
        "e4 24 cc 10 2c 91 74 5c 24 ad 67 3d c7 61 8f 81"
        "20 ed c9 75 32 38 81 a8 05 40 f6 4c 16 2d cd 3c"
        "21 07 7c fe 5f 8d 5f e2 b1 a4 16 8f 95 36 78 b7"
        "7d 3b 3d 80 3b 60 e4 ab 92 09 96 e5 9b 4d 53 b6"
        "5d 2a 22 58 77 d5 ed f5 84 2c b9 f1 4e ef e4 25"
    )
    check_equal(scrypt_block_mix(bm_input, 1), bm_expected, "RFC 7914 Section 9 scryptBlockMix")
    check_equal(scrypt_block_mix(bm_input), bm_expected, "RFC 7914 Section 9 scryptBlockMix (inferred r)")
    print("PASS: RFC 7914 Section 9 scryptBlockMix test vector")

    # RFC 7914 Section 10: scryptROMix (r = 1, N = 16) test vector.
    romix_expected = bytes.fromhex(
        "79 cc c1 93 62 9d eb ca 04 7f 0b 70 60 4b f6 b6"
        "2c e3 dd 4a 96 26 e3 55 fa fc 61 98 e6 ea 2b 46"
        "d5 84 13 67 3b 99 b0 29 d6 65 c3 57 60 1f b4 26"
        "a0 b2 f4 bb a2 00 ee 9f 0a 43 d1 9b 57 1a 9c 71"
        "ef 11 42 e6 5d 5a 26 6f dd ca 83 2c e5 9f aa 7c"
        "ac 0b 9c f1 be 2b ff ca 30 0d 01 ee 38 76 19 c4"
        "ae 12 fd 44 38 f2 03 a0 e4 e1 c4 7e c3 14 86 1f"
        "4e 90 87 cb 33 39 6a 68 73 e8 f9 d2 53 9a 4b 8e"
    )
    check_equal(scrypt_ro_mix(1, bm_input, 16), romix_expected, "RFC 7914 Section 10 scryptROMix")
    print("PASS: RFC 7914 Section 10 scryptROMix test vector")

    # RFC 7914 Section 12: scrypt Vector 1 (N=16, r=1, p=1, dkLen=64).
    vector1_expected = (
        "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442"
        "fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
    )
    check_equal(scrypt_hex(b"", b"", 16, 1, 1, 64), vector1_expected, "RFC 7914 Section 12 Vector 1")
    print("PASS: RFC 7914 Section 12 scrypt Vector 1 (N=16, r=1, p=1)")

    if include_slow:
        # RFC 7914 Section 12: Vector 2 (N=1024, r=8, p=16) and Vector 3 (N=16384, r=8, p=1).
        # Vector 4 (N=1048576, 1 GiB RAM) is omitted as impractical in pure Python.
        vector2_expected = (
            "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162"
            "2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640"
        )
        check_equal(
            scrypt_hex(b"password", b"NaCl", 1024, 8, 16, 64),
            vector2_expected,
            "RFC 7914 Section 12 Vector 2",
        )
        print("PASS: RFC 7914 Section 12 scrypt Vector 2 (N=1024, r=8, p=16)")

        vector3_expected = (
            "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2"
            "d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"
        )
        check_equal(
            scrypt_hex(b"pleaseletmein", b"SodiumChloride", 16384, 8, 1, 64),
            vector3_expected,
            "RFC 7914 Section 12 Vector 3",
        )
        print("PASS: RFC 7914 Section 12 scrypt Vector 3 (N=16384, r=8, p=1)")

    # Parameter combinations, UTF-8, bytearray immutability, prefix property, and oracle check.
    oracle_checked = 0
    cases = (
        (b"password", b"NaCl", 16, 1, 1, 32),
        (b"password", b"NaCl", 16, 2, 1, 32),
        (b"password", b"NaCl", 16, 2, 3, 48),
        (b"password", b"NaCl", 32, 4, 2, 64),
        (b"pass\x00word", b"sa\x00lt", 8, 3, 2, 1),
        ("口令 🔐", "盐值", 16, 2, 2, 33),
    )
    for password, salt, cpu_memory_cost, block_size, parallelization, dk_len in cases:
        derived_key = scrypt(password, salt, cpu_memory_cost, block_size, parallelization, dk_len)
        label = f"N={cpu_memory_cost}, r={block_size}, p={parallelization}, dkLen={dk_len}"
        check_equal(len(derived_key), dk_len, f"length {label}")
        oracle = reference_scrypt(password, salt, cpu_memory_cost, block_size, parallelization, dk_len)
        if oracle is not None:
            check_equal(derived_key, oracle, f"oracle {label}")
            oracle_checked += 1

    # Prefix property: shorter dkLen is an exact prefix of longer dkLen.
    long_dk = scrypt(b"prefix-pw", b"prefix-salt", 16, 2, 2, 70)
    short_dk = scrypt(b"prefix-pw", b"prefix-salt", 16, 2, 2, 19)
    check_equal(short_dk, long_dk[:19], "dkLen prefix property")

    # Caller-owned bytearrays must remain unchanged.
    pw_ba = bytearray(b"pw-bytes")
    salt_ba = bytearray(b"salt-bytes")
    check_equal(
        scrypt(pw_ba, salt_ba, 16, 1, 2, 32),
        scrypt(b"pw-bytes", b"salt-bytes", 16, 1, 2, 32),
        "bytearray equivalence",
    )
    check_equal((pw_ba, salt_ba), (bytearray(b"pw-bytes"), bytearray(b"salt-bytes")), "input preservation")
    if oracle_checked:
        print(f"PASS: {oracle_checked} parameter-matrix checks against independent scrypt oracle")
    else:
        print("PASS: parameter-matrix, prefix, UTF-8, and bytearray checks (no external scrypt oracle installed)")

    # Verbose trace verification.
    import io
    from contextlib import redirect_stdout

    trace = io.StringIO()
    with redirect_stdout(trace):
        traced = scrypt(b"", b"", 16, 1, 1, 64, verbose=True)
    check_equal(traced.hex(), vector1_expected, "verbose result")
    trace_text = trace.getvalue()
    for marker in ("Step 1:", "scryptROMix", "Integerify(X) mod 16", "Step 3:", "DK = PBKDF2-HMAC-SHA256"):
        check_equal(marker in trace_text, True, f"trace {marker}")

    # Invalid input checks (RFC 7914 parameter constraints).
    invalid_calls = (
        (lambda: salsa20_8_core(b"short"), ValueError),
        (lambda: salsa20_8_core("not-bytes"), TypeError),
        (lambda: scrypt_block_mix(b"short"), ValueError),
        (lambda: scrypt_block_mix(bytes(128), 2), ValueError),
        (lambda: scrypt_block_mix(bytes(128), 0), ValueError),
        (lambda: scrypt_block_mix(bytes(128), True), TypeError),
        (lambda: integerify(bytes(32)), ValueError),
        (lambda: scrypt_ro_mix(1, bytes(128), 1), ValueError),
        (lambda: scrypt_ro_mix(1, bytes(128), 15), ValueError),
        (lambda: scrypt_ro_mix(1, bytes(64), 16), ValueError),
        (lambda: scrypt(None, b"s", 16, 1, 1, 32), TypeError),
        (lambda: scrypt(b"p", 123, 16, 1, 1, 32), TypeError),
        (lambda: scrypt(b"p", b"s", 1, 1, 1, 32), ValueError),
        (lambda: scrypt(b"p", b"s", 12, 1, 1, 32), ValueError),
        (lambda: scrypt(b"p", b"s", True, 1, 1, 32), TypeError),
        (lambda: scrypt(b"p", b"s", 1 << 16, 1, 1, 32), ValueError),
        (lambda: scrypt(b"p", b"s", 16, 0, 1, 32), ValueError),
        (lambda: scrypt(b"p", b"s", 16, True, 1, 32), TypeError),
        (lambda: scrypt(b"p", b"s", 16, 1, 0, 32), ValueError),
        (lambda: scrypt(b"p", b"s", 16, 1, True, 32), TypeError),
        (lambda: scrypt(b"p", b"s", 16, 1, (1 << 30), 32), ValueError),
        (lambda: scrypt(b"p", b"s", 16, 1, 1, 0), ValueError),
        (lambda: scrypt(b"p", b"s", 16, 1, 1, True), TypeError),
        (lambda: scrypt(b"p", b"s", 16, 1, 1, MAX_PBKDF2_BLOCKS * SHA256_HLEN + 1), ValueError),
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
    parser = argparse.ArgumentParser(description="RFC 7914 scrypt using local custom PBKDF2 and HMAC")
    parser.add_argument("--password", default="password", help="UTF-8 password")
    parser.add_argument("--salt", help="UTF-8 salt (default: generate 16 random bytes)")
    parser.add_argument(
        "--cost", "--n", dest="cpu_memory_cost", type=int, default=16,
        help="CPU/memory cost N (power of 2 > 1; default: 16)",
    )
    parser.add_argument(
        "--block-size", "--r", dest="block_size", type=int, default=1,
        help="Block size parameter r (default: 1)",
    )
    parser.add_argument(
        "--parallelization", "--p", dest="parallelization", type=int, default=1,
        help="Parallelization parameter p (default: 1)",
    )
    parser.add_argument("--dk-len", type=int, default=64, help="Derived key length in bytes (default: 64)")
    parser.add_argument("--quiet", action="store_true", help="Hide intermediate bytes")
    parser.add_argument("--self-test", action="store_true", help="Run RFC 7914 vectors and edge cases")
    parser.add_argument("--slow", action="store_true", help="With --self-test, also run RFC 7914 Vectors 2 and 3")
    args = parser.parse_args()

    if args.self_test:
        self_test(include_slow=args.slow)
        return

    print("scrypt: PBKDF2-HMAC-SHA256 -> p lanes of scryptROMix(Salsa20/8) -> PBKDF2-HMAC-SHA256")
    print("Teaching demo: default N=16, r=1, p=1 is tiny and the trace exposes secrets; do not use in production.")
    password = args.password.encode("utf-8")
    salt = secrets.token_bytes(16) if args.salt is None else args.salt.encode("utf-8")

    derived_key = scrypt(
        password,
        salt,
        args.cpu_memory_cost,
        args.block_size,
        args.parallelization,
        dk_len=args.dk_len,
        verbose=not args.quiet,
    )
    expected = reference_scrypt(
        password,
        salt,
        args.cpu_memory_cost,
        args.block_size,
        args.parallelization,
        dk_len=args.dk_len,
    )
    if expected is not None:
        check_equal(derived_key, expected, "library verification")
        suffix = " (matches independent scrypt oracle)"
    else:
        suffix = ""
    print(
        f"scrypt (N={args.cpu_memory_cost}, r={args.block_size}, p={args.parallelization}, "
        f"{args.dk_len} bytes): {derived_key.hex()}{suffix}"
    )


if __name__ == "__main__":
    main()
