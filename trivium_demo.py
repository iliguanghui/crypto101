"""Trivium stream cipher teaching demo. Run: python3 trivium_demo.py

References:
    https://en.wikipedia.org/wiki/Trivium_(cipher)
    https://www.ecrypt.eu.org/stream/p3ciphers/trivium/trivium_p3.pdf
    https://github.com/bmkessler/trivium/blob/master/trivium-80.80.test-vectors

An 80-bit key and 80-bit IV initialize 288 state bits. Unlike A5/1, all three
registers advance every step; AND terms make their feedback nonlinear.
After 1152 warm-up steps, each step produces one keystream bit. Encryption
and decryption both XOR data with that stream. No authentication is provided.

Byte convention: consume key/IV bytes in order, LSB first within each byte;
pack output LSB first too. State index 0 is specification bit s1, not a
numeric significance designation. Each API call starts a NEW stream; calling
it repeatedly on chunks does not continue a previous stream. Never reuse a
key/IV pair for different plaintexts. The IV may be public.

Educational only: the 80-bit key is not a modern security target. Verbose
output exposes internal state. This code is deliberately not optimized.
"""

from typing import List

KEY_BYTES = 10
IV_BYTES = 10
STATE_BITS = 288
WARMUP_STEPS = 4 * STATE_BITS
MAX_STREAM_BYTES = (1 << 64) // 8  # At most 2**64 output bits per key/IV.


def step(state: List[int]) -> int:
    """Return one output bit and update the 288-bit state in place."""
    # Specification positions are 1-based; Python indices are one smaller.
    first_tap = state[65] ^ state[92]
    second_tap = state[161] ^ state[176]
    third_tap = state[242] ^ state[287]
    output_bit = first_tap ^ second_tap ^ third_tap

    # All feedback uses the OLD state. AND is the nonlinear operation;
    # XOR alone would give a linear system that is easier to reconstruct.
    first_feedback = first_tap ^ (state[90] & state[91]) ^ state[170]
    second_feedback = second_tap ^ (state[174] & state[175]) ^ state[263]
    third_feedback = third_tap ^ (state[285] & state[286]) ^ state[68]
    # Three registers of lengths 93, 84, 111 feed each other in a cycle.
    state[:] = ([third_feedback] + state[:92]
                + [first_feedback] + state[93:176]
                + [second_feedback] + state[177:287])
    return output_bit


def show_state(label: str, state: List[int]) -> None:
    """Display each register in specification order, lowest index first."""
    print(label)
    for name, bits in (("s1..s93", state[:93]), ("s94..s177", state[93:177]),
                       ("s178..s288", state[177:])):
        print(f"  {name}: {''.join(str(bit) for bit in bits)}")


def initialize_state(key: bytes, iv: bytes, verbose: bool = False) -> List[int]:
    """Load key/IV and discard 1152 output bits to mix the state."""
    for name, value, length in (("Key", key, KEY_BYTES), ("IV", iv, IV_BYTES)):
        if not isinstance(value, bytes):
            raise TypeError(f"{name} must be bytes")
        if len(value) != length:
            raise ValueError(f"{name} must contain exactly {length} bytes")
    state = [0] * STATE_BITS
    state[:80] = [(byte >> bit) & 1 for byte in key for bit in range(8)]
    state[93:173] = [(byte >> bit) & 1 for byte in iv for bit in range(8)]
    state[285:288] = [1, 1, 1]  # Prevent the all-zero initial state.
    if verbose:
        show_state("Loaded state (before warm-up)", state)
    for index in range(WARMUP_STEPS):
        step(state)  # Discard output; warm-up bits must not encrypt data.
        if verbose and (index + 1) % STATE_BITS == 0:
            show_state(f"After {index + 1} warm-up steps", state)
    return state


def trivium_keystream(key: bytes, iv: bytes, length: int,
                     verbose: bool = False) -> bytes:
    """Generate length bytes from the beginning of a fresh key/IV stream."""
    if type(length) is not int:
        raise TypeError("Length must be an integer")
    if not 0 <= length <= MAX_STREAM_BYTES:
        raise ValueError("Length must be between 0 and 2**61 bytes")
    state = initialize_state(key, iv, verbose)
    output = bytearray()
    for byte_index in range(length):
        output_byte = 0
        for bit_index in range(8):
            output_bit = step(state)
            output_byte |= output_bit << bit_index
            if verbose and byte_index == 0:
                print(f"Output bit {bit_index}: {output_bit}")
        output.append(output_byte)
    if verbose:
        print("Keystream:", output.hex())
    return bytes(output)


def trivium(data: bytes, key: bytes, iv: bytes, verbose: bool = False) -> bytes:
    """Encrypt/decrypt one complete byte string, including an empty string."""
    if not isinstance(data, bytes):
        raise TypeError("Data must be bytes")
    stream = trivium_keystream(key, iv, len(data), verbose)
    return bytes(value ^ mask for value, mask in zip(data, stream))


def main() -> None:
    # Fixed inputs are for reproducible teaching output, not real key generation.
    # The linked vector file displays key/IV bits in reverse order relative
    # to this API. Its key 8000...0000 maps to API bytes 0000...0001 (s80=1).
    # Reverse all 80 input bits when importing that file; output bytes agree.
    key = bytes.fromhex("00000000000000000001")
    iv = bytes(IV_BYTES)
    print("Trivium teaching demo")
    print("Key:", key.hex(), "IV:", iv.hex())
    stream = trivium_keystream(key, iv, 64, verbose=True)
    # eSTREAM 80-bit key / 80-bit IV, set 1, vector 0, first 64 bytes.
    expected = bytes.fromhex(
        "38EB86FF730D7A9CAF8DF13A4420540D"
        "BB7B651464C87501552041C249F29A64"
        "D2FBF515610921EBE06C8F92CECF7F80"
        "98FF20CCCC6A62B97BE8EF7454FC80F9")
    if stream != expected:
        raise AssertionError("Published keystream vector failed")
    print("Published vector: PASS")
    message = b"Hello, Trivium!"
    ciphertext = trivium(message, key, iv)
    recovered = trivium(ciphertext, key, iv)
    print("Plaintext:", message)
    print("Ciphertext:", ciphertext.hex())
    print("Recovered:", recovered)
    if recovered != message:
        raise AssertionError("Round trip failed")
    print("Round trip: PASS")


if __name__ == "__main__":
    main()
