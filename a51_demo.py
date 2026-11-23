"""A5/1 teaching demo: three shift registers with majority-controlled clocks.

Run: python3 a51_demo.py
References:
    https://en.wikipedia.org/wiki/A5/1
    https://mtlin.org/article/a51.html (Briceno/Goldberg/Wagner test vector)

Educational only: A5/1 is broken and provides no message authentication.
This implements the cipher core, not GSM framing or session-key derivation.
The frame input is the raw 22-bit initialization value (COUNT), not a GSM
absolute frame number requiring conversion. Key bytes are consumed in order,
least-significant bit first within each byte. Output bits are chronological.

Learning takeaways:

1. A5/1 is a GSM (2G) stream cipher for the phone-to-base-station radio link,
   not end-to-end encryption between callers. Encryption and decryption both
   XOR data with the same keystream: (plaintext XOR stream) XOR stream = plaintext.

2. The three linear-feedback shift registers hold 19, 22, and 23 bits.
   Feedback is the XOR of selected register bits. During keystream generation,
   the clock-control bits vote: only registers agreeing with the majority
   advance, so two or three registers move per step. XOR of their highest
   bits AFTER that step supplies one output bit.

3. For each key/frame input, start with zero registers, load the 64 key bits
   and 22 frame bits while clocking all registers, then perform 100 majority-
   controlled warm-up steps without output. Generate 228 consecutive bits:
   the first 114 for A->B and the next 114 for B->A. Do not reset between halves.
   The 114-bit length matches the two 57-bit payload groups in a GSM normal burst.

4. Direction assignments are shared, not relative to whoever calls the function.
   A encrypts outgoing data with the first half; B decrypts it with that same
   half. B encrypts outgoing data with the second half; A decrypts it with that
   half. Both endpoints reproduce both halves from the same key/frame input.

5. Traffic need not be balanced. An unused half is discarded, not reassigned to
   the other direction or saved for later. Larger data spans multiple bursts.
   After producing both halves, the register state can be discarded. Initialize
   fresh registers for the next frame input; the session key can remain the same.
   Frame values follow protocol timing, not an application-message counter.
   This demo does not implement a packet-data upload protocol such as GPRS.

6. Reusing a key/frame input reproduces the same keystream. Never encrypt two
   different plaintexts with the same directional stream: XORing the ciphertexts
   would reveal the XOR of the plaintexts. Discard unused keystream, not the key.

7. Register lists store low-position bits first, but output lists store bits in
   time order. pack_bits places the first output bit in the MSB of a byte:
   [b1, ..., b8] becomes b1b2b3b4b5b6b7b8, written MSB to LSB. Thus it shifts by
   7 - index % 8, not index % 8. Each 114-bit half packs into 15 bytes with six
   unused zero bits at the end; these padding bits are not extra keystream.

8. Key space, state space, and period are different concepts. A 64-bit key has
   2**64 possible values, and the registers have 2**64 possible bit patterns;
   neither fact establishes A5/1's period or a 64-bit security level. A suitable
   n-bit LFSR clocked regularly has period 2**n - 1 from a nonzero state, but
   A5/1's irregular clocking prevents simply combining those individual periods.
   Only 228 output bits are used per initialization, so an enormous period is
   not needed just to avoid a cycle within that output. Resisting state recovery
   and attacks across frames is the harder problem. Even a long-period LFSR can
   be predictable; a long period alone does not make a cipher secure.
"""

from typing import List, Tuple

KEY_BYTES = 8
FRAME_BITS = 22
BURST_BITS = 114  # Two successive bursts, one for each direction.
WARMUP_CLOCKS = 100
REGISTER_LENGTHS = (19, 22, 23)
FEEDBACK_TAPS = ((13, 16, 17, 18), (20, 21), (7, 20, 21, 22))
CLOCK_POSITIONS = (8, 10, 10)


def clock_register(register: List[int], taps: Tuple[int, ...]) -> None:
    """Shift a register in place; index zero is the incoming/low bit."""
    feedback = 0
    for position in taps:
        feedback ^= register[position]
    # Compute feedback BEFORE shifting. The last (highest) bit falls off.
    register[:] = [feedback] + register[:-1]


def clock_registers(registers: List[List[int]], use_majority: bool) -> None:
    """Clock all registers during loading, or the majority-selected ones."""
    clock_bits = [register[position]
                  for register, position in zip(registers, CLOCK_POSITIONS)]
    majority = 1 if sum(clock_bits) >= 2 else 0
    # Snapshot the clock bits first: the vote uses the state BEFORE any shifts.
    # At least two registers advance; the third either advances or stays put.
    for index, register in enumerate(registers):
        if not use_majority or clock_bits[index] == majority:
            clock_register(register, FEEDBACK_TAPS[index])


def show_state(label: str, registers: List[List[int]]) -> None:
    """Display high bits on the left, although lists store low bits first."""
    print(label)
    for index, register in enumerate(registers):
        print(f"  R{index + 1}: {''.join(str(bit) for bit in reversed(register))}")


def a5_1_keystream(key: bytes, frame: int, verbose: bool = False
                   ) -> Tuple[List[int], List[int]]:
    """Return two 114-bit lists, A->B then B->A, for one key/frame pair."""
    if not isinstance(key, bytes):
        raise TypeError("Key must be bytes")
    if len(key) != KEY_BYTES:
        raise ValueError("A5/1 requires exactly 8 key bytes")
    if type(frame) is not int:
        raise TypeError("Frame value must be an integer")
    if not 0 <= frame < (1 << FRAME_BITS):
        raise ValueError("Frame value must fit in 22 bits")

    registers = [[0] * length for length in REGISTER_LENGTHS]
    key_bits = [(byte >> position) & 1 for byte in key for position in range(8)]
    frame_bits = [(frame >> position) & 1 for position in range(FRAME_BITS)]
    for label, input_bits in (("After key loading", key_bits),
                              ("After frame loading", frame_bits)):
        for input_bit in input_bits:
            clock_registers(registers, use_majority=False)
            # Inject the SAME bit into all three registers after clocking.
            for register in registers:
                register[0] ^= input_bit
        if verbose:
            show_state(label, registers)

    for _ in range(WARMUP_CLOCKS):
        clock_registers(registers, use_majority=True)
    if verbose:
        show_state("After 100 warm-up clocks (no output)", registers)

    output = []
    for bit_index in range(2 * BURST_BITS):
        clock_registers(registers, use_majority=True)
        # Output is XOR of the three highest bits AFTER the clock.
        output_bit = registers[0][-1] ^ registers[1][-1] ^ registers[2][-1]
        output.append(output_bit)
        if verbose and bit_index < 8:
            show_state(f"Output bit {bit_index}: {output_bit}", registers)
    # Do not reset or warm up again between directions.
    return output[:BURST_BITS], output[BURST_BITS:]


def pack_bits(bits: List[int]) -> bytes:
    """Pack chronological bits MSB-first; unused low bits in the last byte are 0."""
    packed = bytearray((len(bits) + 7) // 8)
    for index, bit in enumerate(bits):
        if type(bit) is not int or bit not in (0, 1):
            raise ValueError("Each bit must be integer 0 or 1")
        packed[index // 8] |= bit << (7 - index % 8)
    return bytes(packed)


def main() -> None:
    key = bytes.fromhex("1223456789abcdef")
    frame = 0x134
    print("A5/1 teaching demo: insecure for real-world use")
    print("Key:", key.hex(), "Frame input:", hex(frame))
    forward, reverse = a5_1_keystream(key, frame, verbose=True)
    # Published pedagogical vector, not a newly generated expected result.
    expected = ("534eaa582fe8151ab6e1855a728c00", "24fd35a35d5fb6526d32f906df1ac0")
    for direction, stream, reference in zip(("A->B", "B->A"), (forward, reverse), expected):
        actual = pack_bits(stream).hex()
        print(f"{direction} keystream: {actual}")
        if actual != reference:
            raise AssertionError(f"{direction} does not match the published vector")
    print("Published vector: PASS (114 bits each; final 6 packed bits are padding)")

    # Stream-cipher encryption and decryption both XOR with the same keystream.
    # Keep the example at bit level: a GSM burst is not a whole number of bytes.
    plaintext = [index % 2 for index in range(BURST_BITS)]
    ciphertext = [bit ^ mask for bit, mask in zip(plaintext, forward)]
    recovered = [bit ^ mask for bit, mask in zip(ciphertext, forward)]
    print("Plaintext burst:", pack_bits(plaintext).hex())
    print("Ciphertext burst:", pack_bits(ciphertext).hex())
    print("Recovered burst:", pack_bits(recovered).hex())
    if recovered != plaintext:
        raise AssertionError("Round trip failed")
    print("Round trip: PASS")
    # Reinitializing with the same key/frame repeats the stream. Never use that
    # stream to protect a second plaintext; XOR would expose their relationship.


if __name__ == "__main__":
    main()
