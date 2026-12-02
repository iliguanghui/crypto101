"""DSA/SHA-256 teaching demo with deterministic RFC 6979 signing.

Run: python3 dsa_demo.py
References:
    https://en.wikipedia.org/wiki/Digital_Signature_Algorithm
    https://www.rfc-editor.org/rfc/rfc6979.html

Uses only standard-library SHA-256, HMAC and secure random key generation.
Generates fresh 3072/256-bit teaching parameters p, q, g on each run.
Parameter generation uses probable primes, not the FIPS seed/provenance procedure.
Signing APIs accept a (p, q, g) tuple; use generated or independently validated
prime parameters. Structural checks alone do not prove primality.
DSA signs messages, not encrypts them. Signatures are integer pairs (r, s),
not DER-encoded bytes. The public key must be authenticated separately.

Educational only: this is not a production implementation. Python's
integer operations are not constant-time. Verbose output exposes the secret
nonce k, which reveals the private key when combined with the signature!
Deterministic signing needs no fresh randomness, but key generation still does.
"""

from hashlib import sha256, new as new_hash
from hmac import digest as hmac_digest
from secrets import randbelow, randbits
from typing import Iterator, Tuple

from rsa_oaep_demo import is_probable_prime

# p is a 3072-bit prime; q is a 256-bit prime divisor of p-1.
FIELD_BITS = 3072
ORDER_BITS = 256
Parameters = Tuple[int, int, int]  # (prime p, subgroup order q, generator g)


def validate_parameters(parameters: Parameters) -> None:
    """Check structure; callers must obtain p and q from a trusted prime source."""
    if not isinstance(parameters, tuple) or len(parameters) != 3:
        raise TypeError("Parameters must be a (p, q, g) tuple")
    field_prime, subgroup_order, generator = parameters
    if any(type(value) is not int for value in parameters):
        raise TypeError("Domain parameters must be integers")
    if not 2 < subgroup_order < field_prime or subgroup_order % 2 == 0 or field_prime % 2 == 0:
        raise ValueError("Expected odd p > q > 2")
    if (field_prime - 1) % subgroup_order or not 1 < generator < field_prime:
        raise ValueError("Require q dividing p-1 and 1 < g < p")
    if pow(generator, subgroup_order, field_prime) != 1:
        raise ValueError("Generator must belong to the order-q subgroup")


def generate_parameters(verbose: bool = False) -> Parameters:
    """Generate probable primes q and p = multiplier*q + 1, then an order-q g."""
    while True:
        subgroup_order = randbits(ORDER_BITS) | (1 << (ORDER_BITS - 1)) | 1
        if is_probable_prime(subgroup_order):
            break
    if verbose:
        print("Fresh q:", hex(subgroup_order), flush=True)
    # Find the inclusive multiplier interval giving exactly FIELD_BITS bits.
    minimum = ((1 << (FIELD_BITS - 1)) - 1 + subgroup_order - 1) // subgroup_order
    maximum = ((1 << FIELD_BITS) - 2) // subgroup_order
    # q is odd, so use an even multiplier to make p odd.
    minimum += minimum % 2
    attempts = 0
    while True:
        multiplier = minimum + 2 * randbelow((maximum - minimum) // 2 + 1)
        field_prime = multiplier * subgroup_order + 1
        attempts += 1
        if is_probable_prime(field_prime):
            break
    # Exponentiation projects h into the subgroup of order q. Since q is
    # prime, any resulting element other than 1 has exactly order q.
    while True:
        source = 2 + randbelow(field_prime - 3)
        generator = pow(source, (field_prime - 1) // subgroup_order, field_prime)
        if generator != 1:
            break
    if verbose:
        print("Candidates tried for p:", attempts)
        print("Fresh p:", hex(field_prime))
        print("Fresh g:", hex(generator))
    return field_prime, subgroup_order, generator


def bits_to_int(data: bytes, subgroup_order: int) -> int:
    """RFC bits2int: retain the LEFTMOST q-length bits, not the low bits."""
    return int.from_bytes(data, "big") >> max(0, len(data) * 8 - subgroup_order.bit_length())


def validate_private_key(private_key: int, subgroup_order: int) -> None:
    if type(private_key) is not int:
        raise TypeError("Private key must be an integer")
    if not 1 <= private_key < subgroup_order:
        raise ValueError("Private key must satisfy 1 <= x < q")


def generate_key(parameters: Parameters) -> Tuple[int, int]:
    """Return (private x, public y), with y = g**x mod p."""
    validate_parameters(parameters)
    field_prime, subgroup_order, generator = parameters
    private_key = 1 + randbelow(subgroup_order - 1)
    return private_key, pow(generator, private_key, field_prime)


def nonce_candidates(private_key: int, message_hash: bytes, subgroup_order: int,
                     hash_name: str = "sha256") -> Iterator[int]:
    """RFC 6979 section 3.2; hash_name must match the message hash algorithm."""
    validate_private_key(private_key, subgroup_order)
    hash_length = new_hash(hash_name).digest_size
    if not isinstance(message_hash, bytes) or len(message_hash) != hash_length:
        raise ValueError(f"Expected a {hash_length}-byte {hash_name} digest")
    # int2octets(x) || bits2octets(H(message)); the latter truncates THEN
    # reduces modulo q, and both integers use fixed-width big-endian encoding.
    order_bytes = (subgroup_order.bit_length() + 7) // 8
    seed = (private_key.to_bytes(order_bytes, "big")
            + (bits_to_int(message_hash, subgroup_order) % subgroup_order).to_bytes(order_bytes, "big"))
    hmac_key = bytes(hash_length)  # RFC K: internal HMAC key, not the DSA private key.
    value = b"\x01" * hash_length  # RFC V: evolving HMAC output.
    for separator in (b"\x00", b"\x01"):
        hmac_key = hmac_digest(hmac_key, value + separator + seed, hash_name)
        value = hmac_digest(hmac_key, value, hash_name)
    while True:
        candidate_bytes = b""
        while len(candidate_bytes) < order_bytes:
            value = hmac_digest(hmac_key, value, hash_name)
            candidate_bytes += value
        candidate = bits_to_int(candidate_bytes, subgroup_order)
        # Reject out-of-range candidates rather than using % q, which biases k.
        if 1 <= candidate < subgroup_order:
            yield candidate
        # Also reached when signing asks for another k because r or s was zero.
        hmac_key = hmac_digest(hmac_key, value + b"\x00", hash_name)
        value = hmac_digest(hmac_key, value, hash_name)


def dsa_sign(message: bytes, private_key: int, parameters: Parameters,
             verbose: bool = False) -> Tuple[int, int]:
    """Return deterministic (r, s); the same key/message gives the same result."""
    if not isinstance(message, bytes):
        raise TypeError("Message must be bytes")
    validate_parameters(parameters)
    field_prime, subgroup_order, generator = parameters
    validate_private_key(private_key, subgroup_order)
    message_hash = sha256(message).digest()
    hash_integer = bits_to_int(message_hash, subgroup_order)
    for nonce in nonce_candidates(private_key, message_hash, subgroup_order):
        first_component = pow(generator, nonce, field_prime) % subgroup_order
        inverse_nonce = pow(nonce, -1, subgroup_order)
        second_component = (inverse_nonce * (hash_integer + private_key * first_component)) % subgroup_order
        if first_component == 0 or second_component == 0:
            continue  # DSA requires both components in 1..q-1.
        if verbose:
            print("SHA-256:", message_hash.hex())
            print("Truncated hash z:", hex(hash_integer))
            print("Secret nonce k (teaching only):", hex(nonce))
            print("k inverse modulo q:", hex(inverse_nonce))
            print("r = (g**k mod p) mod q:", hex(first_component))
            print("s = k^-1 * (z + x*r) mod q:", hex(second_component))
        return first_component, second_component
    raise RuntimeError("Nonce generator unexpectedly exhausted")


def dsa_verify(message: bytes, signature: Tuple[int, int], public_key: int,
               parameters: Parameters, verbose: bool = False) -> bool:
    """Check a signature; bad keys/argument types raise, bad signatures return False."""
    if not isinstance(message, bytes):
        raise TypeError("Message must be bytes")
    validate_parameters(parameters)
    field_prime, subgroup_order, generator = parameters
    if type(public_key) is not int:
        raise TypeError("Public key must be an integer")
    # Exclude the identity and require membership in the order-q subgroup.
    if not 1 < public_key < field_prime or pow(public_key, subgroup_order, field_prime) != 1:
        raise ValueError("Invalid DSA public key")
    if not isinstance(signature, tuple) or len(signature) != 2:
        return False
    if any(type(component) is not int or not 1 <= component < subgroup_order
           for component in signature):
        return False
    first_component, second_component = signature
    hash_integer = bits_to_int(sha256(message).digest(), subgroup_order)
    inverse_signature = pow(second_component, -1, subgroup_order)
    message_exponent = hash_integer * inverse_signature % subgroup_order
    public_exponent = first_component * inverse_signature % subgroup_order
    recovered = ((pow(generator, message_exponent, field_prime)
                  * pow(public_key, public_exponent, field_prime)) % field_prime) % subgroup_order
    # y=g**x, so g**u1 * y**u2 = g**((z+x*r)/s) = g**k in the subgroup.
    if verbose:
        print("w = s^-1 mod q:", hex(inverse_signature))
        print("u1 = z*w mod q:", hex(message_exponent))
        print("u2 = r*w mod q:", hex(public_exponent))
        print("v = (g**u1 * y**u2 mod p) mod q:", hex(recovered))
    return recovered == first_component


def main() -> None:
    print("Generating fresh DSA teaching parameters...", flush=True)
    parameters = generate_parameters(verbose=True)
    private_key, public_key = generate_key(parameters)
    message = b"Hello, DSA!"
    print("Private x (teaching only):", hex(private_key))
    print("Public y:", hex(public_key))
    signature = dsa_sign(message, private_key, parameters, verbose=True)
    print("Original verifies:", dsa_verify(message, signature, public_key, parameters, verbose=True))
    print("Changed message verifies:", dsa_verify(message + b"!", signature, public_key, parameters))


if __name__ == "__main__":
    main()
