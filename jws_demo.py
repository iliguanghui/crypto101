"""Readable JSON Web Token (JWT, RFC 7519) using this project's local crypto primitives.

RFC 7519 (JWT), RFC 7515 (JWS), RFC 7518 (JWA), and RFC 9864 (fully-specified algorithms)
are authoritative:
  Compact JWS JWT = BASE64URL(UTF8(JOSE Header))
                    || '.' || BASE64URL(UTF8(JWT Claims Set))
                    || '.' || BASE64URL(Signature over ASCII(header || '.' || payload))

Supported algorithms (all backed by local pure-Python modules in this repository):
  - HS256, HS384, HS512 : HMAC-SHA-256/384/512 via hmac_demo.py
  - RS256, RS384, RS512 : RSASSA-PKCS1-v1_5 SHA-256/384/512 via rsa_pkcs1_v1_5_signature_demo.py
  - PS256, PS384, PS512 : RSASSA-PSS SHA-256/384/512 via rsa_pss_demo.py
  - ES256, ES384, ES512 : ECDSA P-256/P-384/P-521 (raw R || S) via ecdsa_demo.py
  - Ed25519, Ed448      : Pure Ed25519 / Ed448 (RFC 9864) via ed25519_ed448_demo.py
  - none                : Unsecured JWT (RFC 7519 Section 6; rejected unless explicitly allowed)

No JWT library is used. Standard-library hmac and optional cryptography are only test oracles.
Teaching demo: Python arithmetic is not constant-time, and verbose output exposes signing
secrets. Use vetted libraries and strong key management in production.

python3 jws_demo.py --algo HS256 --subject "alice" --issuer "demo-auth" --expires-in 3600
python3 jws_demo.py --algo all --quiet
python3 jws_demo.py --self-test

References:
https://www.rfc-editor.org/info/rfc7519/
https://www.rfc-editor.org/rfc/rfc7519.html
https://www.rfc-editor.org/rfc/rfc7515.html
https://www.rfc-editor.org/rfc/rfc7518.html
https://www.rfc-editor.org/rfc/rfc8037.html
https://www.rfc-editor.org/rfc/rfc8725.html
https://www.rfc-editor.org/rfc/rfc9864.html
"""

import argparse
import base64
import json
import math
import secrets
import time
from hmac import compare_digest
from typing import Any, Collection, Dict, List, Mapping, Optional, Tuple, Union

from ecdsa_demo import (
    CURVE_PROFILES as ECDSA_CURVE_PROFILES,
    ecdsa_sign,
    ecdsa_verify,
    generate_key as generate_ecdsa_key,
)
from ed25519_ed448_demo import (
    ED25519,
    ED448,
    generate_key as generate_eddsa_key,
    sign as eddsa_sign,
    verify as eddsa_verify,
)
from hmac_demo import HASH_FUNCTIONS, hmac as local_hmac, to_bytes
from rsa_oaep_demo import PUBLIC_EXPONENT as RSA_PUBLIC_EXPONENT, generate_key as generate_rsa_key
from rsa_pkcs1_v1_5_signature_demo import (
    HASH_PROFILES as RSA_PKCS1_HASH_PROFILES,
    rsa_sign,
    rsa_verify,
)
from rsa_pss_demo import (
    HASH_PROFILES as RSA_PSS_HASH_PROFILES,
    rsa_pss_sign,
    rsa_pss_verify,
)

BASE64URL_ALPHABET = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)
BASE64_QUANTUM = 4
JWS_COMPACT_SEGMENTS = 3
JWE_COMPACT_SEGMENTS = 5
DEFAULT_EXPIRES_IN_SECONDS = 3600
DEFAULT_JTI_BYTES = 8

# Each entry: (hmac_demo hash algorithm name, RFC 7518 Section 3.2 minimum key size in bytes).
HMAC_ALGORITHMS: Dict[str, Tuple[str, int]] = {
    "HS256": ("sha256", HASH_FUNCTIONS["sha256"][2]),  # HMAC using SHA-256
    "HS384": ("sha384", HASH_FUNCTIONS["sha384"][2]),  # HMAC using SHA-384
    "HS512": ("sha512", HASH_FUNCTIONS["sha512"][2]),  # HMAC using SHA-512
}

# Each entry: (hash algorithm name, digest size in bytes) from rsa_pkcs1_v1_5_signature_demo.
RSA_PKCS1_ALGORITHMS: Dict[str, Tuple[str, int]] = {
    "RS256": ("sha256", RSA_PKCS1_HASH_PROFILES["sha256"][1]),  # RSASSA-PKCS1-v1_5 using SHA-256
    "RS384": ("sha384", RSA_PKCS1_HASH_PROFILES["sha384"][1]),  # RSASSA-PKCS1-v1_5 using SHA-384
    "RS512": ("sha512", RSA_PKCS1_HASH_PROFILES["sha512"][1]),  # RSASSA-PKCS1-v1_5 using SHA-512
}

# Each entry: (hash algorithm name, salt length in bytes) from rsa_pss_demo.
RSA_PSS_ALGORITHMS: Dict[str, Tuple[str, int]] = {
    "PS256": ("sha256", RSA_PSS_HASH_PROFILES["sha256"][2]),  # RSASSA-PSS using SHA-256 and MGF1 with SHA-256
    "PS384": ("sha384", RSA_PSS_HASH_PROFILES["sha384"][2]),  # RSASSA-PSS using SHA-384 and MGF1 with SHA-384
    "PS512": ("sha512", RSA_PSS_HASH_PROFILES["sha512"][2]),  # RSASSA-PSS using SHA-512 and MGF1 with SHA-512
}

# RFC 7518 Section 3.4: (ecdsa_demo curve name, hash algorithm name, coordinate byte width).
ECDSA_ALGORITHMS: Dict[str, Tuple[str, str, int]] = {
    # ECDSA using P-256 and SHA-256
    "ES256": ("p256", ECDSA_CURVE_PROFILES["p256"][1], ECDSA_CURVE_PROFILES["p256"][3]),
    # ECDSA using P-384 and SHA-384
    "ES384": ("p384", ECDSA_CURVE_PROFILES["p384"][1], ECDSA_CURVE_PROFILES["p384"][3]),
    # ECDSA using P-521 and SHA-512
    "ES512": ("p521", ECDSA_CURVE_PROFILES["p521"][1], ECDSA_CURVE_PROFILES["p521"][3]),
}

# RFC 9864: Fully-specified Edwards-curve algorithms: (ed25519_ed448_demo curve name, key size in bytes).
EDDSA_ALGORITHMS: Dict[str, Tuple[str, int]] = {
    "Ed25519": ("ed25519", ED25519[5]),  # Pure Ed25519 (RFC 8032 / RFC 9864)
    "Ed448": ("ed448", ED448[5]),  # Pure Ed448 (RFC 8032 / RFC 9864)
}

# RFC 7519 Section 6: No digital signature or MAC performed.
UNSECURED_ALGORITHM = "none"

SUPPORTED_ALGORITHMS: Tuple[str, ...] = (
    *HMAC_ALGORITHMS,
    *RSA_PKCS1_ALGORITHMS,
    *RSA_PSS_ALGORITHMS,
    *ECDSA_ALGORITHMS,
    *EDDSA_ALGORITHMS,
    UNSECURED_ALGORITHM,
)


class JwtError(ValueError):
    """Base exception for all JWT formatting, signature, and claim errors."""


class JwtFormatError(JwtError):
    """Raised when a JWT has invalid compact syntax, base64url, UTF-8, or JSON."""


class JwtSignatureError(JwtError):
    """Raised when algorithm validation or cryptographic signature verification fails."""


class JwtClaimError(JwtError):
    """Raised when RFC 7519 registered claim validation fails."""


def base64url_encode(data: bytes) -> str:
    """RFC 7515 Section 2: Base64url encode raw octets without '=' padding."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes or bytearray")
    return base64.urlsafe_b64encode(bytes(data)).rstrip(b"=").decode("ascii")


def base64url_decode(encoded: str) -> bytes:
    """RFC 7515 Section 2: Strictly decode unpadded, canonical Base64url text."""
    if not isinstance(encoded, str):
        raise JwtFormatError("Base64url segment must be a string")
    if not encoded:
        return b""
    if "=" in encoded:
        raise JwtFormatError("Base64url segment must not contain '=' padding")
    if any(character not in BASE64URL_ALPHABET for character in encoded):
        raise JwtFormatError("Base64url segment contains invalid characters")
    if len(encoded) % BASE64_QUANTUM == 1:
        raise JwtFormatError("Base64url segment has invalid length")

    padding_needed = (-len(encoded)) % BASE64_QUANTUM
    padded = encoded + ("=" * padding_needed)
    decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    # Reject non-canonical trailing unused bits so each byte sequence has one encoding.
    if base64url_encode(decoded) != encoded:
        raise JwtFormatError("Base64url segment is not canonically encoded")
    return decoded


def reject_duplicate_json_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """RFC 7515 Section 4 / RFC 7519 Section 4: Reject duplicate JSON object keys."""
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise JwtFormatError(f"Duplicate JSON member name: {key!r}")
        result[key] = value
    return result


def reject_json_constant(constant: str) -> Any:
    """Reject non-standard JSON numeric constants (NaN, Infinity, -Infinity)."""
    raise JwtFormatError(f"Non-standard JSON constant is not allowed: {constant}")


def encode_json_segment(mapping: Mapping[str, Any], label: str) -> str:
    """Serialize a JSON object as compact UTF-8 bytes and Base64url encode it."""
    if not isinstance(mapping, Mapping):
        raise TypeError(f"{label} must be a mapping")
    for key in mapping:
        if not isinstance(key, str):
            raise TypeError(f"{label} keys must be strings")
    try:
        serialized = json.dumps(
            dict(mapping),
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise JwtFormatError(f"{label} is not valid JSON: {exc}") from exc
    return base64url_encode(serialized)


def decode_json_segment(encoded: str, label: str) -> Dict[str, Any]:
    """Base64url decode, UTF-8 decode, and strictly parse a JSON object segment."""
    if not encoded:
        raise JwtFormatError(f"{label} segment must not be empty")
    raw_bytes = base64url_decode(encoded)
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise JwtFormatError(f"{label} is not valid UTF-8") from exc
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=reject_duplicate_json_keys,
            parse_constant=reject_json_constant,
        )
    except JwtFormatError:
        raise
    except json.JSONDecodeError as exc:
        raise JwtFormatError(f"{label} is not valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise JwtFormatError(f"{label} must decode to a JSON object")
    return parsed


def is_numeric_date(value: object) -> bool:
    """RFC 7519 Section 2: NumericDate is a finite JSON number (int or float, never bool)."""
    if type(value) is int:
        return True
    if type(value) is float:
        return math.isfinite(value)
    return False


def validate_claim_types(claims: Mapping[str, Any]) -> None:
    """Validate RFC 7519 Section 4.1 data types for any registered claims present."""
    for string_claim in ("iss", "sub", "jti"):
        if string_claim in claims and not isinstance(claims[string_claim], str):
            raise JwtClaimError(f"Claim '{string_claim}' must be a string")

    if "aud" in claims:
        audience = claims["aud"]
        if isinstance(audience, str):
            pass
        elif isinstance(audience, list) and all(isinstance(entry, str) for entry in audience):
            pass
        else:
            raise JwtClaimError("Claim 'aud' must be a string or list of strings")

    for date_claim in ("exp", "nbf", "iat"):
        if date_claim in claims and not is_numeric_date(claims[date_claim]):
            raise JwtClaimError(f"Claim '{date_claim}' must be a finite NumericDate")


def validate_registered_claims(
        claims: Mapping[str, Any],
        *,
        current_time: Optional[Union[int, float]] = None,
        leeway: Union[int, float] = 0,
        expected_issuer: Optional[str] = None,
        expected_subject: Optional[str] = None,
        expected_audience: Optional[str] = None,
        require_claims: Collection[str] = (),
) -> None:
    """Validate RFC 7519 Section 4.1 registered claims and caller expectations."""
    validate_claim_types(claims)

    if not is_numeric_date(leeway) or leeway < 0:
        raise ValueError("leeway must be a nonnegative finite number")

    now = time.time() if current_time is None else current_time
    if not is_numeric_date(now):
        raise ValueError("current_time must be a finite number")

    for required_name in require_claims:
        if required_name not in claims:
            raise JwtClaimError(f"Required claim '{required_name}' is missing")

    # RFC 7519 Section 4.1.4: current date/time MUST be before exp.
    if "exp" in claims and now >= claims["exp"] + leeway:
        raise JwtClaimError(f"Token has expired (exp={claims['exp']}, now={now})")

    # RFC 7519 Section 4.1.5: current date/time MUST be after or equal to nbf.
    if "nbf" in claims and now < claims["nbf"] - leeway:
        raise JwtClaimError(f"Token is not yet valid (nbf={claims['nbf']}, now={now})")

    # RFC 7519 Section 4.1.1: Issuer match.
    if expected_issuer is not None:
        if claims.get("iss") != expected_issuer:
            raise JwtClaimError(
                f"Invalid issuer: expected {expected_issuer!r}, got {claims.get('iss')!r}"
            )

    # RFC 7519 Section 4.1.2: Subject match.
    if expected_subject is not None:
        if claims.get("sub") != expected_subject:
            raise JwtClaimError(
                f"Invalid subject: expected {expected_subject!r}, got {claims.get('sub')!r}"
            )

    # RFC 7519 Section 4.1.3: Audience may be a single string or an array of strings.
    if expected_audience is not None:
        if "aud" not in claims:
            raise JwtClaimError(f"Missing required audience {expected_audience!r}")
        audience = claims["aud"]
        matched = (
            audience == expected_audience
            if isinstance(audience, str)
            else expected_audience in audience
        )
        if not matched:
            raise JwtClaimError(
                f"Invalid audience: expected {expected_audience!r} in {audience!r}"
            )


def require_rsa_key(key: Any, role: str) -> Tuple[int, int]:
    """Validate an RSA (modulus, exponent) integer pair."""
    if not isinstance(key, tuple) or len(key) != 2:
        raise TypeError(f"{role} must be a (modulus, exponent) tuple")
    modulus, exponent = key
    if type(modulus) is not int or type(exponent) is not int:
        raise TypeError(f"{role} modulus and exponent must be integers")
    return modulus, exponent


def require_eddsa_key(key: Any, algorithm: str) -> Tuple[bytes, str]:
    """Validate an Ed25519 or Ed448 key against the exact byte length required by algorithm."""
    curve_name, expected_key_bytes = EDDSA_ALGORITHMS[algorithm]
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError(f"{algorithm} key must be bytes or bytearray")
    key_bytes = bytes(key)
    if len(key_bytes) != expected_key_bytes:
        raise ValueError(f"{algorithm} key must be {expected_key_bytes} bytes")
    return key_bytes, curve_name


def sign_jws_input(signing_input: bytes, algorithm: str, key: Any) -> bytes:
    """Compute a JWS signature over ASCII(encoded_header || '.' || encoded_payload)."""
    if algorithm not in SUPPORTED_ALGORITHMS:
        raise JwtSignatureError(f"Unsupported JWS algorithm: {algorithm!r}")

    if algorithm == UNSECURED_ALGORITHM:
        if key is not None:
            raise JwtSignatureError("Unsecured JWT ('none') must not be given a signing key")
        return b""

    if algorithm in HMAC_ALGORITHMS:
        if not isinstance(key, (bytes, bytearray, str)):
            raise TypeError(f"{algorithm} key must be bytes, bytearray, or str")
        secret_bytes = to_bytes(key)
        if not secret_bytes:
            raise ValueError(f"{algorithm} secret key must not be empty")
        hash_algorithm, _ = HMAC_ALGORITHMS[algorithm]
        return local_hmac(secret_bytes, signing_input, algorithm=hash_algorithm)

    if algorithm in RSA_PKCS1_ALGORITHMS:
        hash_algorithm, _ = RSA_PKCS1_ALGORITHMS[algorithm]
        modulus, private_exponent = require_rsa_key(key, f"{algorithm} signing key")
        return rsa_sign(signing_input, modulus, private_exponent, hash_algorithm=hash_algorithm)

    if algorithm in RSA_PSS_ALGORITHMS:
        hash_algorithm, _ = RSA_PSS_ALGORITHMS[algorithm]
        modulus, private_exponent = require_rsa_key(key, f"{algorithm} signing key")
        return rsa_pss_sign(signing_input, modulus, private_exponent, hash_algorithm=hash_algorithm)

    if algorithm in ECDSA_ALGORITHMS:
        curve_name, _, coordinate_bytes = ECDSA_ALGORITHMS[algorithm]
        if type(key) is not int:
            raise TypeError(f"{algorithm} signing key must be a {curve_name.upper()} private scalar integer")
        first_component, second_component = ecdsa_sign(signing_input, key, curve_name=curve_name)
        # RFC 7518 Section 3.4: JWS uses fixed-width big-endian R || S, not ASN.1 DER.
        return (
                first_component.to_bytes(coordinate_bytes, "big")
                + second_component.to_bytes(coordinate_bytes, "big")
        )

    if algorithm in EDDSA_ALGORITHMS:
        key_bytes, curve_name = require_eddsa_key(key, algorithm)
        return eddsa_sign(signing_input, key_bytes, algorithm=curve_name)

    raise JwtSignatureError(f"Unsupported JWS algorithm: {algorithm!r}")


def verify_jws_signature(
        signing_input: bytes, signature: bytes, algorithm: str, key: Any
) -> bool:
    """Verify a JWS signature using the local pure-Python primitive for algorithm."""
    if algorithm not in SUPPORTED_ALGORITHMS:
        raise JwtSignatureError(f"Unsupported JWS algorithm: {algorithm!r}")

    if algorithm == UNSECURED_ALGORITHM:
        if key is not None:
            raise JwtSignatureError("Unsecured JWT ('none') verification requires key=None")
        return signature == b""

    if algorithm in HMAC_ALGORITHMS:
        if not isinstance(key, (bytes, bytearray, str)):
            raise TypeError(f"{algorithm} verification key must be bytes, bytearray, or str")
        secret_bytes = to_bytes(key)
        if not secret_bytes:
            raise ValueError(f"{algorithm} secret key must not be empty")
        hash_algorithm, _ = HMAC_ALGORITHMS[algorithm]
        expected_mac = local_hmac(secret_bytes, signing_input, algorithm=hash_algorithm)
        return compare_digest(signature, expected_mac)

    if algorithm in RSA_PKCS1_ALGORITHMS:
        hash_algorithm, _ = RSA_PKCS1_ALGORITHMS[algorithm]
        modulus, public_exponent = require_rsa_key(key, f"{algorithm} verification key")
        return rsa_verify(
            signing_input, signature, modulus, public_exponent, hash_algorithm=hash_algorithm
        )

    if algorithm in RSA_PSS_ALGORITHMS:
        hash_algorithm, _ = RSA_PSS_ALGORITHMS[algorithm]
        modulus, public_exponent = require_rsa_key(key, f"{algorithm} verification key")
        return rsa_pss_verify(
            signing_input, signature, modulus, public_exponent, hash_algorithm=hash_algorithm
        )

    if algorithm in ECDSA_ALGORITHMS:
        curve_name, _, coordinate_bytes = ECDSA_ALGORITHMS[algorithm]
        if (
                not isinstance(key, tuple)
                or len(key) != 2
                or type(key[0]) is not int
                or type(key[1]) is not int
        ):
            raise TypeError(f"{algorithm} verification key must be a {curve_name.upper()} public point (x, y)")
        if len(signature) != 2 * coordinate_bytes:
            return False
        first_component = int.from_bytes(signature[:coordinate_bytes], "big")
        second_component = int.from_bytes(signature[coordinate_bytes:], "big")
        return ecdsa_verify(
            signing_input, (first_component, second_component), key, curve_name=curve_name
        )

    if algorithm in EDDSA_ALGORITHMS:
        key_bytes, curve_name = require_eddsa_key(key, algorithm)
        return eddsa_verify(signing_input, signature, key_bytes, algorithm=curve_name)

    raise JwtSignatureError(f"Unsupported JWS algorithm: {algorithm!r}")


def create_jwt(
        claims: Mapping[str, Any],
        key: Any,
        algorithm: str = "HS256",
        *,
        headers: Optional[Mapping[str, Any]] = None,
        include_typ: bool = True,
        verbose: bool = False,
) -> str:
    """RFC 7519 Section 7.1: Create a Compact-Serialized JWS or Unsecured JWT."""
    if algorithm not in SUPPORTED_ALGORITHMS:
        raise JwtSignatureError(f"Unsupported JWS algorithm: {algorithm!r}")
    if not isinstance(claims, Mapping):
        raise TypeError("claims must be a mapping")
    validate_claim_types(claims)

    jose_header: Dict[str, Any] = {}
    if include_typ:
        jose_header["typ"] = "JWT"
    jose_header["alg"] = algorithm

    if headers is not None:
        if not isinstance(headers, Mapping):
            raise TypeError("headers must be a mapping")
        for header_name, header_value in headers.items():
            if not isinstance(header_name, str):
                raise TypeError("header parameter names must be strings")
            if header_name == "alg" and header_value != algorithm:
                raise JwtFormatError("Header 'alg' conflicts with algorithm parameter")
            jose_header[header_name] = header_value

    encoded_header = encode_json_segment(jose_header, "JOSE Header")
    encoded_payload = encode_json_segment(claims, "JWT Claims Set")
    signing_input_text = f"{encoded_header}.{encoded_payload}"
    signing_input = signing_input_text.encode("ascii")

    signature = sign_jws_input(signing_input, algorithm, key)
    encoded_signature = base64url_encode(signature)
    token = f"{signing_input_text}.{encoded_signature}"

    if verbose:
        print(f"\nCreating JWT (alg={algorithm}):")
        print(f"  1. JOSE Header JSON    : {json.dumps(jose_header, separators=(',', ':'), ensure_ascii=False)}")
        print(f"     Base64url Header    : {encoded_header}")
        print(f"  2. Claims Set JSON     : {json.dumps(dict(claims), separators=(',', ':'), ensure_ascii=False)}")
        print(f"     Base64url Payload   : {encoded_payload}")
        print(f"  3. Signing Input       : {signing_input_text}")
        print(f"  4. Signature ({len(signature)} bytes): {signature.hex() or '(empty for unsecured JWT)'}")
        print(f"     Base64url Signature : {encoded_signature or '(empty)'}")
        print(f"  5. Compact JWT         : {token}")
    return token


def parse_unverified_jwt(
        token: str,
) -> Tuple[Dict[str, Any], Dict[str, Any], bytes, bytes]:
    """Decode a Compact JWS JWT into (header, claims, signature, signing_input) WITHOUT verifying.

    Never trust the returned claims for authorization until verify_jwt() succeeds.
    """
    if not isinstance(token, str):
        raise JwtFormatError("JWT must be a string")
    try:
        token.encode("ascii")
    except UnicodeEncodeError as exc:
        raise JwtFormatError("JWT compact serialization must contain only ASCII characters") from exc

    parts = token.split(".")
    if len(parts) == JWE_COMPACT_SEGMENTS:
        raise JwtFormatError(
            f"{JWE_COMPACT_SEGMENTS}-part JWE (encrypted JWT) is not supported; "
            f"expected {JWS_COMPACT_SEGMENTS}-part JWS JWT"
        )
    if len(parts) != JWS_COMPACT_SEGMENTS:
        raise JwtFormatError(
            f"Expected {JWS_COMPACT_SEGMENTS} dot-separated JWT segments, got {len(parts)}"
        )

    encoded_header, encoded_payload, encoded_signature = parts
    header = decode_json_segment(encoded_header, "JOSE Header")
    claims = decode_json_segment(encoded_payload, "JWT Claims Set")
    signature = base64url_decode(encoded_signature)
    signing_input = f"{encoded_header}.{encoded_payload}".encode("ascii")
    return header, claims, signature, signing_input


def normalize_media_type(media_type: str) -> str:
    """RFC 7519 Section 5.1: Compare 'typ' case-insensitively (e.g. 'JWT' == 'application/jwt')."""
    lowered = media_type.lower()
    if "/" not in lowered:
        return f"application/{lowered}"
    return lowered


def verify_jwt(
        token: str,
        key: Any,
        *,
        algorithms: Collection[str],
        current_time: Optional[Union[int, float]] = None,
        leeway: Union[int, float] = 0,
        expected_issuer: Optional[str] = None,
        expected_subject: Optional[str] = None,
        expected_audience: Optional[str] = None,
        expected_type: Optional[str] = None,
        require_claims: Collection[str] = (),
        verbose: bool = False,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """RFC 7519 Section 7.2: Strictly decode, verify signature, and validate claims.

    Callers MUST explicitly supply the allowed algorithm(s) via 'algorithms'.
    This prevents 'alg=none' downgrade attacks and key-confusion attacks (RFC 8725).
    """
    if isinstance(algorithms, str) or not isinstance(algorithms, Collection) or not algorithms:
        raise ValueError("algorithms must be a non-empty collection of algorithm names (not a bare str)")
    allowed_algorithms = tuple(algorithms)
    for allowed in allowed_algorithms:
        if allowed not in SUPPORTED_ALGORITHMS:
            raise JwtSignatureError(f"Unsupported algorithm in allowed list: {allowed!r}")

    header, claims, signature, signing_input = parse_unverified_jwt(token)

    # RFC 7515 Section 4.1.1: 'alg' MUST be present and a string.
    token_algorithm = header.get("alg")
    if not isinstance(token_algorithm, str):
        raise JwtFormatError("JOSE Header must contain a string 'alg' parameter")

    # RFC 7515 Section 4.1.11: Reject unsupported critical header extensions.
    if "crit" in header:
        critical_headers = header["crit"]
        if (
                not isinstance(critical_headers, list)
                or not critical_headers
                or not all(isinstance(name, str) and name for name in critical_headers)
        ):
            raise JwtFormatError("Header 'crit' must be a non-empty list of header names")
        raise JwtFormatError(f"Unsupported critical header parameter(s): {critical_headers}")

    if expected_type is not None:
        token_type = header.get("typ")
        if not isinstance(token_type, str) or (
                normalize_media_type(token_type) != normalize_media_type(expected_type)
        ):
            raise JwtFormatError(
                f"Invalid token type 'typ': expected {expected_type!r}, got {token_type!r}"
            )

    # RFC 8725 Section 3.1/3.2: Enforce caller-pinned algorithms before verifying.
    if token_algorithm not in allowed_algorithms:
        raise JwtSignatureError(
            f"Token algorithm {token_algorithm!r} is not in allowed algorithms {allowed_algorithms!r}"
        )

    if token_algorithm == UNSECURED_ALGORITHM and signature != b"":
        raise JwtSignatureError("Unsecured JWT ('none') must have an empty signature segment")

    if not verify_jws_signature(signing_input, signature, token_algorithm, key):
        raise JwtSignatureError(f"Invalid {token_algorithm} signature")

    # Only validate and trust claims AFTER cryptographic verification succeeds.
    validate_registered_claims(
        claims,
        current_time=current_time,
        leeway=leeway,
        expected_issuer=expected_issuer,
        expected_subject=expected_subject,
        expected_audience=expected_audience,
        require_claims=require_claims,
    )

    if verbose:
        print(f"\nVerified JWT (alg={token_algorithm}):")
        print(f"  Header : {header}")
        print(f"  Claims : {claims}")
    return header, claims


def generate_keypair(algorithm: str, secret: Optional[bytes] = None) -> Tuple[Any, Any]:
    """Return (signing_key, verification_key) suitable for the requested JWT algorithm."""
    if algorithm == UNSECURED_ALGORITHM:
        return None, None
    if algorithm in HMAC_ALGORITHMS:
        _, default_key_bytes = HMAC_ALGORITHMS[algorithm]
        shared_secret = secrets.token_bytes(default_key_bytes) if secret is None else secret
        return shared_secret, shared_secret
    if algorithm in RSA_PKCS1_ALGORITHMS or algorithm in RSA_PSS_ALGORITHMS:
        modulus, private_exponent = generate_rsa_key()
        return (modulus, private_exponent), (modulus, RSA_PUBLIC_EXPONENT)
    if algorithm in ECDSA_ALGORITHMS:
        curve_name, _, _ = ECDSA_ALGORITHMS[algorithm]
        private_scalar, public_point = generate_ecdsa_key(curve_name)
        return private_scalar, public_point
    if algorithm in EDDSA_ALGORITHMS:
        curve_name, _ = EDDSA_ALGORITHMS[algorithm]
        private_seed, public_key = generate_eddsa_key(curve_name)
        return private_seed, public_key
    raise JwtSignatureError(f"Unsupported JWS algorithm: {algorithm!r}")


def reference_verify_jws(token: str, algorithm: str, key: Any) -> Optional[bool]:
    """Independent standard-library / cryptography oracle; never called by the construction.

    Returns True/False when an independent backend is available for algorithm, or None otherwise.
    """
    _, _, signature, signing_input = parse_unverified_jwt(token)

    if algorithm == UNSECURED_ALGORITHM:
        return signature == b"" and key is None

    if algorithm in HMAC_ALGORITHMS:
        import hmac as standard_hmac

        hash_algorithm, _ = HMAC_ALGORITHMS[algorithm]
        expected = standard_hmac.new(
            to_bytes(key), signing_input, hash_algorithm
        ).digest()
        return compare_digest(signature, expected)

    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa, utils
    except ImportError:
        return None

    try:
        hash_builders = {
            "sha256": hashes.SHA256,
            "sha384": hashes.SHA384,
            "sha512": hashes.SHA512,
        }
        ec_curves = {
            "p256": ec.SECP256R1,
            "p384": ec.SECP384R1,
            "p521": ec.SECP521R1,
        }

        if algorithm in RSA_PKCS1_ALGORITHMS:
            hash_algorithm, _ = RSA_PKCS1_ALGORITHMS[algorithm]
            modulus, public_exponent = require_rsa_key(key, f"{algorithm} verification key")
            public_key = rsa.RSAPublicNumbers(public_exponent, modulus).public_key()
            public_key.verify(
                signature, signing_input, padding.PKCS1v15(), hash_builders[hash_algorithm]()
            )
            return True

        if algorithm in RSA_PSS_ALGORITHMS:
            hash_algorithm, salt_bytes = RSA_PSS_ALGORITHMS[algorithm]
            modulus, public_exponent = require_rsa_key(key, f"{algorithm} verification key")
            public_key = rsa.RSAPublicNumbers(public_exponent, modulus).public_key()
            hash_obj = hash_builders[hash_algorithm]()
            public_key.verify(
                signature,
                signing_input,
                padding.PSS(mgf=padding.MGF1(hash_obj), salt_length=salt_bytes),
                hash_obj,
            )
            return True

        if algorithm in ECDSA_ALGORITHMS:
            curve_name, hash_algorithm, coordinate_bytes = ECDSA_ALGORITHMS[algorithm]
            if len(signature) != 2 * coordinate_bytes:
                return False
            coord_x, coord_y = key
            public_key = ec.EllipticCurvePublicNumbers(
                coord_x, coord_y, ec_curves[curve_name]()
            ).public_key()
            first_component = int.from_bytes(signature[:coordinate_bytes], "big")
            second_component = int.from_bytes(signature[coordinate_bytes:], "big")
            der_signature = utils.encode_dss_signature(first_component, second_component)
            public_key.verify(der_signature, signing_input, ec.ECDSA(hash_builders[hash_algorithm]()))
            return True

        if algorithm in EDDSA_ALGORITHMS:
            key_bytes, curve_name = require_eddsa_key(key, algorithm)
            if curve_name == "ed25519":
                public_key = ed25519.Ed25519PublicKey.from_public_bytes(key_bytes)
            else:
                public_key = ed448.Ed448PublicKey.from_public_bytes(key_bytes)
            public_key.verify(signature, signing_input)
            return True
    except InvalidSignature:
        return False
    return None


def check_equal(actual: object, expected: object, label: str) -> None:
    """Explicit failures remain active when Python is run with -O."""
    if actual != expected:
        raise AssertionError(f"{label}\nExpected: {expected!r}\nActual:   {actual!r}")


def assert_raises(error_type: type, callable_obj: Any, label: str) -> None:
    """Verify callable_obj raises error_type even when Python runs with -O."""
    try:
        callable_obj()
    except error_type:
        return
    raise AssertionError(f"{label}: expected {error_type.__name__} was not raised")


def self_test() -> None:
    # 1. RFC 7519 Section 3.1 + RFC 7515 Appendix A.1 published HS256 JWT vector.
    rfc7519_header_b64 = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9"
    rfc7519_payload_b64 = (
        "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
    )
    rfc7515_a1_signature_b64 = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    rfc7515_a1_key = base64url_decode(
        "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"
    )
    rfc7519_hs256_token = f"{rfc7519_header_b64}.{rfc7519_payload_b64}.{rfc7515_a1_signature_b64}"

    header, claims = verify_jwt(
        rfc7519_hs256_token,
        rfc7515_a1_key,
        algorithms=("HS256",),
        current_time=1300819379,
        expected_issuer="joe",
        expected_type="JWT",
    )
    check_equal(header, {"typ": "JWT", "alg": "HS256"}, "RFC 7519 Section 3.1 header")
    check_equal(
        claims,
        {"iss": "joe", "exp": 1300819380, "http://example.com/is_root": True},
        "RFC 7519 Section 3.1 claims",
    )
    check_equal(
        reference_verify_jws(rfc7519_hs256_token, "HS256", rfc7515_a1_key),
        True,
        "RFC 7519 Section 3.1 oracle",
    )
    print("PASS: RFC 7519 Section 3.1 / RFC 7515 Appendix A.1 HS256 test vector")

    # 2. RFC 7519 Section 6.1 published Unsecured JWT ('alg': 'none') vector.
    rfc7519_unsecured_token = f"eyJhbGciOiJub25lIn0.{rfc7519_payload_b64}."
    unsecured_header, unsecured_claims = verify_jwt(
        rfc7519_unsecured_token,
        None,
        algorithms=("none",),
        current_time=1300819379,
        expected_issuer="joe",
    )
    check_equal(unsecured_header, {"alg": "none"}, "RFC 7519 Section 6.1 header")
    check_equal(unsecured_claims["iss"], "joe", "RFC 7519 Section 6.1 issuer")
    # Confirm 'alg=none' is rejected unless explicitly allowed.
    assert_raises(
        JwtSignatureError,
        lambda: verify_jwt(
            rfc7519_unsecured_token,
            rfc7515_a1_key,
            algorithms=("HS256",),
            current_time=1300819379,
        ),
        "reject alg=none downgrade",
    )
    print("PASS: RFC 7519 Section 6.1 Unsecured JWT vector and downgrade rejection")

    # 3. RFC 8037 Appendix A.4 published Ed25519 signature bytes, verified via RFC 9864 'Ed25519'.
    rfc8037_seed = base64url_decode("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A")
    rfc8037_public = base64url_decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
    rfc8037_signing_input = b"eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc"
    rfc8037_expected_sig = (
        "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"
    )
    rfc8037_actual_sig = base64url_encode(sign_jws_input(rfc8037_signing_input, "Ed25519", rfc8037_seed))
    check_equal(rfc8037_actual_sig, rfc8037_expected_sig, "RFC 8037 Appendix A.4 Ed25519 signature")
    check_equal(
        verify_jws_signature(
            rfc8037_signing_input, base64url_decode(rfc8037_expected_sig), "Ed25519", rfc8037_public
        ),
        True,
        "RFC 8037 Appendix A.4 Ed25519 verify",
    )
    # Polymorphic 'EdDSA' is rejected in favor of fully-specified 'Ed25519' / 'Ed448' (RFC 9864).
    assert_raises(
        JwtSignatureError,
        lambda: create_jwt({"sub": "alice"}, rfc8037_seed, algorithm="EdDSA"),
        "reject polymorphic EdDSA",
    )
    print("PASS: Ed25519 test vector and RFC 9864 rejection of polymorphic 'EdDSA'")

    # 4. Round-trip + independent oracle verification across all supported algorithms.
    fixed_now = 1_700_000_000
    sample_claims = {
        "iss": "https://auth.example.com",
        "sub": "user-42",
        "aud": ["api.example.com", "billing.example.com"],
        "exp": fixed_now + 600,
        "nbf": fixed_now - 10,
        "iat": fixed_now - 10,
        "jti": "jwt-id-001",
        "name": "张三 🔐",
        "admin": False,
    }
    oracle_checked = 0
    for algorithm in SUPPORTED_ALGORITHMS:
        signing_key, verification_key = generate_keypair(algorithm)
        token = create_jwt(
            sample_claims,
            signing_key,
            algorithm=algorithm,
            headers={"kid": f"key-{algorithm.lower()}"},
        )
        verified_header, verified_claims = verify_jwt(
            token,
            verification_key,
            algorithms=(algorithm,),
            current_time=fixed_now,
            expected_issuer="https://auth.example.com",
            expected_subject="user-42",
            expected_audience="billing.example.com",
            expected_type="application/jwt",
            require_claims=("iss", "sub", "aud", "exp", "nbf", "iat", "jti"),
        )
        check_equal(verified_header["alg"], algorithm, f"{algorithm} header alg")
        check_equal(verified_header["kid"], f"key-{algorithm.lower()}", f"{algorithm} header kid")
        check_equal(verified_claims, sample_claims, f"{algorithm} claims round-trip")

        oracle_result = reference_verify_jws(token, algorithm, verification_key)
        if oracle_result is not None:
            check_equal(oracle_result, True, f"{algorithm} independent oracle")
            oracle_checked += 1

    # Confirm cross-curve key mismatch is rejected under RFC 9864.
    ed448_seed, _ = generate_eddsa_key("ed448")
    assert_raises(
        ValueError,
        lambda: create_jwt(sample_claims, ed448_seed, algorithm="Ed25519"),
        "reject Ed448 key for Ed25519",
    )
    print(
        f"PASS: round-trip for all {len(SUPPORTED_ALGORITHMS)} algorithms "
        f"({oracle_checked} checked against independent oracle)"
    )

    # 5. Tampering, algorithm confusion, claim validation, and strict parsing checks.
    hmac_secret = b"super-secret-demo-key-32-bytes!!"
    hs256_token = create_jwt(sample_claims, hmac_secret, algorithm="HS256")
    part_header, part_payload, part_signature = hs256_token.split(".")

    # Tampered payload or signature must fail.
    tampered_claims = dict(sample_claims, admin=True)
    tampered_payload = encode_json_segment(tampered_claims, "tampered")
    tampered_token = f"{part_header}.{tampered_payload}.{part_signature}"
    assert_raises(
        JwtSignatureError,
        lambda: verify_jwt(tampered_token, hmac_secret, algorithms=("HS256",), current_time=fixed_now),
        "reject tampered payload",
    )
    flipped_sig_bytes = bytearray(base64url_decode(part_signature))
    flipped_sig_bytes[0] ^= 0x01
    bad_sig_token = f"{part_header}.{part_payload}.{base64url_encode(bytes(flipped_sig_bytes))}"
    assert_raises(
        JwtSignatureError,
        lambda: verify_jwt(bad_sig_token, hmac_secret, algorithms=("HS256",), current_time=fixed_now),
        "reject tampered signature",
    )
    assert_raises(
        JwtSignatureError,
        lambda: verify_jwt(hs256_token, b"wrong-secret-key", algorithms=("HS256",), current_time=fixed_now),
        "reject wrong secret key",
    )
    # Algorithm mismatch / confusion.
    assert_raises(
        JwtSignatureError,
        lambda: verify_jwt(hs256_token, hmac_secret, algorithms=("HS384",), current_time=fixed_now),
        "reject disallowed algorithm",
    )
    # Non-empty signature on 'alg: none' must fail even if 'none' is allowed.
    forged_none_token = f"{encode_json_segment({'alg': 'none'}, 'h')}.{part_payload}.{part_signature}"
    assert_raises(
        JwtSignatureError,
        lambda: verify_jwt(forged_none_token, None, algorithms=("none",), current_time=fixed_now),
        "reject non-empty signature with alg=none",
    )

    # Expiration (exp) and Not Before (nbf) boundary and leeway checks.
    assert_raises(
        JwtClaimError,
        lambda: verify_jwt(hs256_token, hmac_secret, algorithms=("HS256",), current_time=fixed_now + 600),
        "reject token at exact exp boundary",
    )
    verify_jwt(
        hs256_token, hmac_secret, algorithms=("HS256",), current_time=fixed_now + 600, leeway=5
    )
    assert_raises(
        JwtClaimError,
        lambda: verify_jwt(
            hs256_token, hmac_secret, algorithms=("HS256",), current_time=fixed_now + 605, leeway=5
        ),
        "reject token at exp + leeway",
    )
    assert_raises(
        JwtClaimError,
        lambda: verify_jwt(hs256_token, hmac_secret, algorithms=("HS256",), current_time=fixed_now - 11),
        "reject token before nbf",
    )
    verify_jwt(
        hs256_token, hmac_secret, algorithms=("HS256",), current_time=fixed_now - 11, leeway=2
    )

    # iss / sub / aud / require_claims / typ mismatches.
    assert_raises(
        JwtClaimError,
        lambda: verify_jwt(
            hs256_token, hmac_secret, algorithms=("HS256",), current_time=fixed_now, expected_issuer="other"
        ),
        "reject wrong issuer",
    )
    assert_raises(
        JwtClaimError,
        lambda: verify_jwt(
            hs256_token, hmac_secret, algorithms=("HS256",), current_time=fixed_now, expected_subject="other"
        ),
        "reject wrong subject",
    )
    assert_raises(
        JwtClaimError,
        lambda: verify_jwt(
            hs256_token, hmac_secret, algorithms=("HS256",), current_time=fixed_now, expected_audience="other"
        ),
        "reject wrong audience",
    )
    assert_raises(
        JwtClaimError,
        lambda: verify_jwt(
            hs256_token, hmac_secret, algorithms=("HS256",), current_time=fixed_now, require_claims=("scope",)
        ),
        "reject missing required claim",
    )
    assert_raises(
        JwtFormatError,
        lambda: verify_jwt(
            hs256_token, hmac_secret, algorithms=("HS256",), current_time=fixed_now, expected_type="secevent+jwt"
        ),
        "reject wrong typ",
    )

    # Strict Base64url, duplicate JSON keys, crit header, boolean NumericDate, and 5-part JWE.
    assert_raises(JwtFormatError, lambda: base64url_decode("abc="), "reject base64url padding")
    assert_raises(JwtFormatError, lambda: base64url_decode("ab+c"), "reject '+' in base64url")
    assert_raises(JwtFormatError, lambda: base64url_decode("ab/c"), "reject '/' in base64url")
    assert_raises(JwtFormatError, lambda: base64url_decode("AB"), "reject non-canonical trailing bits")
    duplicate_key_payload = base64url_encode(b'{"sub":"alice","sub":"admin"}')
    dup_input = f"{part_header}.{duplicate_key_payload}".encode("ascii")
    dup_token = f"{part_header}.{duplicate_key_payload}.{base64url_encode(sign_jws_input(dup_input, 'HS256', hmac_secret))}"
    assert_raises(
        JwtFormatError,
        lambda: verify_jwt(dup_token, hmac_secret, algorithms=("HS256",), current_time=fixed_now),
        "reject duplicate JSON keys",
    )
    crit_token = create_jwt(
        {"sub": "alice"}, hmac_secret, algorithm="HS256", headers={"crit": ["exp"]}
    )
    assert_raises(
        JwtFormatError,
        lambda: verify_jwt(crit_token, hmac_secret, algorithms=("HS256",)),
        "reject unsupported crit header",
    )
    assert_raises(
        JwtClaimError,
        lambda: create_jwt({"exp": True}, hmac_secret, algorithm="HS256"),
        "reject bool as NumericDate",
    )
    assert_raises(
        JwtFormatError,
        lambda: parse_unverified_jwt("a.b.c.d.e"),
        "reject 5-part JWE token",
    )
    assert_raises(
        ValueError,
        lambda: verify_jwt(hs256_token, hmac_secret, algorithms="HS256"),  # type: ignore[arg-type]
        "reject bare string algorithms",
    )
    print("PASS: tampering, downgrade, claim, duplicate-key, and strict-encoding checks")

    # 6. Verbose trace verification.
    import io
    from contextlib import redirect_stdout

    trace_buffer = io.StringIO()
    with redirect_stdout(trace_buffer):
        traced_token = create_jwt(
            {"sub": "trace-user", "exp": fixed_now + 60}, hmac_secret, algorithm="HS256", verbose=True
        )
        verify_jwt(
            traced_token, hmac_secret, algorithms=("HS256",), current_time=fixed_now, verbose=True
        )
    trace_output = trace_buffer.getvalue()
    for marker in ("JOSE Header JSON", "Claims Set JSON", "Signing Input", "Compact JWT", "Verified JWT"):
        check_equal(marker in trace_output, True, f"trace marker {marker}")
    print("PASS: verbose trace check")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="RFC 7519 JSON Web Token (JWT) using local pure-Python cryptographic primitives"
    )
    parser.add_argument(
        "--algo",
        choices=list(SUPPORTED_ALGORITHMS) + ["all"],
        default="HS256",
        help="JWS signing algorithm (default: HS256)",
    )
    parser.add_argument("--subject", default="alice", help="Registered 'sub' claim (default: alice)")
    parser.add_argument("--issuer", default="crypto101-demo", help="Registered 'iss' claim")
    parser.add_argument("--audience", default="demo-api", help="Registered 'aud' claim")
    parser.add_argument(
        "--expires-in",
        type=int,
        default=DEFAULT_EXPIRES_IN_SECONDS,
        help=f"Token lifetime in seconds for 'exp' claim (default: {DEFAULT_EXPIRES_IN_SECONDS})",
    )
    parser.add_argument(
        "--secret",
        help="UTF-8 shared secret for HS256/HS384/HS512 (default: generate random key)",
    )
    parser.add_argument("--quiet", action="store_true", help="Hide step-by-step trace")
    parser.add_argument("--self-test", action="store_true", help="Run RFC vectors and security checks")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return

    print("JWT (RFC 7519): BASE64URL(Header) || '.' || BASE64URL(Claims) || '.' || BASE64URL(Signature)")
    print("Teaching demo: verbose output exposes secrets; do not use in production.")

    algorithms = list(SUPPORTED_ALGORITHMS) if args.algo == "all" else [args.algo]
    issued_at = int(time.time())
    claims = {
        "iss": args.issuer,
        "sub": args.subject,
        "aud": args.audience,
        "iat": issued_at,
        "nbf": issued_at,
        "exp": issued_at + args.expires_in,
        "jti": secrets.token_hex(DEFAULT_JTI_BYTES),
    }
    secret_bytes = None if args.secret is None else args.secret.encode("utf-8")

    for algorithm in algorithms:
        signing_key, verification_key = generate_keypair(algorithm, secret=secret_bytes)
        token = create_jwt(claims, signing_key, algorithm=algorithm, verbose=not args.quiet)
        _, verified_claims = verify_jwt(
            token,
            verification_key,
            algorithms=(algorithm,),
            current_time=issued_at,
            expected_issuer=args.issuer,
            expected_subject=args.subject,
            expected_audience=args.audience,
            expected_type="JWT",
            verbose=not args.quiet,
        )
        check_equal(verified_claims, claims, f"{algorithm} verification round-trip")
        oracle_ok = reference_verify_jws(token, algorithm, verification_key)
        suffix = " (matches independent oracle)" if oracle_ok else ""
        print(f"JWT-{algorithm}: verified sub={verified_claims['sub']!r}, exp={verified_claims['exp']}{suffix}")


if __name__ == "__main__":
    main()
