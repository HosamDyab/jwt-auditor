"""Parsing and HMAC verification of compact JWS tokens (RFC 7515)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass

HMAC_ALGORITHMS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


class TokenError(ValueError):
    """The input is not a well-formed JWT."""


@dataclass(frozen=True)
class Token:
    header: dict
    payload: dict
    signature: bytes
    signing_input: bytes

    @property
    def algorithm(self) -> str:
        return str(self.header.get("alg", ""))


def b64url_decode(segment: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", segment):
        raise TokenError("segment is not base64url")
    try:
        return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except binascii.Error as exc:
        raise TokenError("segment is not base64url") from exc


def _json_object(segment: str, name: str) -> dict:
    try:
        value = json.loads(b64url_decode(segment))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TokenError(f"{name} is not valid JSON") from exc
    if not isinstance(value, dict):
        raise TokenError(f"{name} is not a JSON object")
    return value


def parse(raw: str) -> Token:
    raw = re.sub(r"^bearer\s+", "", raw.strip(), flags=re.I)
    parts = raw.split(".")
    if len(parts) == 5:
        raise TokenError("this is an encrypted token (JWE), only signed tokens are supported")
    if len(parts) != 3:
        raise TokenError(f"expected 3 segments, found {len(parts)}")
    return Token(
        header=_json_object(parts[0], "header"),
        payload=_json_object(parts[1], "payload"),
        signature=b64url_decode(parts[2]),
        signing_input=f"{parts[0]}.{parts[1]}".encode(),
    )


def verify_hmac(token: Token, secret: bytes) -> bool:
    digest = HMAC_ALGORITHMS.get(token.algorithm)
    if digest is None:
        return False
    expected = hmac.new(secret, token.signing_input, digest).digest()
    return hmac.compare_digest(expected, token.signature)


def find_weak_secret(token: Token, candidates: Iterable[str]) -> str | None:
    """Return the first candidate that verifies the signature, if any."""
    if token.algorithm not in HMAC_ALGORITHMS:
        return None
    return next((c for c in candidates if verify_hmac(token, c.encode())), None)
