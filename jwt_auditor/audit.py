"""Audit rules for a parsed token."""

from __future__ import annotations

import re
import time
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass

from .token import HMAC_ALGORITHMS, Token, find_weak_secret

SEVERITIES = ("info", "low", "medium", "high")
MAX_LIFETIME = 24 * 3600
COMMON_SECRETS = (
    "", "secret", "password", "123456", "changeme", "admin", "test", "key", "jwt", "jwtsecret",
    "jwt_secret", "secretkey", "secret_key", "your-256-bit-secret", "your_jwt_secret",
    "supersecret", "mysecret", "default", "development", "private",
)
SENSITIVE_CLAIM = re.compile(
    r"passw(or)?d|secret|api_?key|private_?key|credit_?card|cvv|ssn|national_?id", re.I)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    detail: str
    remediation: str
    cwe: int | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def audit(token: Token, wordlist: Iterable[str] = (), now: float | None = None) -> list[Finding]:
    now = time.time() if now is None else now
    findings = [*_signature(token, wordlist), *_header(token), *_lifetime(token, now), *_claims(token)]
    return sorted(findings, key=lambda f: (-SEVERITIES.index(f.severity), f.rule_id))


def _signature(token: Token, wordlist: Iterable[str]) -> Iterator[Finding]:
    algorithm = token.algorithm
    if algorithm.lower() in ("", "none"):
        yield Finding(
            "JWT-001", "high", "Token is not signed", f"alg is '{algorithm}'",
            "Pin the accepted algorithms on the server and reject 'none' in any casing.", 347)
        return
    if not token.signature:
        yield Finding(
            "JWT-002", "high", "Signature is empty", f"alg is '{algorithm}' but nothing is signed",
            "Reject tokens without a signature before reading any claim.", 347)
        return
    if algorithm not in HMAC_ALGORITHMS:
        return

    secret = find_weak_secret(token, COMMON_SECRETS)
    if secret is None:
        secret = find_weak_secret(token, wordlist)
    if secret is not None:
        shown = f"{secret[:2]}{'*' * max(len(secret) - 2, 0)}" if secret else "(empty string)"
        yield Finding(
            "JWT-003", "high", "HMAC secret is guessable", f"Signature verifies with: {shown}",
            "Rotate the key now and use at least 32 random bytes (RFC 7518, section 3.2).", 521)
    yield Finding(
        "JWT-004", "info", "Symmetric signature", f"{algorithm}: every verifier can also issue tokens",
        "Prefer ES256 or EdDSA when more than one service verifies tokens.")


def _header(token: Token) -> Iterator[Finding]:
    for name in ("jku", "x5u"):
        if name in token.header:
            yield Finding(
                "JWT-005", "medium", f"Header points to a remote key ({name})",
                f"{name}: {token.header[name]}",
                f"Ignore {name}, or fetch only from an allowlisted HTTPS origin.", 918)
    if "jwk" in token.header:
        yield Finding(
            "JWT-006", "medium", "Header embeds its own verification key", "jwk is present",
            "Never trust a key that arrives inside the token.", 347)
    kid = str(token.header.get("kid", ""))
    if re.search(r"\.\.|[/\\'\";|]", kid):
        yield Finding(
            "JWT-007", "medium", "Key ID looks like a path or a query", f"kid: {kid}",
            "Treat kid as an opaque ID and look it up in a fixed map.", 20)


def _numeric(token: Token, claim: str) -> float | None:
    value = token.payload.get(claim)
    valid = isinstance(value, (int, float)) and not isinstance(value, bool)
    return value if valid else None


def _lifetime(token: Token, now: float) -> Iterator[Finding]:
    expires, issued = _numeric(token, "exp"), _numeric(token, "iat")
    if expires is None:
        yield Finding(
            "JWT-008", "medium", "Token never expires", "exp is missing or not a number",
            "Set a short exp and use refresh tokens for longer sessions.", 613)
        return
    if expires < now:
        yield Finding(
            "JWT-009", "info", "Token has expired", f"{int(now - expires)} seconds ago",
            "Confirm that the server rejects it.")
    if issued is not None and expires - issued > MAX_LIFETIME:
        yield Finding(
            "JWT-010", "low", "Lifetime is long", f"{(expires - issued) / 3600:.0f} hours",
            "A stolen token stays valid until exp. Keep access tokens to minutes.", 613)


def _claims(token: Token) -> Iterator[Finding]:
    for claim in ("aud", "iss"):
        if claim not in token.payload:
            yield Finding(
                "JWT-011", "low", f"Missing '{claim}' claim", "Token is not bound to its context",
                f"Set {claim} and verify it, so tokens cannot be reused across services.", 345)
    exposed = sorted(_sensitive_keys(token.payload))
    if exposed:
        yield Finding(
            "JWT-012", "high", "Sensitive data in the payload", "Claims: " + ", ".join(exposed),
            "The payload is encoded, not encrypted. Keep an opaque ID and store the data server side.",
            312)


def _sensitive_keys(value: object, prefix: str = "") -> Iterator[str]:
    if isinstance(value, dict):
        for key, child in value.items():
            path = f"{prefix}{key}"
            if SENSITIVE_CLAIM.search(key):
                yield path
            else:
                yield from _sensitive_keys(child, f"{path}.")
    elif isinstance(value, list):
        for child in value:
            yield from _sensitive_keys(child, prefix)
